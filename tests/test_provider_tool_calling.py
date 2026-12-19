from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from scout.domain.policy import AutonomyMode
from scout.providers.anthropic import AnthropicProvider
from scout.providers.base import LLMProvider, LLMResponse, ProviderCapabilities, ProviderUsage
from scout.providers.openai_compatible import OpenAICompatibleProvider
from scout.runtime.prompts import PLANNER_ACTION_SCHEMA, validate_action
from scout.runtime.service import ScoutService
from scout.store.models import RunStatus


def test_planner_action_schema_rejects_unknown_and_missing_actions() -> None:
    assert PLANNER_ACTION_SCHEMA["required"] == ["action"]
    assert "finish" in PLANNER_ACTION_SCHEMA["properties"]["action"]["enum"]
    assert "add_relationship" in PLANNER_ACTION_SCHEMA["properties"]["action"]["enum"]
    validate_action({"action": "finish", "summary": "ok", "extra_field": {"any": "value"}})
    with pytest.raises(ValueError, match="schema validation"):
        validate_action({"action": "unknown_action"})
    with pytest.raises(ValueError, match="schema validation"):
        validate_action({})


def test_openai_provider_uses_json_schema_and_falls_back_to_json_object() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body: dict[str, Any] = json.loads(request.content.decode("utf-8"))
        captured.append(body)
        response_format = body.get("response_format")
        if isinstance(response_format, dict) and response_format.get("type") == "json_schema":
            return httpx.Response(400, text="json_schema unsupported")
        return httpx.Response(
            200,
            json={
                "id": "resp_schema",
                "model": "test-model",
                "choices": [
                    {
                        "message": {"content": '{"action":"finish","summary":"ok"}'},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7},
            },
        )

    provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1",
        model="test-model",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    response = provider.complete(
        [{"role": "user", "content": "{}"}], response_schema=PLANNER_ACTION_SCHEMA
    )
    assert provider.capabilities.json_schema is True
    assert provider.capabilities.structured_outputs is True
    assert provider.capabilities.native_tool_calling is False
    assert json.loads(response.content) == {"action": "finish", "summary": "ok"}
    assert len(captured) == 2
    first_format = captured[0]["response_format"]
    assert first_format == {
        "type": "json_schema",
        "json_schema": {
            "name": "planner_action",
            "schema": PLANNER_ACTION_SCHEMA,
            "strict": False,
        },
    }
    assert captured[1]["response_format"] == {"type": "json_object"}


def test_openai_provider_without_response_schema_keeps_json_object() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": '{"action":"finish"}'}, "finish_reason": "stop"}
                ],
                "usage": {},
            },
        )

    provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1",
        model="m",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    response = provider.complete([{"role": "user", "content": "{}"}])
    assert response.content == '{"action":"finish"}'
    assert captured[0]["response_format"] == {"type": "json_object"}


def test_openai_provider_without_json_mode_ignores_response_schema() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": '{"action":"finish"}'}, "finish_reason": "stop"}
                ],
                "usage": {},
            },
        )

    provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1",
        model="m",
        json_mode=False,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    response = provider.complete(
        [{"role": "user", "content": "{}"}], response_schema=PLANNER_ACTION_SCHEMA
    )
    assert response.content == '{"action":"finish"}'
    assert provider.capabilities.structured_outputs is False
    assert "response_format" not in captured[0]


def test_anthropic_provider_uses_forced_tool_for_response_schema() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "id": "msg_tool",
                "model": "claude-test",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "emit_planner_action",
                        "input": {"action": "finish", "summary": "ok"},
                    }
                ],
                "stop_reason": "tool_use",
                "usage": {"input_tokens": 12, "output_tokens": 6},
            },
        )

    provider = AnthropicProvider(
        model="claude-test",
        api_key="k",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    response = provider.complete(
        [
            {"role": "system", "content": "system prompt"},
            {"role": "user", "content": "user prompt"},
        ],
        response_schema=PLANNER_ACTION_SCHEMA,
    )
    assert provider.capabilities.native_tool_calling is True
    assert provider.capabilities.structured_outputs is True
    assert json.loads(response.content) == {"action": "finish", "summary": "ok"}
    assert response.raw_redacted["tool_use"] is True
    assert response.usage.input_tokens == 12
    assert response.usage.output_tokens == 6
    body = captured[0]
    assert body["system"] == "system prompt"
    assert body["messages"] == [{"role": "user", "content": "user prompt"}]
    assert body["tools"] == [
        {
            "name": "emit_planner_action",
            "description": "Emit one Scout planner action conforming to the schema.",
            "input_schema": PLANNER_ACTION_SCHEMA,
        }
    ]
    assert body["tool_choice"] == {"type": "tool", "name": "emit_planner_action"}


def test_anthropic_provider_falls_back_when_tool_use_rejected() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body: dict[str, Any] = json.loads(request.content.decode("utf-8"))
        captured.append(body)
        if "tools" in body:
            return httpx.Response(400, text="tools unsupported")
        return httpx.Response(
            200,
            json={
                "id": "msg_text",
                "model": "claude-test",
                "content": [{"type": "text", "text": '{"action":"finish"}'}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 4, "output_tokens": 3},
            },
        )

    provider = AnthropicProvider(
        model="claude-test",
        api_key="k",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    response = provider.complete(
        [{"role": "user", "content": "hi"}], response_schema=PLANNER_ACTION_SCHEMA
    )
    assert len(captured) == 2
    assert "tools" in captured[0]
    assert "tool_choice" in captured[0]
    assert "tools" not in captured[1]
    assert "tool_choice" not in captured[1]
    assert response.content == '{"action":"finish"}'
    assert response.raw_redacted["tool_use"] is False


class RecordingProvider(LLMProvider):
    name = "recording"
    model = "recording-v1"
    capabilities = ProviderCapabilities(json_schema=True, structured_outputs=True)

    def __init__(self, contents: list[str]) -> None:
        self._contents = list(contents)
        self.calls = 0
        self.response_schemas: list[dict[str, Any] | None] = []

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        self.calls += 1
        self.response_schemas.append(response_schema)
        content = self._contents.pop(0)
        return LLMResponse(
            provider=self.name,
            model=self.model,
            content=content,
            usage=ProviderUsage(input_tokens=5, output_tokens=5, cost_usd=0.0),
            latency_ms=0.0,
        )


@contextmanager
def make_service(tmp_path: Path, provider: LLMProvider) -> Iterator[ScoutService]:
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=provider,
        token="test-token",
    )
    try:
        yield service
    finally:
        service.close()


def test_engine_passes_response_schema_and_repairs_validation_failures(tmp_path: Path) -> None:
    provider = RecordingProvider(
        [
            '{"action":"unknown_action"}',
            '{"summary":"missing action"}',
            '{"action":"finish","summary":"ok"}',
        ]
    )
    with make_service(tmp_path, provider) as service:
        case = service.create_case(
            title="Schema repair test",
            question="Will schema validation trigger repair?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        run = service.start_run(
            case.id, mode=AutonomyMode.RESTRICTED, max_steps=6, background=False
        )
        assert run.status is RunStatus.COMPLETED
        assert provider.calls == 3
        assert provider.response_schemas == [PLANNER_ACTION_SCHEMA] * 3
        store = service.manager.get_store(case.id)
        events = store.list_events(run_id=run.id)
        model_turns = [event for event in events if event.type.value == "model_turn"]
        parse_errors = [event for event in model_turns if "parse_error" in event.payload]
        assert len(parse_errors) == 2
        assert all(event.payload["response_schema"] is True for event in parse_errors)
        assert any(
            "schema validation" in str(event.payload["parse_error"]) for event in parse_errors
        )
        success = next(event for event in model_turns if event.payload.get("action") == "finish")
        assert success.payload["repair_attempts"] == 2
        assert success.payload["response_schema"] is True
