from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from scout.providers.base import ProviderError
from scout.providers.openai_compatible import OpenAICompatibleProvider
from scout.providers.scripted import ScriptedProvider


def test_scripted_provider_pops_actions_in_order() -> None:
    provider = ScriptedProvider(
        [{"action": "finish", "summary": "done"}, '{"action": "record_gap"}']
    )
    first = provider.complete([{"role": "user", "content": "{}"}])
    second = provider.complete([{"role": "user", "content": "{}"}])
    assert json.loads(first.content)["action"] == "finish"
    assert json.loads(second.content)["action"] == "record_gap"
    with pytest.raises(ProviderError):
        provider.complete([{"role": "user", "content": "{}"}])


def test_openai_compatible_provider_request_and_usage() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append({"headers": dict(request.headers), "body": body})
        return httpx.Response(
            200,
            json={
                "id": "resp_1",
                "model": "test-model",
                "choices": [
                    {
                        "message": {"content": '{"action":"finish","summary":"ok"}'},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50},
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1",
        model="test-model",
        api_key="secret-key",
        input_cost_per_million=2.0,
        output_cost_per_million=4.0,
        client=client,
    )
    response = provider.complete([{"role": "user", "content": "{}"}])
    assert response.content.startswith("{")
    assert response.usage.input_tokens == 100
    assert response.usage.output_tokens == 50
    assert response.usage.cost_usd == pytest.approx(0.0004)
    assert "secret-key" not in json.dumps(response.raw_redacted)
    assert captured[0]["headers"]["authorization"] == "Bearer secret-key"
    assert captured[0]["body"]["model"] == "test-model"
    assert captured[0]["body"]["response_format"] == {"type": "json_object"}


def test_openai_compatible_retries_without_json_mode_and_normalizes_errors() -> None:
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        body = json.loads(request.content.decode("utf-8"))
        if "response_format" in body:
            return httpx.Response(400, text="response_format unsupported")
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}],
                "usage": {},
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1", model="m", client=client
    )
    response = provider.complete([{"role": "user", "content": "{}"}])
    assert response.content == "{}"
    assert calls["count"] == 2

    def error_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    error_provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1",
        model="m",
        client=httpx.Client(transport=httpx.MockTransport(error_handler)),
    )
    with pytest.raises(ProviderError, match="HTTP 500"):
        error_provider.complete([{"role": "user", "content": "{}"}])
