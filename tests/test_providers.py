from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from scout.providers.base import ProviderError
from scout.providers.openai_compatible import OpenAICompatibleProvider
from scout.providers.scripted import ScriptedProvider
from scout.security.pinned_http import PinnedHTTPTransport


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


def test_openai_compatible_opencode_go_headers_and_stable_session_header() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append({"headers": dict(request.headers), "body": json.loads(request.content)})
        return httpx.Response(
            200,
            json={
                "id": "resp_go",
                "model": "deepseek-v4.1-flash",
                "choices": [
                    {
                        "message": {"content": '{"action":"finish","summary":"ok"}'},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = OpenAICompatibleProvider(
        base_url="https://opencode.ai/inference/go/openai/v1",
        model="deepseek-v4.1-flash",
        api_key="oc_sk_test",
        client=client,
    )
    assert provider.capabilities.structured_outputs is False
    assert provider.capabilities.json_schema is False
    first = provider.complete(
        [{"role": "user", "content": "{}"}],
        metadata={"case_id": "case_abc"},
        response_schema={"type": "object"},
    )
    second = provider.complete(
        [{"role": "user", "content": "{}"}], metadata={"case_id": "case_abc"}
    )
    third = provider.complete(
        [{"role": "user", "content": "{}"}], metadata={"case_id": "case_other"}
    )
    fourth = provider.complete([{"role": "user", "content": "{}"}])
    client.close()
    assert first.content == second.content == third.content == fourth.content
    assert len(captured) == 4
    for entry in captured:
        assert entry["headers"]["authorization"] == "Bearer oc_sk_test"
        assert entry["headers"]["user-agent"] == "ScoutOSINT/0.2 (+local-research-harness)"
    assert captured[0]["headers"]["x-opencode-session"] == "ses_case_abc"
    assert captured[1]["headers"]["x-opencode-session"] == "ses_case_abc"
    assert captured[2]["headers"]["x-opencode-session"] == "ses_case_other"
    assert captured[3]["headers"]["x-opencode-session"] == "ses_scout_default"
    assert captured[0]["body"]["model"] == "deepseek-v4.1-flash"
    assert captured[0]["body"]["response_format"] == {"type": "json_object"}


def test_openai_compatible_owned_client_disables_env_and_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_client = httpx.Client
    captured_kwargs: list[dict[str, Any]] = []

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                "usage": {},
            },
        )

    def fake_client(*args: Any, **kwargs: Any) -> httpx.Client:
        captured_kwargs.append(dict(kwargs))
        assert isinstance(kwargs.get("transport"), PinnedHTTPTransport)
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", fake_client)
    provider = OpenAICompatibleProvider(
        base_url="http://127.0.0.1:11434/v1",
        model="local-model",
        timeout=12.5,
    )
    response = provider.complete([{"role": "user", "content": "{}"}])
    assert response.content == "ok"
    assert captured_kwargs
    assert captured_kwargs[0]["trust_env"] is False
    assert captured_kwargs[0]["follow_redirects"] is False
    assert captured_kwargs[0]["timeout"] == 12.5


def test_openai_compatible_rejects_redirect_without_following() -> None:
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if len(requested) == 1:
            return httpx.Response(302, headers={"Location": "https://evil.test/steal"})
        raise AssertionError("redirect should not be followed")

    client = httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=True,
    )
    provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1",
        model="m",
        api_key="secret",
        client=client,
    )
    try:
        with pytest.raises(ProviderError, match="redirect"):
            provider.complete([{"role": "user", "content": "{}"}])
    finally:
        client.close()
    assert requested == ["https://example.test/v1/chat/completions"]


def test_openai_compatible_rejects_oversized_response() -> None:
    payload = b'{"choices":[]}' + b" " * 2_000_100

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "content-length": str(len(payload))},
            content=payload,
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1",
        model="m",
        client=client,
    )
    try:
        with pytest.raises(ProviderError, match="exceeds"):
            provider.complete([{"role": "user", "content": "{}"}])
    finally:
        client.close()


@pytest.mark.parametrize(
    "base_url",
    [
        "file:///etc",
        "ftp://example.test/v1",
        "https://user:pass@example.test/v1",
        "https://example.test/v1 bad",
    ],
)
def test_openai_compatible_rejects_unsafe_base_urls(base_url: str) -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        raise AssertionError("unsafe base URL must not be requested")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = OpenAICompatibleProvider(base_url=base_url, model="m", client=client)
    try:
        with pytest.raises(ProviderError):
            provider.complete([{"role": "user", "content": "{}"}])
    finally:
        client.close()
