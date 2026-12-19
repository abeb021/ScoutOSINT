from __future__ import annotations

import os

import httpx
import pytest

from scout.providers.base import ProviderError
from scout.providers.factory import provider_from_env
from scout.providers.openai_compatible import OpenAICompatibleProvider


def test_openai_provider_retries_transient_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCOUT_LLM_RETRY_BACKOFF", "0")
    calls = {"count": 0}

    def handler(_: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            return httpx.Response(503, text="temporarily unavailable")
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"action":"finish"}'}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1},
            },
        )

    provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1",
        model="m",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    response = provider.complete([{"role": "user", "content": "{}"}])
    assert response.content.startswith("{")
    assert calls["count"] == 2


def test_openai_provider_exhausts_retries_then_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCOUT_LLM_MAX_RETRIES", "1")
    monkeypatch.setenv("SCOUT_LLM_RETRY_BACKOFF", "0")
    calls = {"count": 0}

    def handler(_: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(500, text="boom")

    provider = OpenAICompatibleProvider(
        base_url="https://example.test/v1",
        model="m",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(ProviderError, match="HTTP 500"):
        provider.complete([{"role": "user", "content": "{}"}])
    assert calls["count"] == 2


@pytest.mark.skipif(
    os.environ.get("SCOUT_RUN_REAL_PROVIDER_SMOKE") != "1",
    reason="opt-in real provider smoke test (set SCOUT_RUN_REAL_PROVIDER_SMOKE=1)",
)
def test_real_provider_smoke_opt_in() -> None:
    provider = provider_from_env()
    if provider.name == "demo":
        pytest.skip("no real provider configured")
    response = provider.complete(
        [
            {
                "role": "user",
                "content": 'Return exactly the JSON object {"action":"finish","summary":"ok"}.',
            }
        ]
    )
    assert "action" in response.content
