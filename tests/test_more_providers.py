from __future__ import annotations

import json
import sys
from typing import Any

import httpx
import pytest

from scout.providers.anthropic import AnthropicProvider
from scout.providers.base import ProviderError
from scout.providers.command import CommandProvider, OpenCodeProvider
from scout.providers.demo import DemoProvider
from scout.providers.factory import provider_from_env
from scout.providers.openai_compatible import OpenAICompatibleProvider
from scout.security.pinned_http import PinnedHTTPTransport


def test_anthropic_provider_request_and_response() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append({"headers": dict(request.headers), "body": body})
        return httpx.Response(
            200,
            json={
                "id": "msg_1",
                "model": "claude-test",
                "content": [{"type": "text", "text": '{"action":"finish"}'}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 20, "output_tokens": 10},
            },
        )

    provider = AnthropicProvider(
        model="claude-test",
        api_key="anthropic-key",
        timeout=10,
        input_cost_per_million=1.0,
        output_cost_per_million=2.0,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    response = provider.complete(
        [
            {"role": "system", "content": "system prompt"},
            {"role": "user", "content": "user prompt"},
        ]
    )
    assert response.content == '{"action":"finish"}'
    assert response.usage.input_tokens == 20
    assert response.usage.output_tokens == 10
    assert response.usage.cost_usd == pytest.approx(0.00004)
    assert "anthropic-key" not in json.dumps(response.raw_redacted)
    assert captured[0]["headers"]["x-api-key"] == "anthropic-key"
    assert captured[0]["headers"]["anthropic-version"] == "2023-06-01"
    assert captured[0]["body"]["system"] == "system prompt"
    assert captured[0]["body"]["messages"] == [{"role": "user", "content": "user prompt"}]


def test_anthropic_provider_error_and_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    provider = AnthropicProvider(
        model="claude-test",
        api_key="k",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(ProviderError, match="HTTP 500"):
        provider.complete([{"role": "user", "content": "hi"}])

    monkeypatch.setenv("SCOUT_LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("SCOUT_LLM_MODEL", "claude-env")
    monkeypatch.setenv("SCOUT_LLM_API_KEY", "env-key")
    loaded = AnthropicProvider.from_env()
    assert loaded is not None
    assert loaded.model == "claude-env"


def test_command_provider_placeholder_and_stdin() -> None:
    script = (
        "import sys; prompt=sys.argv[1]; assert 'USER' in prompt; print('{\"action\":\"finish\"}')"
    )
    provider = CommandProvider(
        command=[sys.executable, "-c", script, "{prompt}"],
        model="test-cmd",
    )
    response = provider.complete([{"role": "user", "content": "hello"}])
    assert response.content == '{"action":"finish"}'
    assert response.provider == "command"

    stdin_script = (
        "import sys; data=sys.stdin.read(); "
        "print('{\"ok\":' + ('true' if 'hello' in data else 'false') + '}')"
    )
    stdin_provider = CommandProvider(command=[sys.executable, "-c", stdin_script])
    response2 = stdin_provider.complete([{"role": "user", "content": "hello"}])
    assert response2.content == '{"ok":true}'

    bad_provider = CommandProvider(command=[sys.executable, "-c", "import sys; sys.exit(3)"])
    with pytest.raises(ProviderError, match="exited with code 3"):
        bad_provider.complete([{"role": "user", "content": "hello"}])

    missing_provider = CommandProvider(command=["definitely-not-a-real-command-xyz"])
    with pytest.raises(ProviderError, match="not found"):
        missing_provider.complete([{"role": "user", "content": "hello"}])


def test_opencode_provider_and_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "SCOUT_LLM_PROVIDER",
        "SCOUT_LLM_BASE_URL",
        "SCOUT_LLM_MODEL",
        "SCOUT_LLM_API_KEY",
        "SCOUT_OPENCODE_COMMAND",
    ):
        monkeypatch.delenv(key, raising=False)
    assert isinstance(provider_from_env(), DemoProvider)

    script = 'import sys; print(\'{"action":"finish"}\')'
    monkeypatch.setenv("SCOUT_LLM_PROVIDER", "opencode")
    monkeypatch.setenv(
        "SCOUT_OPENCODE_COMMAND",
        f'{sys.executable} -c "{script}" {{prompt}}',
    )
    monkeypatch.setenv("SCOUT_LLM_MODEL", "opencode-test")
    opencode = OpenCodeProvider.from_env()
    assert opencode is not None
    assert opencode.name == "opencode"
    assert opencode.complete([{"role": "user", "content": "hello"}]).content.startswith("{")
    factory_provider = provider_from_env()
    assert isinstance(factory_provider, OpenCodeProvider)

    monkeypatch.delenv("SCOUT_LLM_PROVIDER", raising=False)
    monkeypatch.setenv("SCOUT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("SCOUT_LLM_BASE_URL", "https://example.test/v1")
    monkeypatch.setenv("SCOUT_LLM_MODEL", "m")
    monkeypatch.setenv("SCOUT_LLM_API_KEY", "k")
    assert isinstance(provider_from_env(), OpenAICompatibleProvider)

    monkeypatch.setenv("SCOUT_LLM_PROVIDER", "mystery")
    with pytest.raises(ValueError, match="unknown SCOUT_LLM_PROVIDER"):
        provider_from_env()


def test_opencode_provider_parses_json_events_and_model_placeholder() -> None:
    script = (
        "import json, sys\n"
        "assert sys.argv[1] == 'provider/model'\n"
        "assert 'USER' in sys.argv[2]\n"
        "print(json.dumps({'type': 'step_start'}))\n"
        "print(json.dumps({'type': 'text', 'part': {'type': 'text', "
        '\'text\': \'{"action":"finish","summary":"ok"}\'}}))\n'
        "print(json.dumps({'type': 'step_finish'}))\n"
    )
    provider = OpenCodeProvider(
        command=[sys.executable, "-c", script, "{model}", "{prompt}"],
        model="provider/model",
    )
    response = provider.complete([{"role": "user", "content": "hello"}])
    assert response.content == '{"action":"finish","summary":"ok"}'
    assert response.provider == "opencode"
    assert response.model == "provider/model"

    error_script = "import json\nprint(json.dumps({'type': 'error', 'message': 'auth required'}))\n"
    error_provider = OpenCodeProvider(
        command=[sys.executable, "-c", error_script, "{prompt}"],
        model="provider/model",
    )
    with pytest.raises(ProviderError, match="auth required"):
        error_provider.complete([{"role": "user", "content": "hello"}])


def test_anthropic_provider_owned_client_disables_env_and_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_client = httpx.Client
    captured_kwargs: list[dict[str, Any]] = []

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "msg_1",
                "model": "claude-local",
                "content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": 1, "output_tokens": 2},
            },
        )

    def fake_client(*args: Any, **kwargs: Any) -> httpx.Client:
        captured_kwargs.append(dict(kwargs))
        assert isinstance(kwargs.get("transport"), PinnedHTTPTransport)
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", fake_client)
    provider = AnthropicProvider(
        model="claude-local",
        api_key="k",
        base_url="http://127.0.0.1:11434",
        timeout=14.5,
    )
    response = provider.complete([{"role": "user", "content": "hi"}])
    assert response.content == "ok"
    assert captured_kwargs
    assert captured_kwargs[0]["trust_env"] is False
    assert captured_kwargs[0]["follow_redirects"] is False
    assert captured_kwargs[0]["timeout"] == 14.5


def test_anthropic_provider_rejects_redirect_without_following() -> None:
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
    provider = AnthropicProvider(
        model="claude-test",
        api_key="k",
        client=client,
    )
    try:
        with pytest.raises(ProviderError, match="redirect"):
            provider.complete([{"role": "user", "content": "hi"}])
    finally:
        client.close()
    assert requested == ["https://api.anthropic.com/v1/messages"]


def test_anthropic_provider_rejects_oversized_response() -> None:
    payload = b'{"content":[]}' + b" " * 2_000_100

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "content-length": str(len(payload))},
            content=payload,
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = AnthropicProvider(
        model="claude-test",
        api_key="k",
        client=client,
    )
    try:
        with pytest.raises(ProviderError, match="exceeds"):
            provider.complete([{"role": "user", "content": "hi"}])
    finally:
        client.close()


@pytest.mark.parametrize(
    "base_url",
    [
        "file:///etc",
        "ftp://example.test",
        "https://user:pass@example.test",
        "https://example.test bad",
    ],
)
def test_anthropic_provider_rejects_unsafe_base_urls(base_url: str) -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        raise AssertionError("unsafe base URL must not be requested")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = AnthropicProvider(
        model="claude-test",
        api_key="k",
        base_url=base_url,
        client=client,
    )
    try:
        with pytest.raises(ProviderError):
            provider.complete([{"role": "user", "content": "hi"}])
    finally:
        client.close()
