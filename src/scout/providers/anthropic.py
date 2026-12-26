"""Native Anthropic Messages API provider adapter."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from typing import Any

import httpx

from ..providers.base import (
    LLMProvider,
    LLMResponse,
    ProviderCapabilities,
    ProviderError,
    ProviderUsage,
    is_retryable_http_status,
    retry_settings,
)
from ..security.pinned_http import PinnedHTTPTransport
from ..security.url_safety import provider_connection_validator, validate_provider_base_url

_MAX_RESPONSE_BYTES = 2_000_000


def _validate_provider_endpoint(url: str) -> str:
    try:
        return validate_provider_base_url(url, field="anthropic provider endpoint URL")
    except ValueError as exc:
        raise ProviderError(str(exc)) from exc


def _read_bounded_body(
    response: httpx.Response,
    error_factory: Callable[[str], Exception],
    *,
    max_bytes: int = _MAX_RESPONSE_BYTES,
) -> bytes:
    declared = response.headers.get("content-length")
    if declared is not None and declared.strip().isdigit():
        if int(declared.strip()) > max_bytes:
            raise error_factory(f"provider response exceeds {max_bytes} byte limit")
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise error_factory(f"provider response exceeds {max_bytes} byte limit")
        chunks.append(chunk)
    return b"".join(chunks)


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(
        self,
        *,
        model: str,
        api_key: str,
        base_url: str = "https://api.anthropic.com",
        timeout: float = 60.0,
        max_tokens: int = 2048,
        input_cost_per_million: float = 0.0,
        output_cost_per_million: float = 0.0,
        client: httpx.Client | None = None,
        resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self.model = model
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_tokens = max_tokens
        self.input_cost_per_million = input_cost_per_million
        self.output_cost_per_million = output_cost_per_million
        self._client = client
        self._resolver = resolver
        self.capabilities = ProviderCapabilities(
            tool_calling=False,
            json_schema=False,
            native_tool_calling=True,
            structured_outputs=True,
            streaming=False,
            usage_reporting=True,
            context_limit=None,
        )

    @classmethod
    def from_env(cls) -> AnthropicProvider | None:
        if os.environ.get("SCOUT_LLM_PROVIDER", "").strip().lower() != "anthropic":
            return None
        model = (
            os.environ.get("SCOUT_LLM_MODEL", "").strip()
            or os.environ.get("ANTHROPIC_MODEL", "").strip()
        )
        api_key = (
            os.environ.get("SCOUT_LLM_API_KEY", "").strip()
            or os.environ.get("ANTHROPIC_API_KEY", "").strip()
        )
        if not model or not api_key:
            return None
        raw_base_url = os.environ.get("SCOUT_ANTHROPIC_BASE_URL", "https://api.anthropic.com")
        try:
            base_url = validate_provider_base_url(raw_base_url)
        except ValueError as exc:
            raise ValueError(f"invalid SCOUT_ANTHROPIC_BASE_URL: {exc}") from exc
        return cls(
            model=model,
            api_key=api_key,
            base_url=base_url,
            timeout=float(os.environ.get("SCOUT_LLM_TIMEOUT", "60")),
            max_tokens=int(os.environ.get("SCOUT_ANTHROPIC_MAX_TOKENS", "2048")),
            input_cost_per_million=float(os.environ.get("SCOUT_LLM_INPUT_COST_PER_1M", "0")),
            output_cost_per_million=float(os.environ.get("SCOUT_LLM_OUTPUT_COST_PER_1M", "0")),
        )

    @staticmethod
    def _post_once(
        client: httpx.Client,
        endpoint: str,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> tuple[int, bytes]:
        endpoint = _validate_provider_endpoint(endpoint)
        with client.stream(
            "POST",
            endpoint,
            headers=headers,
            json=payload,
            follow_redirects=False,
        ) as response:
            status_code = response.status_code
            if 300 <= status_code < 400:
                raise ProviderError(f"anthropic provider returned redirect HTTP {status_code}")
            body = _read_bounded_body(response, ProviderError)
        return status_code, body

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        system_parts = [str(m.get("content", "")) for m in messages if m.get("role") == "system"]
        conversation = [
            {
                "role": "assistant" if m.get("role") == "assistant" else "user",
                "content": str(m.get("content", "")),
            }
            for m in messages
            if m.get("role") in {"user", "assistant"}
        ]
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": 0,
            "messages": conversation,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        tool_fallback_available = False
        if response_schema is not None:
            payload["tools"] = [
                {
                    "name": "emit_planner_action",
                    "description": "Emit one Scout planner action conforming to the schema.",
                    "input_schema": response_schema,
                }
            ]
            payload["tool_choice"] = {"type": "tool", "name": "emit_planner_action"}
            tool_fallback_available = True
        endpoint = f"{self.base_url}/v1/messages"
        headers = {
            "Content-Type": "application/json",
            "anthropic-version": "2023-06-01",
            "x-api-key": self.api_key,
        }
        started = time.monotonic()
        client = self._client
        owns_client = client is None
        if client is None:
            client = httpx.Client(
                timeout=self.timeout,
                follow_redirects=False,
                trust_env=False,
                transport=PinnedHTTPTransport(
                    provider_connection_validator(resolver=self._resolver)
                ),
            )
        max_retries, backoff = retry_settings()
        data: Any = None
        try:
            for attempt in range(max_retries + 1):
                try:
                    status_code, body = self._post_once(client, endpoint, headers, payload)
                    if status_code == 400 and tool_fallback_available:
                        tool_fallback_available = False
                        payload = {
                            key: value
                            for key, value in payload.items()
                            if key not in {"tools", "tool_choice"}
                        }
                        status_code, body = self._post_once(client, endpoint, headers, payload)
                    if status_code >= 400:
                        snippet = body.decode("utf-8", errors="replace")[:500]
                        if self.api_key:
                            snippet = snippet.replace(self.api_key, "[redacted]")
                        message = f"anthropic provider returned HTTP {status_code}: {snippet}"
                        if is_retryable_http_status(status_code):
                            if attempt < max_retries:
                                time.sleep(backoff * (2**attempt))
                                continue
                        raise ProviderError(message)
                    data = json.loads(body)
                    break
                except httpx.TimeoutException as exc:
                    if attempt < max_retries:
                        time.sleep(backoff * (2**attempt))
                        continue
                    raise ProviderError(f"provider request timed out: {exc}") from exc
                except httpx.HTTPError as exc:
                    if attempt < max_retries:
                        time.sleep(backoff * (2**attempt))
                        continue
                    raise ProviderError(f"provider request failed: {exc}") from exc
        finally:
            if owns_client:
                client.close()
        latency = (time.monotonic() - started) * 1000.0
        if not isinstance(data, dict):
            raise ProviderError("provider returned a non-object JSON response")
        blocks = data.get("content", [])
        texts: list[str] = []
        tool_input: dict[str, Any] | None = None
        if isinstance(blocks, list):
            for block in blocks:
                if not isinstance(block, dict):
                    continue
                if (
                    block.get("type") == "tool_use"
                    and block.get("name") == "emit_planner_action"
                    and isinstance(block.get("input"), dict)
                    and tool_input is None
                ):
                    tool_input = block["input"]
                    continue
                if block.get("type") == "text":
                    text = block.get("text")
                    if isinstance(text, str):
                        texts.append(text)
        tool_use_used = tool_input is not None
        if tool_input is not None:
            content = json.dumps(tool_input, sort_keys=True)
        else:
            content = "\n".join(texts).strip()
        if not content:
            raise ProviderError("provider returned no text content")
        usage_raw = data.get("usage")
        usage_dict: dict[str, Any] = usage_raw if isinstance(usage_raw, dict) else {}
        input_tokens = int(usage_dict.get("input_tokens", 0) or 0)
        output_tokens = int(usage_dict.get("output_tokens", 0) or 0)
        cost = (
            input_tokens * self.input_cost_per_million / 1_000_000
            + output_tokens * self.output_cost_per_million / 1_000_000
        )
        raw_redacted: dict[str, Any] = {
            "provider_response_id": data.get("id"),
            "reported_model": data.get("model"),
            "stop_reason": data.get("stop_reason"),
            "tool_use": tool_use_used,
            "usage": {
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
            },
        }
        return LLMResponse(
            provider=self.name,
            model=str(data.get("model") or self.model),
            content=content,
            usage=ProviderUsage(
                input_tokens=input_tokens, output_tokens=output_tokens, cost_usd=cost
            ),
            latency_ms=latency,
            raw_redacted=raw_redacted,
        )
