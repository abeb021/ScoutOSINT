"""OpenAI-compatible chat-completions provider adapter."""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable
from typing import Any

import httpx

from ..security.pinned_http import PinnedHTTPTransport
from ..security.url_safety import provider_connection_validator, validate_provider_base_url
from .base import (
    SCOUT_PROVIDER_USER_AGENT,
    LLMProvider,
    LLMResponse,
    ProviderCapabilities,
    ProviderError,
    ProviderUsage,
    is_retryable_http_status,
    retry_settings,
)

_MAX_RESPONSE_BYTES = 2_000_000


def _validate_provider_endpoint(url: str) -> str:
    try:
        return validate_provider_base_url(url, field="provider endpoint URL")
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


class _RetryableProviderError(ProviderError):
    """Provider error that is safe to retry (transient status/network)."""


class OpenAICompatibleProvider(LLMProvider):
    name = "openai-compatible"

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: str = "",
        timeout: float = 60.0,
        input_cost_per_million: float = 0.0,
        output_cost_per_million: float = 0.0,
        json_mode: bool = True,
        client: httpx.Client | None = None,
        resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.input_cost_per_million = input_cost_per_million
        self.output_cost_per_million = output_cost_per_million
        self.json_mode = json_mode
        self._client = client
        self._resolver = resolver
        # OpenCode Go's DeepSeek gateway currently returns malformed tool-call
        # JSON when sent OpenAI's ``json_schema`` response_format, while plain
        # ``json_object`` works correctly. Keep structured output disabled for
        # that gateway and rely on Scout's local schema validation instead.
        self._opencode_gateway = "opencode.ai/inference/" in self.base_url.lower()
        json_schema_supported = json_mode and not self._opencode_gateway
        self.capabilities = ProviderCapabilities(
            tool_calling=False,
            json_schema=json_schema_supported,
            native_tool_calling=False,
            structured_outputs=json_schema_supported,
            streaming=False,
            usage_reporting=True,
            context_limit=None,
        )

    @classmethod
    def from_env(cls) -> OpenAICompatibleProvider | None:
        base_url = os.environ.get("SCOUT_LLM_BASE_URL", "").strip()
        model = os.environ.get("SCOUT_LLM_MODEL", "").strip()
        if not base_url or not model:
            return None
        try:
            validated_base_url = validate_provider_base_url(base_url)
        except ValueError as exc:
            raise ValueError(f"invalid SCOUT_LLM_BASE_URL: {exc}") from exc
        api_key = (
            os.environ.get("SCOUT_LLM_API_KEY", "").strip()
            or os.environ.get("DEEPSEEK_API_KEY", "").strip()
            or os.environ.get("OPENAI_API_KEY", "").strip()
        )
        return cls(
            base_url=validated_base_url,
            model=model,
            api_key=api_key,
            timeout=float(os.environ.get("SCOUT_LLM_TIMEOUT", "60")),
            input_cost_per_million=float(os.environ.get("SCOUT_LLM_INPUT_COST_PER_1M", "0")),
            output_cost_per_million=float(os.environ.get("SCOUT_LLM_OUTPUT_COST_PER_1M", "0")),
        )

    @staticmethod
    def _opencode_session_id(metadata: dict[str, Any] | None) -> str:
        if not isinstance(metadata, dict):
            return ""
        raw = str(
            metadata.get("opencode_session")
            or metadata.get("case_id")
            or metadata.get("run_id")
            or ""
        ).strip()
        if not raw:
            return ""
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._-")[:120]
        if not safe:
            return ""
        return safe if safe.startswith("ses_") else f"ses_{safe}"

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        endpoint = f"{self.base_url}/chat/completions"
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "User-Agent": SCOUT_PROVIDER_USER_AGENT,
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if "opencode.ai/inference/" in self.base_url.lower():
            # OpenCode Go requires a stable session header on every request;
            # use a deterministic fallback for smoke tests/callers without metadata.
            headers["x-opencode-session"] = (
                self._opencode_session_id(metadata) or "ses_scout_default"
            )
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0,
        }
        response_formats: list[dict[str, Any] | None] = []
        if self.json_mode:
            if response_schema is not None and not self._opencode_gateway:
                response_formats.append(
                    {
                        "type": "json_schema",
                        "json_schema": {
                            "name": "planner_action",
                            "schema": response_schema,
                            "strict": False,
                        },
                    }
                )
            response_formats.append({"type": "json_object"})
        response_formats.append(None)
        started = time.monotonic()
        max_retries, backoff = retry_settings()
        data: dict[str, Any] | None = None
        last_error: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                data = self._post(endpoint, headers, payload, response_formats=response_formats)
                break
            except httpx.TimeoutException as exc:
                last_error = exc
                if attempt < max_retries:
                    time.sleep(backoff * (2**attempt))
                    continue
                raise ProviderError(f"provider request timed out: {exc}") from exc
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt < max_retries:
                    time.sleep(backoff * (2**attempt))
                    continue
                raise ProviderError(f"provider request failed: {exc}") from exc
            except _RetryableProviderError as exc:
                last_error = exc
                if attempt < max_retries:
                    time.sleep(backoff * (2**attempt))
                    continue
                raise ProviderError(str(exc)) from exc
        if data is None:  # pragma: no cover - defensive
            raise ProviderError(f"provider request failed: {last_error}")
        latency = (time.monotonic() - started) * 1000.0
        try:
            choice = data["choices"][0]
            content = choice["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("provider returned an unexpected response shape") from exc
        if not isinstance(content, str):
            raise ProviderError("provider returned non-text content")
        usage_candidate = data.get("usage")
        usage_raw: dict[str, Any] = usage_candidate if isinstance(usage_candidate, dict) else {}
        input_tokens = int(usage_raw.get("prompt_tokens", 0) or 0)
        output_tokens = int(usage_raw.get("completion_tokens", 0) or 0)
        cost = (
            input_tokens * self.input_cost_per_million / 1_000_000
            + output_tokens * self.output_cost_per_million / 1_000_000
        )
        raw_redacted: dict[str, Any] = {
            "provider_response_id": data.get("id"),
            "reported_model": data.get("model"),
            "finish_reason": choice.get("finish_reason"),
            "usage": {
                "prompt_tokens": input_tokens,
                "completion_tokens": output_tokens,
            },
        }
        return LLMResponse(
            provider=self.name,
            model=str(data.get("model") or self.model),
            content=content,
            usage=ProviderUsage(
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cost_usd=cost,
            ),
            latency_ms=latency,
            raw_redacted=raw_redacted,
        )

    def _post(
        self,
        endpoint: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        *,
        response_formats: list[dict[str, Any] | None],
    ) -> dict[str, Any]:
        endpoint = _validate_provider_endpoint(endpoint)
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
        attempted = False
        data: Any = None
        try:
            for index, response_format in enumerate(response_formats):
                request_payload: dict[str, Any] = dict(payload)
                if response_format is None:
                    request_payload.pop("response_format", None)
                else:
                    request_payload["response_format"] = response_format
                attempted = True
                with client.stream(
                    "POST",
                    endpoint,
                    headers=headers,
                    json=request_payload,
                    follow_redirects=False,
                ) as response:
                    status_code = response.status_code
                    if 300 <= status_code < 400:
                        raise ProviderError(f"provider returned redirect HTTP {status_code}")
                    if status_code == 400 and index < len(response_formats) - 1:
                        continue
                    if status_code >= 400:
                        body = _read_bounded_body(response, ProviderError)
                        snippet = body.decode("utf-8", errors="replace")[:500]
                        if self.api_key:
                            snippet = snippet.replace(self.api_key, "[redacted]")
                        message = f"provider returned HTTP {status_code}: {snippet}"
                        if is_retryable_http_status(status_code):
                            raise _RetryableProviderError(message)
                        raise ProviderError(message)
                    body = _read_bounded_body(response, ProviderError)
                    data = json.loads(body)
                break
        finally:
            if owns_client:
                client.close()
        if not attempted:  # pragma: no cover - defensive
            raise ProviderError("provider request was not attempted")
        if not isinstance(data, dict):
            raise ProviderError("provider returned a non-object JSON response")
        return data
