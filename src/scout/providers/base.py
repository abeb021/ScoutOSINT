"""Provider adapter contracts."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from typing import Any

from pydantic import Field, JsonValue

from ..domain.base import NonEmptyStr, ScoutModel

SCOUT_PROVIDER_USER_AGENT = "ScoutOSINT/0.2 (+local-research-harness)"


class ProviderError(RuntimeError):
    """Normalized provider failure."""


def retry_settings() -> tuple[int, float]:
    """Return (max_retries, base_backoff_seconds) from environment."""

    raw_retries = os.environ.get("SCOUT_LLM_MAX_RETRIES", "2").strip()
    raw_backoff = os.environ.get("SCOUT_LLM_RETRY_BACKOFF", "0.1").strip()
    try:
        max_retries = max(0, int(raw_retries))
    except ValueError:
        max_retries = 2
    try:
        backoff = max(0.0, float(raw_backoff))
    except ValueError:
        backoff = 0.1
    return max_retries, backoff


def is_retryable_http_status(status_code: int) -> bool:
    return status_code in {408, 409, 425, 429, 500, 502, 503, 504, 529}


class ProviderCapabilities(ScoutModel):
    tool_calling: bool = False
    json_schema: bool = False
    native_tool_calling: bool = False
    structured_outputs: bool = False
    streaming: bool = False
    usage_reporting: bool = True
    context_limit: int | None = None


class ProviderUsage(ScoutModel):
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class LLMResponse(ScoutModel):
    provider: NonEmptyStr
    model: NonEmptyStr
    content: str
    usage: ProviderUsage = Field(default_factory=ProviderUsage)
    latency_ms: float = Field(default=0.0, ge=0.0)
    raw_redacted: dict[str, JsonValue] = Field(default_factory=dict)


class LLMProvider(ABC):
    """Planner-facing model provider."""

    name: str = "base"
    model: str = "unknown"
    capabilities: ProviderCapabilities = ProviderCapabilities()

    def close(self) -> None:
        """Release any provider-owned temporary clients/resources (default no-op)."""

        return None

    @abstractmethod
    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        """Return the next planner message for the supplied conversation."""
