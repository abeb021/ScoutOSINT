"""Provider adapter contracts."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import Field, JsonValue

from ..domain.base import NonEmptyStr, ScoutModel


class ProviderError(RuntimeError):
    """Normalized provider failure."""


class ProviderCapabilities(ScoutModel):
    tool_calling: bool = False
    json_schema: bool = False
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

    @abstractmethod
    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
    ) -> LLMResponse:
        """Return the next planner message for the supplied conversation."""
