"""External MCP tool manifest contracts."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field, JsonValue

from .base import NonEmptyStr, ScoutModel


class ToolClass(StrEnum):
    """Whether a tool is passive (read-only/quiet) or active (touches target/network noisily)."""

    PASSIVE = "passive"
    ACTIVE = "active"


class NoiseLevel(StrEnum):
    """Expected observable noise level of invoking a tool."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ToolCost(ScoutModel):
    """Declared cost model for a tool invocation."""

    currency: NonEmptyStr = "USD"
    per_call: float = Field(default=0.0, ge=0)
    notes: str | None = None


class RateLimit(ScoutModel):
    """Declared rate limit for a tool."""

    max_calls: int = Field(gt=0)
    per_seconds: int = Field(gt=0)


class ToolManifest(ScoutModel):
    """Registry entry describing one externally configured MCP tool."""

    id: NonEmptyStr
    server_id: NonEmptyStr
    name: NonEmptyStr
    description: NonEmptyStr
    input_schema: dict[str, JsonValue]
    output_schema: dict[str, JsonValue]
    tool_class: ToolClass
    noise_level: NoiseLevel
    cost_model: ToolCost = Field(default_factory=ToolCost)
    rate_limit: RateLimit | None = None
    auth_requirements: list[NonEmptyStr] = Field(default_factory=list)
    retention_notes: str | None = None
    expected_latency_ms: int | None = Field(default=None, ge=0)
    parser_version: NonEmptyStr | None = None
    output_validator: NonEmptyStr | None = None
