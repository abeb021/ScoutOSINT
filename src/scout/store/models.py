"""Persistent run and approval records."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field, JsonValue

from ..domain.base import NonEmptyStr, ScoutModel, UtcDatetime, utc_now
from ..domain.policy import AutonomyMode, ToolPolicyRule


class RunStatus(StrEnum):
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    PAUSED = "paused"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    FAILED = "failed"


class RunBudget(ScoutModel):
    max_tool_calls: int = Field(default=12, ge=1)
    max_tokens: int = Field(default=120_000, ge=1)
    max_cost_usd: float = Field(default=5.0, ge=0.0)
    max_seconds: float = Field(default=300.0, ge=0.0)


class RunRecord(ScoutModel):
    id: NonEmptyStr
    case_id: NonEmptyStr
    playbook: NonEmptyStr = "person_username"
    mode: AutonomyMode = AutonomyMode.RESTRICTED
    status: RunStatus = RunStatus.RUNNING
    max_steps: int = Field(default=12, ge=1, le=100)
    budget: RunBudget = Field(default_factory=RunBudget)
    rules: list[ToolPolicyRule] = Field(default_factory=list)
    checkpoint: dict[str, JsonValue] = Field(default_factory=dict)
    parent_run_id: NonEmptyStr | None = None
    branch_id: NonEmptyStr | None = None
    provider_profile: NonEmptyStr | None = None
    provider_name: str | None = None
    model_name: str | None = None
    error: str | None = None
    created_at: UtcDatetime = Field(default_factory=utc_now)
    started_at: UtcDatetime | None = None
    ended_at: UtcDatetime | None = None


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"


class ApprovalRecord(ScoutModel):
    id: NonEmptyStr
    case_id: NonEmptyStr
    run_id: NonEmptyStr
    tool_id: NonEmptyStr
    tool_name: NonEmptyStr
    arguments: dict[str, JsonValue] = Field(default_factory=dict)
    rationale: str | None = None
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at: UtcDatetime = Field(default_factory=utc_now)
    resolved_at: UtcDatetime | None = None
    resolved_by: str | None = None
    resolution_note: str | None = None
