"""Persistent run and approval records."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field, JsonValue

from ..domain.base import NonEmptyStr, ScoutModel, Sha256Hex, UtcDatetime, utc_now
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


class WatchlistRecord(ScoutModel):
    """A local, opt-in monitoring watchlist definition and latest check summary."""

    id: NonEmptyStr
    name: NonEmptyStr
    selector: NonEmptyStr
    question: NonEmptyStr
    playbook: NonEmptyStr = "auto"
    mode: AutonomyMode = AutonomyMode.RESTRICTED
    scope: NonEmptyStr | None = None
    authorization: NonEmptyStr | None = None
    provider_profile: NonEmptyStr | None = None
    model: NonEmptyStr | None = None
    max_steps: int = Field(default=12, ge=1, le=100)
    budget: RunBudget | None = None
    interval_seconds: int | None = Field(default=None, ge=1, le=2_592_000)
    enabled: bool = True
    created_at: UtcDatetime = Field(default_factory=utc_now)
    updated_at: UtcDatetime = Field(default_factory=utc_now)
    last_checked_at: UtcDatetime | None = None
    last_run_id: NonEmptyStr | None = None
    last_case_id: NonEmptyStr | None = None
    last_run_status: RunStatus | None = None
    last_error: str | None = None
    last_fingerprint: Sha256Hex | None = None
    last_change_at: UtcDatetime | None = None
    last_change_summary: str | None = None
    change_count: int = Field(default=0, ge=0)


class WatchlistRunRecord(ScoutModel):
    """One watchlist check mapped to an underlying investigation run."""

    id: NonEmptyStr
    watchlist_id: NonEmptyStr
    case_id: NonEmptyStr
    run_id: NonEmptyStr
    status: RunStatus = RunStatus.RUNNING
    fingerprint: Sha256Hex | None = None
    snapshot: dict[str, JsonValue] = Field(default_factory=dict)
    changed: bool = False
    baseline: bool = False
    unknown_suppressed: int = Field(default=0, ge=0)
    unavailable_sources: list[str] = Field(default_factory=list)
    change_id: NonEmptyStr | None = None
    change_summary: dict[str, JsonValue] = Field(default_factory=dict)
    error: str | None = None
    created_at: UtcDatetime = Field(default_factory=utc_now)
    updated_at: UtcDatetime = Field(default_factory=utc_now)
    started_at: UtcDatetime | None = None
    finished_at: UtcDatetime | None = None


class WatchlistChangeRecord(ScoutModel):
    """Stored delta between two completed watchlist checks."""

    id: NonEmptyStr
    watchlist_id: NonEmptyStr
    run_id: NonEmptyStr
    case_id: NonEmptyStr
    previous_fingerprint: Sha256Hex | None = None
    fingerprint: Sha256Hex
    baseline: bool = False
    changed: bool = False
    unknown_suppressed: int = Field(default=0, ge=0)
    unavailable_sources: list[str] = Field(default_factory=list)
    added_evidence: list[dict[str, JsonValue]] = Field(default_factory=list)
    changed_evidence: list[dict[str, JsonValue]] = Field(default_factory=list)
    removed_evidence: list[dict[str, JsonValue]] = Field(default_factory=list)
    added_findings: list[dict[str, JsonValue]] = Field(default_factory=list)
    changed_findings: list[dict[str, JsonValue]] = Field(default_factory=list)
    removed_findings: list[dict[str, JsonValue]] = Field(default_factory=list)
    added_entities: list[dict[str, JsonValue]] = Field(default_factory=list)
    changed_entities: list[dict[str, JsonValue]] = Field(default_factory=list)
    removed_entities: list[dict[str, JsonValue]] = Field(default_factory=list)
    summary: str = ""
    created_at: UtcDatetime = Field(default_factory=utc_now)
