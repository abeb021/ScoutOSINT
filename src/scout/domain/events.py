"""Append-only event envelope contracts."""

from __future__ import annotations

from enum import StrEnum

from pydantic import ConfigDict, Field, JsonValue

from .base import Actor, NonEmptyStr, ScoutModel, Sha256Hex, UtcDatetime, utc_now


class EventType(StrEnum):
    CASE_CREATED = "case_created"
    USER_MESSAGE = "user_message"
    SCOPE_SET = "scope_set"
    RUN_STARTED = "run_started"
    RUN_PAUSED = "run_paused"
    RUN_RESUMED = "run_resumed"
    RUN_CANCELLED = "run_cancelled"
    RUN_STEERED = "run_steered"
    BRANCH_FORKED = "branch_forked"
    BRANCH_MERGED = "branch_merged"
    BRANCH_MERGE_FAILED = "branch_merge_failed"
    PLAN_UPDATED = "plan_updated"
    MODEL_TURN = "model_turn"
    CONTEXT_COMPACTED = "context_compacted"
    NODE_ADDED = "node_added"
    NODE_UPDATED = "node_updated"
    NODE_REMOVED = "node_removed"
    EDGE_ADDED = "edge_added"
    EDGE_UPDATED = "edge_updated"
    EDGE_REMOVED = "edge_removed"
    ENTITY_MERGED = "entity_merged"
    TOOL_CALL_REQUESTED = "tool_call_requested"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_RESOLVED = "approval_resolved"
    TOOL_CALL_APPROVED = "tool_call_approved"
    TOOL_CALL_DENIED = "tool_call_denied"
    TOOL_CALL_EXECUTED = "tool_call_executed"
    EVIDENCE_STORED = "evidence_stored"
    EVIDENCE_PRUNED = "evidence_pruned"
    ATTACHMENT_STORED = "attachment_stored"
    ATTACHMENT_ANALYZED = "attachment_analyzed"
    FINDING_PROPOSED = "finding_proposed"
    FINDING_CONFIRMED = "finding_confirmed"
    FINDING_REJECTED = "finding_rejected"
    CONTRADICTION_RECORDED = "contradiction_recorded"
    GAP_RECORDED = "gap_recorded"
    REPORT_GENERATED = "report_generated"
    RUN_COMPLETED = "run_completed"
    ANALYST_DECISION = "analyst_decision"
    WATCHLIST_RUN = "watchlist_run"
    WATCHLIST_CHANGE = "watchlist_change"


class EventEnvelope(ScoutModel):
    """Immutable event appended to a case's append-only log."""

    model_config = ConfigDict(frozen=True)

    id: NonEmptyStr
    case_id: NonEmptyStr
    run_id: NonEmptyStr | None = None
    branch_id: NonEmptyStr | None = None
    seq: int = Field(ge=1)
    type: EventType
    actor: Actor
    timestamp: UtcDatetime = Field(default_factory=utc_now)
    payload: dict[str, JsonValue] = Field(default_factory=dict)
    prev_hash: Sha256Hex | None = None
    event_hash: Sha256Hex | None = None
