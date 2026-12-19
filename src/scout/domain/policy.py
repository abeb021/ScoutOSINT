"""Policy contracts for tool governance and autonomy configuration."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from .base import NonEmptyStr, ScoutModel, UtcDatetime, utc_now


class AutonomyMode(StrEnum):
    """Run-level autonomy posture."""

    RESTRICTED = "restricted"
    UNRESTRICTED = "unrestricted"


class PolicyAction(StrEnum):
    """Per-tool rule action configured by an analyst."""

    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class PolicyDecisionType(StrEnum):
    """Outcome of evaluating policy before a tool call."""

    ALLOW = "allow"
    NEEDS_APPROVAL = "needs_approval"
    DENY = "deny"
    BUDGET_EXCEEDED = "budget_exceeded"
    RATE_LIMITED = "rate_limited"


class ToolPolicyRule(ScoutModel):
    """Analyst-configured rule for one tool."""

    tool_id: NonEmptyStr
    action: PolicyAction


class PolicyDecision(ScoutModel):
    """Recorded policy evaluation for a requested action."""

    tool_id: NonEmptyStr
    decision: PolicyDecisionType
    reason: NonEmptyStr
    run_id: NonEmptyStr | None = None
    matched_rule_id: NonEmptyStr | None = None
    created_at: UtcDatetime = Field(default_factory=utc_now)
