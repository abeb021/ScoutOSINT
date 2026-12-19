"""Deterministic policy evaluation before tool calls."""

from __future__ import annotations

from collections.abc import Sequence

from ..domain.policy import (
    AutonomyMode,
    PolicyAction,
    PolicyDecision,
    PolicyDecisionType,
    ToolPolicyRule,
)
from ..domain.tools import NoiseLevel, ToolClass, ToolManifest


class PolicyEngine:
    """Evaluate allow / ask / deny decisions outside the model."""

    def evaluate(
        self,
        tool: ToolManifest,
        mode: AutonomyMode,
        rules: Sequence[ToolPolicyRule] = (),
        *,
        budget_exceeded: bool = False,
        rate_limit_exceeded: bool = False,
        run_id: str | None = None,
        risk_reasons: Sequence[str] = (),
    ) -> PolicyDecision:
        if budget_exceeded:
            return PolicyDecision(
                tool_id=tool.id,
                decision=PolicyDecisionType.BUDGET_EXCEEDED,
                reason="run budget exceeded",
                run_id=run_id,
            )
        if rate_limit_exceeded:
            reason = "tool rate limit exceeded"
            if tool.rate_limit is not None:
                reason = (
                    f"tool rate limit exceeded: max {tool.rate_limit.max_calls} calls "
                    f"per {tool.rate_limit.per_seconds}s"
                )
            return PolicyDecision(
                tool_id=tool.id,
                decision=PolicyDecisionType.RATE_LIMITED,
                reason=reason,
                run_id=run_id,
            )

        rule = self._match_rule(tool, rules)
        if rule is not None and rule.action is PolicyAction.DENY:
            return PolicyDecision(
                tool_id=tool.id,
                decision=PolicyDecisionType.DENY,
                reason="explicit deny rule",
                run_id=run_id,
                matched_rule_id=tool.id,
            )
        if rule is not None and rule.action is PolicyAction.ASK:
            return PolicyDecision(
                tool_id=tool.id,
                decision=PolicyDecisionType.NEEDS_APPROVAL,
                reason="explicit ask rule requires analyst approval",
                run_id=run_id,
                matched_rule_id=tool.id,
            )

        active_risk_reasons = [
            str(reason).strip() for reason in risk_reasons if str(reason).strip()
        ]
        if active_risk_reasons and mode is AutonomyMode.RESTRICTED:
            return PolicyDecision(
                tool_id=tool.id,
                decision=PolicyDecisionType.NEEDS_APPROVAL,
                reason="suspicious URL requires approval: " + "; ".join(active_risk_reasons),
                run_id=run_id,
            )

        if mode is AutonomyMode.UNRESTRICTED:
            return PolicyDecision(
                tool_id=tool.id,
                decision=PolicyDecisionType.ALLOW,
                reason="unrestricted mode",
                run_id=run_id,
            )

        if rule is not None and rule.action is PolicyAction.ALLOW:
            return PolicyDecision(
                tool_id=tool.id,
                decision=PolicyDecisionType.ALLOW,
                reason="explicit allow rule",
                run_id=run_id,
                matched_rule_id=tool.id,
            )

        if tool.tool_class is ToolClass.PASSIVE and tool.noise_level in {
            NoiseLevel.NONE,
            NoiseLevel.LOW,
        }:
            return PolicyDecision(
                tool_id=tool.id,
                decision=PolicyDecisionType.ALLOW,
                reason="passive low-noise tool allowed by default",
                run_id=run_id,
            )

        return PolicyDecision(
            tool_id=tool.id,
            decision=PolicyDecisionType.NEEDS_APPROVAL,
            reason="active or noisy tool requires approval in restricted mode",
            run_id=run_id,
        )

    @staticmethod
    def _match_rule(tool: ToolManifest, rules: Sequence[ToolPolicyRule]) -> ToolPolicyRule | None:
        for rule in reversed(list(rules)):
            if rule.tool_id in {tool.id, tool.name}:
                return rule
        return None
