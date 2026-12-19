from __future__ import annotations

from scout.domain.policy import (
    AutonomyMode,
    PolicyAction,
    PolicyDecisionType,
    ToolPolicyRule,
)
from scout.domain.tools import NoiseLevel, ToolClass, ToolManifest
from scout.policy.engine import PolicyEngine

ENGINE = PolicyEngine()


def _manifest(tool_class: ToolClass, noise: NoiseLevel) -> ToolManifest:
    return ToolManifest(
        id=f"fixture.{tool_class.value}_{noise.value}",
        server_id="fixture",
        name=f"{tool_class.value}_{noise.value}",
        description="test tool",
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        tool_class=tool_class,
        noise_level=noise,
    )


def test_restricted_defaults_allow_passive_low_noise() -> None:
    passive = _manifest(ToolClass.PASSIVE, NoiseLevel.NONE)
    decision = ENGINE.evaluate(passive, AutonomyMode.RESTRICTED)
    assert decision.decision is PolicyDecisionType.ALLOW
    assert "passive" in decision.reason


def test_restricted_defaults_require_approval_for_active_or_noisy() -> None:
    for manifest in [
        _manifest(ToolClass.ACTIVE, NoiseLevel.NONE),
        _manifest(ToolClass.PASSIVE, NoiseLevel.HIGH),
    ]:
        decision = ENGINE.evaluate(manifest, AutonomyMode.RESTRICTED)
        assert decision.decision is PolicyDecisionType.NEEDS_APPROVAL


def test_explicit_rules() -> None:
    active = _manifest(ToolClass.ACTIVE, NoiseLevel.HIGH)
    deny = [ToolPolicyRule(tool_id=active.id, action=PolicyAction.DENY)]
    assert (
        ENGINE.evaluate(active, AutonomyMode.UNRESTRICTED, deny).decision is PolicyDecisionType.DENY
    )
    assert (
        ENGINE.evaluate(active, AutonomyMode.RESTRICTED, deny).decision is PolicyDecisionType.DENY
    )

    ask = [ToolPolicyRule(tool_id=active.id, action=PolicyAction.ASK)]
    assert (
        ENGINE.evaluate(active, AutonomyMode.UNRESTRICTED, ask).decision
        is PolicyDecisionType.NEEDS_APPROVAL
    )

    allow = [ToolPolicyRule(tool_id=active.id, action=PolicyAction.ALLOW)]
    assert (
        ENGINE.evaluate(active, AutonomyMode.RESTRICTED, allow).decision is PolicyDecisionType.ALLOW
    )


def test_unrestricted_allows_active_without_rule_but_not_deny_rule() -> None:
    active = _manifest(ToolClass.ACTIVE, NoiseLevel.HIGH)
    assert ENGINE.evaluate(active, AutonomyMode.UNRESTRICTED).decision is PolicyDecisionType.ALLOW
    deny = [ToolPolicyRule(tool_id=active.id, action=PolicyAction.DENY)]
    assert (
        ENGINE.evaluate(active, AutonomyMode.UNRESTRICTED, deny).decision is PolicyDecisionType.DENY
    )


def test_budget_exceeded_wins_over_allow() -> None:
    passive = _manifest(ToolClass.PASSIVE, NoiseLevel.NONE)
    decision = ENGINE.evaluate(
        passive,
        AutonomyMode.UNRESTRICTED,
        budget_exceeded=True,
        run_id="run_1",
    )
    assert decision.decision is PolicyDecisionType.BUDGET_EXCEEDED
    assert decision.run_id == "run_1"
