from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

from scout.domain.policy import (
    AutonomyMode,
    PolicyAction,
    PolicyDecisionType,
    ToolPolicyRule,
)
from scout.domain.tools import NoiseLevel, ToolClass, ToolManifest
from scout.policy.engine import PolicyEngine
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.store.models import ApprovalStatus, RunStatus
from scout.tools.gateway import MCPGateway, ToolCallResult, ToolNotFoundError


def _passive_manifest() -> ToolManifest:
    return ToolManifest(
        id="web.fetch_public_page",
        server_id="web",
        name="fetch_public_page",
        description="Fetch a public web page",
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        tool_class=ToolClass.PASSIVE,
        noise_level=NoiseLevel.NONE,
    )


def test_policy_restricted_suspicious_url_needs_approval_even_with_allow_rule() -> None:
    engine = PolicyEngine()
    manifest = _passive_manifest()
    allow_rule = [ToolPolicyRule(tool_id=manifest.id, action=PolicyAction.ALLOW)]
    decision = engine.evaluate(
        manifest,
        AutonomyMode.RESTRICTED,
        allow_rule,
        run_id="run_1",
        risk_reasons=["https://bit.ly/x: URL shortener domain"],
    )
    assert decision.decision is PolicyDecisionType.NEEDS_APPROVAL
    assert "suspicious URL requires approval" in decision.reason
    assert "URL shortener domain" in decision.reason
    assert decision.matched_rule_id is None

    deny_rule = [ToolPolicyRule(tool_id=manifest.id, action=PolicyAction.DENY)]
    denied = engine.evaluate(
        manifest,
        AutonomyMode.RESTRICTED,
        deny_rule,
        risk_reasons=["https://bit.ly/x: URL shortener domain"],
    )
    assert denied.decision is PolicyDecisionType.DENY


def test_policy_unrestricted_suspicious_url_allows_unless_denied() -> None:
    engine = PolicyEngine()
    manifest = _passive_manifest()
    decision = engine.evaluate(
        manifest,
        AutonomyMode.UNRESTRICTED,
        risk_reasons=["https://bit.ly/x: URL shortener domain"],
    )
    assert decision.decision is PolicyDecisionType.ALLOW

    deny_rule = [ToolPolicyRule(tool_id=manifest.id, action=PolicyAction.DENY)]
    denied = engine.evaluate(
        manifest,
        AutonomyMode.UNRESTRICTED,
        deny_rule,
        risk_reasons=["https://bit.ly/x: URL shortener domain"],
    )
    assert denied.decision is PolicyDecisionType.DENY


class FakeGateway:
    def __init__(self) -> None:
        self.manifest = _passive_manifest()
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.closed = False

    def list_manifests(self) -> list[ToolManifest]:
        return [self.manifest]

    def get_manifest(self, tool_id: str) -> ToolManifest:
        if tool_id != self.manifest.id:
            raise ToolNotFoundError(tool_id)
        return self.manifest

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> ToolCallResult:
        self.calls.append((tool_id, dict(arguments)))
        url = str(arguments.get("url") or "")
        payload = {"url": url, "title": "ok"}
        return ToolCallResult(
            tool_id=self.manifest.id,
            tool_name=self.manifest.name,
            server_id=self.manifest.server_id,
            raw_text=json.dumps(payload),
            content_type="application/json",
            parsed_json=payload,
            duration_ms=1.0,
        )

    def close(self) -> None:
        self.closed = True

    def health_snapshot(self) -> dict[str, Any]:
        return {}


@contextmanager
def make_service(
    tmp_path: Path, provider: ScriptedProvider
) -> Iterator[tuple[ScoutService, FakeGateway]]:
    gateway = FakeGateway()
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=provider,
        gateway=cast(MCPGateway, gateway),
        token="test-token",
    )
    try:
        yield service, gateway
    finally:
        service.close()


def _create_case(service: ScoutService) -> str:
    case = service.create_case(
        title="Link safety runtime test",
        question="Check suspicious link handling",
        selector="https://bit.ly/suspicious",
        scope="Synthetic test only",
        authorization="Synthetic test data",
    )
    return case.id


def test_runtime_denied_suspicious_url_is_not_executed_and_run_continues(tmp_path: Path) -> None:
    safe_url = "https://en.wikipedia.org/wiki/Test"
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "web.fetch_public_page",
                "arguments": {"url": "https://bit.ly/suspicious"},
                "rationale": "check link",
            },
            {
                "action": "call_tool",
                "tool_id": "web.fetch_public_page",
                "arguments": {"url": safe_url},
                "rationale": "safe page",
            },
            {"action": "finish", "summary": "done"},
        ]
    )
    with make_service(tmp_path, provider=provider) as (service, gateway):
        case_id = _create_case(service)
        run = service.start_run(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6)
        assert run.status is RunStatus.AWAITING_APPROVAL

        pending = service.list_approvals(case_id, status=ApprovalStatus.PENDING)
        assert len(pending) == 1
        assert pending[0].rationale is not None
        assert "suspicious URL requires approval" in pending[0].rationale
        assert "check link" in pending[0].rationale

        store = service.manager.get_store(case_id)
        requested = [
            event
            for event in store.list_events(run_id=run.id)
            if event.type.value == "tool_call_requested"
        ]
        assert len(requested) == 1
        risk_reasons = requested[0].payload["risk_reasons"]
        assert isinstance(risk_reasons, list)
        assert risk_reasons
        assert any("URL shortener domain" in str(reason) for reason in risk_reasons)
        assert gateway.calls == []

        result = service.resolve_approval(
            case_id,
            pending[0].id,
            approved=False,
            note="do not open suspicious link",
            background=False,
        )
        assert result["approval"]["status"] == "denied"
        assert result["run"]["status"] == "completed"
        assert gateway.calls == [("web.fetch_public_page", {"url": safe_url})]

        events = store.list_events(run_id=run.id)
        requested_after = [event for event in events if event.type.value == "tool_call_requested"]
        assert len(requested_after) == 2
        assert requested_after[1].payload["risk_reasons"] == []
        executed = [event for event in events if event.type.value == "tool_call_executed"]
        assert len(executed) == 1
        executed_arguments_call_id = executed[0].payload["tool_call_id"]
        assert executed_arguments_call_id == requested_after[1].payload["tool_call_id"]
        denied = [event for event in events if event.type.value == "tool_call_denied"]
        assert any(event.actor.value == "analyst" for event in denied)
        assert store.verify_event_chain() is True


def test_runtime_approved_suspicious_url_executes_once(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "web.fetch_public_page",
                "arguments": {"url": "https://bit.ly/suspicious"},
                "rationale": "analyst wants to verify",
            },
            {"action": "finish", "summary": "done"},
        ]
    )
    with make_service(tmp_path, provider=provider) as (service, gateway):
        case_id = _create_case(service)
        run = service.start_run(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6)
        assert run.status is RunStatus.AWAITING_APPROVAL
        pending = service.list_approvals(case_id, status=ApprovalStatus.PENDING)
        assert len(pending) == 1
        assert pending[0].rationale is not None
        assert "suspicious URL requires approval" in pending[0].rationale

        result = service.resolve_approval(
            case_id,
            pending[0].id,
            approved=True,
            note="approved for verification",
            background=False,
        )
        assert result["approval"]["status"] == "approved"
        assert result["run"]["status"] == "completed"
        assert gateway.calls == [("web.fetch_public_page", {"url": "https://bit.ly/suspicious"})]
