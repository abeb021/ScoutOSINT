from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest

from scout.domain.events import EventType
from scout.domain.policy import AutonomyMode
from scout.domain.research_map import EvidenceNode
from scout.domain.tools import NoiseLevel, ToolClass, ToolManifest
from scout.providers.base import LLMProvider, LLMResponse, ProviderUsage
from scout.providers.demo import DemoProvider
from scout.providers.scripted import ScriptedProvider
from scout.providers.web_local import decide_web
from scout.runtime.service import ScoutService
from scout.runtime.tool_results import classify_tool_result
from scout.store.models import ApprovalStatus, RunStatus
from scout.tools.gateway import (
    MCPGateway,
    MCPServerConfig,
    ToolCallResult,
    ToolNotFoundError,
)


def _clear_runtime_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "SCOUT_DATA_DIR",
        "SCOUT_MCP_CONFIG",
        "SCOUT_LLM_PROVIDER",
        "SCOUT_LLM_BASE_URL",
        "SCOUT_LLM_MODEL",
        "SCOUT_LLM_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "SCOUT_AUTO_PRUNE_EXPIRED",
        "SCOUT_AUTO_PRUNE_INTERVAL_SECONDS",
        "SCOUT_RETENTION_DAYS",
    ):
        monkeypatch.delenv(name, raising=False)


def _create_case(
    service: ScoutService,
    *,
    selector: str = "@demo",
    retention_ttl_days: int | None = None,
) -> str:
    return service.create_case(
        title="Core runtime gap test",
        question=f"Which profiles belong to {selector}?",
        selector=selector,
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
        retention_ttl_days=retention_ttl_days,
    ).id


# --------------------------------------------------------------------------
# 1. Tool result failure semantics
# --------------------------------------------------------------------------


def test_classify_tool_result_error_partial_and_negative_cases() -> None:
    error_only = {
        "query": "ghost",
        "providers": ["exa", "wikipedia"],
        "results": [],
        "errors": [
            {"provider": "exa", "error": "request timed out"},
            {"provider": "wikipedia", "error": "HTTP 503"},
        ],
    }
    classified = classify_tool_result(json.dumps(error_only), error_only)
    assert classified.status == "error"
    assert classified.error is not None
    assert "exa: request timed out" in classified.error
    assert "wikipedia: HTTP 503" in classified.error

    partial = {
        "query": "demo",
        "providers": ["exa", "wikipedia"],
        "results": [{"url": "https://example.org", "title": "Example"}],
        "errors": [{"provider": "wikipedia", "error": "timeout"}],
    }
    classified = classify_tool_result(json.dumps(partial), partial)
    assert classified.status == "partial"
    assert classified.error == "wikipedia: timeout"

    whois_not_found = {
        "domain": "missing.example",
        "found": False,
        "registrar": None,
        "nameservers": [],
        "error": None,
    }
    classified = classify_tool_result(json.dumps(whois_not_found), whois_not_found)
    assert classified.status == "ok"
    assert classified.error is None
    assert classified.note is not None
    assert "negative result" in classified.note
    assert "found=false" in classified.note

    fixture_not_found = {"domain": "missing.example", "found": False, "synthetic": True}
    assert classify_tool_result(json.dumps(fixture_not_found), fixture_not_found).status == "ok"

    dns_failure = {
        "domain": "example.org",
        "record_type": "A",
        "found": False,
        "records": [],
        "error": "DoH resolver timed out",
    }
    classified = classify_tool_result(json.dumps(dns_failure), dns_failure)
    assert classified.status == "error"
    assert classified.error == "DoH resolver timed out"

    disabled = {
        "error": "tool holehe_check is disabled in passive mode",
        "status": "disabled_in_passive_mode",
        "tool": "holehe_check",
        "reason": "active",
        "how_to_enable": "set flag",
    }
    assert classify_tool_result(json.dumps(disabled), disabled).status == "error"

    empty_search = {"query": "ghost", "matches": [], "synthetic": True}
    classified = classify_tool_result(json.dumps(empty_search), empty_search)
    assert classified.status == "ok"
    assert classified.note is not None and "matches=[]" in classified.note

    assert classify_tool_result("", None).status == "error"
    assert classify_tool_result("{}", {}).status == "error"
    assert classify_tool_result("plain text result", None).status == "ok"


def test_classify_tool_result_handles_nested_aggregate_errors() -> None:
    failed = {
        "domain": "example.org",
        "mx": {
            "domain": "example.org",
            "found": False,
            "records": [],
            "raw": [],
            "error": "resolver timeout",
        },
        "spf": {
            "domain": "example.org",
            "found": False,
            "spf_records": [],
            "mechanisms": [],
            "all": None,
            "error": "resolver timeout",
        },
        "dmarc": {
            "domain": "example.org",
            "found": False,
            "records": [],
            "policy": None,
            "tags": {},
            "error": "resolver timeout",
        },
        "dkim": {
            "domain": "example.org",
            "found": False,
            "keys": [],
            "selectors_checked": ["default"],
            "errors": [{"selector": "default", "error": "resolver timeout"}],
        },
        "a": {
            "domain": "example.org",
            "found": False,
            "records": [],
            "error": "resolver timeout",
        },
        "ns": {
            "domain": "example.org",
            "found": False,
            "records": [],
            "error": "resolver timeout",
        },
    }
    classified = classify_tool_result(json.dumps(failed), failed)
    assert classified.status == "error"
    assert classified.error is not None
    assert "resolver timeout" in classified.error

    partially_ok = {
        **failed,
        "a": {
            "domain": "example.org",
            "found": True,
            "records": [{"name": "example.org", "type": "A", "data": "203.0.113.10"}],
            "error": None,
        },
    }
    classified = classify_tool_result(json.dumps(partially_ok), partially_ok)
    assert classified.status == "partial"
    assert classified.error is not None and "resolver timeout" in classified.error


class _PayloadGateway:
    def __init__(self) -> None:
        self.manifest = ToolManifest(
            id="fake.lookup",
            server_id="fake",
            name="lookup",
            description="Deterministic payload fixture",
            input_schema={"type": "object"},
            output_schema={"type": "object"},
            tool_class=ToolClass.PASSIVE,
            noise_level=NoiseLevel.NONE,
        )
        self.payloads: dict[str, dict[str, Any]] = {
            "error": {
                "query": "ghost",
                "results": [],
                "errors": [{"provider": "exa", "error": "provider timeout"}],
            },
            "partial": {
                "query": "demo",
                "results": [{"url": "https://example.org", "title": "Example"}],
                "errors": [{"provider": "wikipedia", "error": "rate limited"}],
            },
            "negative": {
                "domain": "missing.example",
                "found": False,
                "error": None,
                "message": "no record found",
            },
        }

    def list_manifests(self) -> list[ToolManifest]:
        return [self.manifest]

    def get_manifest(self, tool_id: str) -> ToolManifest:
        if tool_id != self.manifest.id:
            raise ToolNotFoundError(tool_id)
        return self.manifest

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> ToolCallResult:
        assert tool_id == self.manifest.id
        mode = str(arguments.get("mode") or "error")
        payload = self.payloads[mode]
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
        return None


def test_runtime_classifies_payload_errors_partial_and_negative_results(
    tmp_path: Path,
) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fake.lookup",
                "arguments": {"mode": "error"},
                "rationale": "error-only provider result",
            },
            {
                "action": "call_tool",
                "tool_id": "fake.lookup",
                "arguments": {"mode": "partial"},
                "rationale": "partial provider result",
            },
            {
                "action": "call_tool",
                "tool_id": "fake.lookup",
                "arguments": {"mode": "negative"},
                "rationale": "negative not-found result",
            },
            {"action": "finish", "summary": "Handled all tool result statuses."},
        ]
    )
    gateway = _PayloadGateway()
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=provider,
        gateway=cast(MCPGateway, gateway),
        token="test-token",
    )
    try:
        case_id = _create_case(service)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=10,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        executed = [event for event in events if event.type is EventType.TOOL_CALL_EXECUTED]
        statuses = [event.payload["status"] for event in executed]
        assert statuses == ["error", "partial", "ok"]

        error_event = executed[0].payload
        assert "provider timeout" in str(error_event.get("error"))
        assert error_event.get("evidence_id")

        partial_event = executed[1].payload
        assert "rate limited" in str(partial_event.get("error"))
        assert partial_event.get("evidence_id")

        negative_event = executed[2].payload
        assert negative_event.get("error") is None
        assert "negative result" in str(negative_event.get("note"))

        observations_raw = run.checkpoint.get("observations")
        assert isinstance(observations_raw, list)
        observations = [item for item in observations_raw if isinstance(item, dict)]
        obs_by_status = {str(item.get("status")): item for item in observations}
        assert set(obs_by_status) == {"error", "partial", "ok"}
        assert "provider timeout" in str(obs_by_status["error"].get("error"))
        assert "rate limited" in str(obs_by_status["partial"].get("error"))
        assert "found=false" in str(obs_by_status["ok"].get("note"))

        evidence = store.list_evidence()
        assert len(evidence) == 3
        assert all(store.blobs.exists(record.blob_ref) for record in evidence)
        assert (
            len([node for node in service.get_map(case_id).nodes if isinstance(node, EvidenceNode)])
            == 3
        )

        report = service.build_report(case_id)
        assert report["methodology"]["tool_calls"] == {
            "executed": 3,
            "succeeded": 2,
            "failed": 1,
            "denied": 0,
        }
        assert len(report["limitations"]["failed_tool_calls"]) == 1
        assert "provider timeout" in report["limitations"]["failed_tool_calls"][0]["error"]
        assert len(report["limitations"]["partial_tool_calls"]) == 1
        assert "rate limited" in report["limitations"]["partial_tool_calls"][0]["error"]

        dossier = service.build_dossier(case_id)
        assert dossier["methodology"]["tool_calls"]["failed"] == 1
        assert len(dossier["limitations"]["partial_tool_calls"]) == 1
        assert store.verify_event_chain() is True
    finally:
        service.close()


def test_web_local_provider_accepts_partial_observations() -> None:
    state = {
        "case": {"selector": "Jane Doe", "question": "Who is Jane Doe?"},
        "playbook": {"name": "person_username", "version": "0.1.0"},
        "tools": [
            {
                "id": "web.web_search",
                "name": "web_search",
                "description": "search",
                "tool_class": "passive",
                "noise_level": "low",
            }
        ],
        "observations": [
            {
                "tool_name": "web_search",
                "evidence_id": "evi_partial",
                "status": "partial",
                "error": "wikipedia: timeout",
                "result_text": json.dumps(
                    {
                        "query": "Jane Doe",
                        "results": [
                            {
                                "title": "Jane Doe",
                                "url": "https://en.wikipedia.org/wiki/Jane_Doe",
                                "snippet": "researcher",
                            }
                        ],
                        "errors": [{"provider": "wikipedia", "error": "timeout"}],
                    }
                ),
            }
        ],
        "map": {"nodes": [{"id": "ent_1", "kind": "entity", "name": "Jane Doe"}], "edges": []},
        "usage": {},
    }
    action = decide_web(state)
    assert action["action"] == "propose_finding"
    assert "evi_partial" in action["evidence_ids"]


# --------------------------------------------------------------------------
# 2. Zero-friction first-run onboarding
# --------------------------------------------------------------------------


def test_fresh_service_seeds_web_config_and_web_local_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_runtime_env(monkeypatch)
    data_dir = tmp_path / "fresh"
    service = ScoutService(data_dir=data_dir, token="test-token")
    try:
        assert service.onboarded_first_run is True
        assert service.provider.name == "web-local"
        config_path = data_dir / "mcp_servers.json"
        assert config_path.exists()
        configs = service.mcp_config_store.load()
        assert [config.id for config in configs] == ["web"]
        config = configs[0]
        assert config.args == ["-m", "scout.web_mcp.server"]
        assert all(
            override.tool_class is not ToolClass.ACTIVE
            for override in config.tool_overrides.values()
        )
        assert "web_fetch" in config.tool_overrides
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        assert [item["id"] for item in raw] == ["web"]
    finally:
        service.close()

    reopened = ScoutService(data_dir=data_dir, token="test-token")
    try:
        assert reopened.onboarded_first_run is False
        assert reopened.provider.name == "web-local"
        assert [config.id for config in reopened.mcp_config_store.load()] == ["web"]
    finally:
        reopened.close()


def test_onboarding_does_not_overwrite_existing_or_respect_explicit_configs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_runtime_env(monkeypatch)
    existing_dir = tmp_path / "existing"
    existing_dir.mkdir()
    custom = [
        MCPServerConfig(
            id="fixture",
            command="python3",
            args=["-m", "scout.mcp_fixture.server"],
        )
    ]
    (existing_dir / "mcp_servers.json").write_text(
        json.dumps([item.model_dump(mode="json") for item in custom]),
        encoding="utf-8",
    )
    before = (existing_dir / "mcp_servers.json").read_text(encoding="utf-8")
    service = ScoutService(data_dir=existing_dir, token="test-token")
    try:
        assert service.onboarded_first_run is False
        assert service.provider.name == "demo"
        assert [config.id for config in service.mcp_config_store.load()] == ["fixture"]
        assert (existing_dir / "mcp_servers.json").read_text(encoding="utf-8") == before
    finally:
        service.close()

    env_dir = tmp_path / "env-config"
    env_config = tmp_path / "custom-mcp.json"
    env_config.write_text(
        json.dumps([item.model_dump(mode="json") for item in custom]),
        encoding="utf-8",
    )
    monkeypatch.setenv("SCOUT_MCP_CONFIG", str(env_config))
    service = ScoutService(data_dir=env_dir, token="test-token")
    try:
        assert service.onboarded_first_run is False
        assert not (env_dir / "mcp_servers.json").exists()
        assert [config.id for config in service.mcp_config_store.load()] == ["fixture"]
    finally:
        service.close()
    monkeypatch.delenv("SCOUT_MCP_CONFIG", raising=False)

    explicit_dir = tmp_path / "explicit-path"
    service = ScoutService(
        data_dir=explicit_dir,
        mcp_config_path=env_config,
        token="test-token",
    )
    try:
        assert service.onboarded_first_run is False
        assert not (explicit_dir / "mcp_servers.json").exists()
    finally:
        service.close()

    injected_provider_dir = tmp_path / "provider"
    service = ScoutService(
        data_dir=injected_provider_dir,
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        assert service.onboarded_first_run is False
        assert not (injected_provider_dir / "mcp_servers.json").exists()
        assert service.provider.name == "demo"
    finally:
        service.close()

    injected_gateway_dir = tmp_path / "gateway"
    gateway = _PayloadGateway()
    service = ScoutService(
        data_dir=injected_gateway_dir,
        gateway=cast(MCPGateway, gateway),
        token="test-token",
    )
    try:
        assert service.onboarded_first_run is False
        assert not (injected_gateway_dir / "mcp_servers.json").exists()
    finally:
        service.close()


def test_cli_init_bootstraps_fresh_data_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from scout.cli import main

    _clear_runtime_env(monkeypatch)
    data_dir = tmp_path / "cli-init"
    assert main(["init", "--data-dir", str(data_dir), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["seeded_first_run"] is True
    assert payload["servers"] == ["web"]
    assert payload["provider"] == "web-local"
    assert (data_dir / "mcp_servers.json").exists()


# --------------------------------------------------------------------------
# 3. Opt-in automatic retention pruning
# --------------------------------------------------------------------------


def test_auto_prune_disabled_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_runtime_env(monkeypatch)
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        assert service.auto_prune_enabled is False
        assert service.auto_prune_thread_alive is False
        case_id = _create_case(service, retention_ttl_days=1)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        assert len(store.list_evidence()) == 2
        future = datetime.now(UTC) + timedelta(days=2)
        result = service.run_auto_prune_cycle(now=future)
        assert result["enabled"] is False
        assert result["pruned"] == 0
        assert len(store.list_evidence()) == 2
    finally:
        service.close()


def test_cli_prune_dry_run_is_not_affected_by_auto_prune_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from scout.cli import main

    _clear_runtime_env(monkeypatch)
    data_dir = tmp_path / "cli-prune"
    service = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        case_id = _create_case(service, retention_ttl_days=0)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        assert len(service.manager.get_store(case_id).list_evidence()) == 2
    finally:
        service.close()
    monkeypatch.setenv("SCOUT_AUTO_PRUNE_EXPIRED", "1")
    assert main(["prune", "--data-dir", str(data_dir), "--dry-run"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True
    assert payload["candidate_count"] == 2
    assert payload["pruned"] == 0
    verify_service = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        assert len(verify_service.manager.get_store(case_id).list_evidence()) == 2
    finally:
        verify_service.close()


def test_auto_prune_cycle_prunes_expired_with_audit_tombstone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_runtime_env(monkeypatch)
    monkeypatch.setenv("SCOUT_AUTO_PRUNE_EXPIRED", "1")
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        assert service.auto_prune_enabled is True
        assert service.auto_prune_thread_alive is True
        case_id = _create_case(service, retention_ttl_days=1)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        evidence = store.list_evidence()
        assert len(evidence) == 2
        future = datetime.now(UTC) + timedelta(days=2)
        result = service.run_auto_prune_cycle(now=future)
        assert result["enabled"] is True
        assert result["pruned"] == 2
        assert result["blobs_deleted"] >= 1
        assert store.list_evidence() == []
        assert all(not store.blobs.exists(record.blob_ref) for record in evidence)
        pruned = [event for event in store.list_events() if event.type is EventType.EVIDENCE_PRUNED]
        assert len(pruned) == 2
        assert pruned[0].payload["operator"] == "auto"
        assert pruned[0].payload["reason"] == "retention_expired"
        assert store.verify_event_chain() is True
    finally:
        service.close()
        assert service.auto_prune_thread_alive is False


def test_prune_protects_cases_with_active_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_runtime_env(monkeypatch)
    monkeypatch.setenv("SCOUT_AUTO_PRUNE_EXPIRED", "1")
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case_id = _create_case(service, retention_ttl_days=1)
        store = service.manager.get_store(case_id)
        completed = service.start_run(
            case_id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        assert completed.status is RunStatus.COMPLETED
        assert len(store.list_evidence()) == 2
        active = service.create_run_record(case_id, mode=AutonomyMode.RESTRICTED)
        assert active.status is RunStatus.RUNNING
        future = datetime.now(UTC) + timedelta(days=2)
        protected = service.run_auto_prune_cycle(now=future)
        assert protected["pruned"] == 0
        assert protected["candidate_count"] == 0
        assert protected["protected_cases"] == [case_id]
        assert protected["protected_evidence"] == 2
        assert len(store.list_evidence()) == 2

        cancelled = service.cancel_run(case_id, active.id)
        assert cancelled.status is RunStatus.CANCELLED
        assert cancelled.error is None
        after_cancel = service.run_auto_prune_cycle(now=future)
        assert after_cancel["pruned"] == 2
        assert store.list_evidence() == []
        assert store.verify_event_chain() is True
    finally:
        service.close()


def test_auto_prune_background_thread_runs_and_stops_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    _clear_runtime_env(monkeypatch)
    monkeypatch.setenv("SCOUT_AUTO_PRUNE_EXPIRED", "1")
    monkeypatch.setenv("SCOUT_AUTO_PRUNE_INTERVAL_SECONDS", "0.05")
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        assert service.auto_prune_thread_alive is True
        case_id = _create_case(service, retention_ttl_days=0)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and store.list_evidence():
            time.sleep(0.02)
        assert store.list_evidence() == []
    finally:
        service.close()
    assert service.auto_prune_thread_alive is False


# --------------------------------------------------------------------------
# 4. Runtime hardening edge cases
# --------------------------------------------------------------------------


def test_cancel_run_emits_single_completed_event_and_clears_error(
    tmp_path: Path,
) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "@demo"},
            },
            {"action": "finish", "summary": "never"},
        ]
    )
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=provider,
        token="test-token",
    )
    try:
        case_id = _create_case(service)
        run = service.start_run(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6)
        assert run.status is RunStatus.AWAITING_APPROVAL
        store = service.manager.get_store(case_id)
        stored = store.get_run(run.id)
        assert stored is not None
        stored.error = "stale error"
        store.save_run(stored)
        cancelled = service.cancel_run(case_id, run.id)
        assert cancelled.status is RunStatus.CANCELLED
        assert cancelled.error is None
        events = store.list_events(run_id=run.id)
        completed = [event for event in events if event.type is EventType.RUN_COMPLETED]
        assert len(completed) == 1
        assert completed[0].payload["status"] == "cancelled"
        assert service.list_approvals(case_id, status=ApprovalStatus.PENDING) == []
        assert store.verify_event_chain() is True
    finally:
        service.close()


def test_resume_clears_stale_error_and_ended_at_while_running(tmp_path: Path) -> None:
    observed: dict[str, Any] = {}

    class InspectingProvider(LLMProvider):
        name = "inspect"
        model = "inspect"

        def __init__(self, service_ref: list[ScoutService], case_ref: list[str]) -> None:
            self.service_ref = service_ref
            self.case_ref = case_ref

        def complete(
            self,
            messages: list[dict[str, str]],
            *,
            metadata: dict[str, Any] | None = None,
            response_schema: dict[str, Any] | None = None,
        ) -> LLMResponse:
            assert metadata is not None
            run_id = str(metadata["run_id"])
            store = self.service_ref[0].manager.get_store(self.case_ref[0])
            current = store.get_run(run_id)
            assert current is not None
            observed["status"] = current.status.value
            observed["error"] = current.error
            observed["ended_at"] = current.ended_at
            return LLMResponse(
                provider=self.name,
                model=self.model,
                content='{"action":"finish","summary":"resumed cleanly"}',
                usage=ProviderUsage(input_tokens=1, output_tokens=1),
            )

    service_ref: list[ScoutService] = []
    case_ref: list[str] = []
    provider = InspectingProvider(service_ref, case_ref)
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=provider,
        token="test-token",
    )
    service_ref.append(service)
    try:
        case_id = _create_case(service)
        case_ref.append(case_id)
        store = service.manager.get_store(case_id)
        run = service.create_run_record(case_id, mode=AutonomyMode.RESTRICTED)
        paused = run.model_copy(
            update={
                "status": RunStatus.PAUSED,
                "error": "stale failure",
                "ended_at": datetime.now(UTC),
            }
        )
        store.save_run(paused)
        resumed = service.resume_run(case_id, run.id, background=False)
        assert resumed.status is RunStatus.COMPLETED
        assert observed["status"] == "running"
        assert observed["error"] is None
        assert observed["ended_at"] is None
        assert resumed.error is None
        assert store.verify_event_chain() is True
    finally:
        service.close()
