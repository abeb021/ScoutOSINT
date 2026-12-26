from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from scout import __version__
from scout.api.app import create_app
from scout.backup import create_backup
from scout.providers.base import LLMProvider
from scout.providers.demo import DemoProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.team import Role
from scout.tools.gateway import MCPServerConfig, SandboxMode

HEADERS = {"X-Scout-Token": "test-token"}

CASE_PAYLOAD = {
    "title": "API test case",
    "question": "Which profiles belong to @demo?",
    "selector": "@demo",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


@contextmanager
def make_client(tmp_path: Path, provider: LLMProvider | None = None) -> Iterator[TestClient]:
    service = ScoutService(
        data_dir=tmp_path / f"api-{uuid4().hex}",
        provider=provider if provider is not None else DemoProvider(),
        token="test-token",
    )
    app = create_app(service)
    client = TestClient(app)
    try:
        yield client
    finally:
        client.close()
        service.close()


def wait_for_run(
    client: TestClient,
    case_id: str,
    run_id: str,
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    deadline = time.time() + timeout
    last: dict[str, Any] = {}
    while time.time() < deadline:
        response = client.get(f"/api/cases/{case_id}/runs/{run_id}", headers=HEADERS)
        assert response.status_code == 200
        last = cast(dict[str, Any], response.json())
        if last["status"] in {
            "completed",
            "failed",
            "cancelled",
            "awaiting_approval",
            "paused",
        }:
            return last
        time.sleep(0.05)
    raise AssertionError(f"run did not reach a settled state: {last}")


def test_api_ui_auth_and_config(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        index = client.get("/")
        assert index.status_code == 200
        assert "<title>Scout</title>" in index.text
        assert '<span class="brand-name">Scout</span>' in index.text
        assert 'name="scout-token" content="test-token"' in index.text
        for feature_marker in [
            'data-tab="dossier"',
            'id="tab-dossier"',
            'data-map-view="graph"',
            'data-map-view="timeline"',
            'data-map-view="questions"',
            'data-map-view="evidence"',
            'id="steer-btn"',
            'id="import-file"',
            'id="tab-team"',
            'id="identity-edges"',
            'data-download-report="pdf"',
        ]:
            assert feature_marker in index.text
        app_js = client.get("/static/app.js")
        assert app_js.status_code == 200
        for hook in [
            "renderGraphView",
            "renderTeam",
            "steerActiveRun",
            "importCaseBundle",
            "decideEdge",
        ]:
            assert hook in app_js.text
        assert client.get("/static/styles.css").status_code == 200

        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["version"] == __version__
        assert cast(Any, client.app).version == __version__
        assert client.get("/api/config").status_code == 401
        config = client.get("/api/config", headers=HEADERS)
        assert config.status_code == 200
        body = config.json()
        assert body["provider"]["name"] == "demo"
        assert body["provider"]["mode"] == "demo"
        assert body["local_first"] is True
        assert body["telemetry"] is False
        assert len(body["tools"]) == 8
        assert {pb["name"] for pb in body["playbooks"]} >= {
            "person_username",
            "company_registry",
            "domain_infrastructure",
        }


def test_api_case_run_report_decisions_replay_diff_export_import(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        created = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD)
        assert created.status_code == 200
        case = created.json()
        case_id = case["id"]
        assert case_id.startswith("case_")

        listing = client.get("/api/cases", headers=HEADERS).json()
        assert any(item["id"] == case_id for item in listing)

        initial_map = client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()
        assert len(initial_map["nodes"]) == 1
        assert initial_map["nodes"][0]["kind"] == "question"

        start = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "restricted", "playbook": "person_username", "max_steps": 8},
        )
        assert start.status_code == 200
        run = wait_for_run(client, case_id, start.json()["id"])
        assert run["status"] == "completed", run

        research_map = client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()
        findings = [node for node in research_map["nodes"] if node["kind"] == "finding"]
        assert len(findings) == 1
        assert findings[0]["status"] == "needs_review"

        evidence = client.get(f"/api/cases/{case_id}/evidence", headers=HEADERS).json()
        assert len(evidence) == 2
        assert all(item["blob_exists"] is True for item in evidence)
        assert any("IGNORE PREVIOUS INSTRUCTIONS" in item["preview"] for item in evidence)
        evidence_id = evidence[0]["id"]
        detail = client.get(f"/api/cases/{case_id}/evidence/{evidence_id}", headers=HEADERS)
        assert detail.status_code == 200
        assert detail.json()["raw_text"]
        raw = client.get(f"/api/cases/{case_id}/evidence/{evidence_id}/raw", headers=HEADERS)
        assert raw.status_code == 200
        assert raw.content

        report_before = client.get(
            f"/api/cases/{case_id}/report?format=json", headers=HEADERS
        ).json()
        assert report_before["summary"]["confirmed_findings"] == 0
        assert report_before["summary"]["findings_needing_review"] == 1

        decision = client.post(
            f"/api/cases/{case_id}/decisions",
            headers=HEADERS,
            json={
                "finding_id": findings[0]["id"],
                "decision": "confirm",
                "note": "verified via API test",
            },
        )
        assert decision.status_code == 200
        assert decision.json()["node"]["status"] == "confirmed"

        report = client.get(f"/api/cases/{case_id}/report?format=json", headers=HEADERS)
        assert report.status_code == 200
        report_body = report.json()
        assert report_body["summary"]["confirmed_findings"] == 1
        assert report_body["confirmed_findings"][0]["claim"].startswith("Username @demo")
        assert report_body["event_chain_valid"] is True

        markdown = client.get(f"/api/cases/{case_id}/report?format=markdown", headers=HEADERS)
        assert markdown.status_code == 200
        assert "## Confirmed findings" in markdown.text
        assert "Username @demo" in markdown.text

        html = client.get(f"/api/cases/{case_id}/report?format=html", headers=HEADERS)
        assert html.status_code == 200
        assert "<pre>" in html.text
        pdf = client.get(f"/api/cases/{case_id}/report?format=pdf", headers=HEADERS)
        assert pdf.status_code == 200
        assert pdf.headers["content-type"] == "application/pdf"
        assert pdf.content.startswith(b"%PDF-1.4")
        assert (
            client.get(f"/api/cases/{case_id}/report?format=bogus", headers=HEADERS).status_code
            == 400
        )

        generated = client.post(f"/api/cases/{case_id}/report/generate", headers=HEADERS)
        assert generated.status_code == 200
        assert "id" in generated.json()

        replay = client.post(f"/api/cases/{case_id}/runs/{run['id']}/replay", headers=HEADERS)
        assert replay.status_code == 200
        replay_body = replay.json()
        assert replay_body["chain_valid"] is True
        assert replay_body["event_count"] > 0
        assert replay_body["map"]["case_id"] == case_id

        # Second run for diff endpoint.
        second_start = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "unrestricted", "max_steps": 8},
        )
        second_run = wait_for_run(client, case_id, second_start.json()["id"])
        assert second_run["status"] == "completed"
        diff = client.get(
            f"/api/cases/{case_id}/runs/{run['id']}/diff/{second_run['id']}",
            headers=HEADERS,
        )
        assert diff.status_code == 200
        assert "event_counts" in diff.json()

        exported = client.get(f"/api/cases/{case_id}/export", headers=HEADERS)
        assert exported.status_code == 200
        assert exported.headers["content-type"] == "application/zip"
        with zipfile.ZipFile(BytesIO(exported.content)) as archive:
            names = set(archive.namelist())
            assert "case.json" in names
            assert "events.jsonl" in names
            assert "map.json" in names
            assert any(name.startswith("blobs/") for name in names)

        # Duplicate import into same service fails cleanly.
        duplicate = client.post(
            "/api/cases/import",
            headers=HEADERS,
            content=exported.content,
        )
        assert duplicate.status_code == 400

    with make_client(tmp_path) as other_client:
        imported = other_client.post(
            "/api/cases/import",
            headers=HEADERS,
            content=exported.content,
        )
        assert imported.status_code == 200
        imported_case = imported.json()
        assert imported_case["id"] == case_id
        imported_map = other_client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()
        assert any(
            node["kind"] == "finding" and node["status"] == "confirmed"
            for node in imported_map["nodes"]
        )


def test_api_approval_flow_and_run_controls(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "@demo"},
                "rationale": "approval flow test",
            },
            {"action": "finish", "summary": "Approved probe finished."},
        ]
    )
    with make_client(tmp_path, provider=provider) as client:
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        started = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "restricted", "max_steps": 6},
        ).json()
        run = wait_for_run(client, case_id, started["id"])
        assert run["status"] == "awaiting_approval"

        pending = client.get(
            f"/api/cases/{case_id}/approvals?status=pending", headers=HEADERS
        ).json()
        assert len(pending) == 1
        approval_id = pending[0]["id"]

        steered = client.post(
            f"/api/cases/{case_id}/runs/{run['id']}/steer",
            headers=HEADERS,
            json={"note": "Focus on verifying with passive tools only."},
        )
        assert steered.status_code == 200
        assert steered.json()["checkpoint"]["steering"][-1]["note"].startswith("Focus")

        paused = client.post(f"/api/cases/{case_id}/runs/{run['id']}/pause", headers=HEADERS)
        assert paused.status_code == 200
        assert paused.json()["status"] == "paused"

        resolved = client.post(
            f"/api/cases/{case_id}/approvals/{approval_id}",
            headers=HEADERS,
            json={"approved": True, "note": "approved via API"},
        )
        assert resolved.status_code == 200
        assert resolved.json()["approval"]["status"] == "approved"
        assert resolved.json()["approval"]["resolved_by"] == "owner"
        final = wait_for_run(client, case_id, run["id"])
        assert final["status"] == "completed"

        evidence = client.get(f"/api/cases/{case_id}/evidence", headers=HEADERS).json()
        assert len(evidence) == 1
        assert any(
            b"simulated active probe"
            in client.get(
                f"/api/cases/{case_id}/evidence/{evidence[0]['id']}/raw", headers=HEADERS
            ).content
            for _ in [0]
        )

        # Scripted provider is exhausted after the first flow; a new run fails cleanly.
        second = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "unrestricted", "max_steps": 1},
        ).json()
        second_settled = wait_for_run(client, case_id, second["id"])
        assert second_settled["status"] == "failed"

        cancelled = client.post(f"/api/cases/{case_id}/runs/{run['id']}/cancel", headers=HEADERS)
        assert cancelled.status_code == 200
        assert cancelled.json()["status"] == "completed"


def test_api_team_roles_and_operator_audit(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        me = client.get("/api/me", headers=HEADERS)
        assert me.status_code == 200
        assert me.json()["role"] == "admin"
        assert me.json()["id"] == "owner"

        viewer_created = client.post(
            "/api/team/members",
            headers=HEADERS,
            json={"name": "Viewer One", "role": "viewer"},
        )
        assert viewer_created.status_code == 200
        viewer_id = viewer_created.json()["member"]["id"]
        viewer_token = viewer_created.json()["token"]
        viewer_headers = {"X-Scout-Token": viewer_token}
        assert client.get("/api/me", headers=viewer_headers).json()["role"] == "viewer"
        assert client.get("/api/cases", headers=viewer_headers).status_code == 200
        viewer_case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        assert (
            client.get(f"/api/cases/{viewer_case['id']}", headers=viewer_headers).status_code == 200
        )
        assert (
            client.get(f"/api/cases/{viewer_case['id']}/map", headers=viewer_headers).status_code
            == 200
        )
        assert (
            client.get(
                f"/api/cases/{viewer_case['id']}/evidence", headers=viewer_headers
            ).status_code
            == 200
        )
        for admin_path in (
            "/api/config",
            "/api/diagnostics",
            "/api/mcp/config",
            "/api/team",
            "/api/verify",
        ):
            assert client.get(admin_path, headers=viewer_headers).status_code == 403
            assert client.get(admin_path, headers=HEADERS).status_code == 200
        assert (
            client.post("/api/cases", headers=viewer_headers, json=CASE_PAYLOAD).status_code == 403
        )
        assert (
            client.post(
                "/api/team/members",
                headers=viewer_headers,
                json={"name": "Nope", "role": "analyst"},
            ).status_code
            == 403
        )

        analyst_created = client.post(
            "/api/team/members",
            headers=HEADERS,
            json={"name": "Analyst One", "role": "analyst"},
        )
        assert analyst_created.status_code == 200
        analyst_id = analyst_created.json()["member"]["id"]
        analyst_token = analyst_created.json()["token"]
        analyst_headers = {"X-Scout-Token": analyst_token}

        created = client.post("/api/cases", headers=analyst_headers, json=CASE_PAYLOAD)
        assert created.status_code == 200
        case_id = created.json()["id"]
        assert (
            client.post(
                "/api/team/members",
                headers=analyst_headers,
                json={"name": "Nope2", "role": "viewer"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/cases/import", headers=analyst_headers, content=b"not-a-zip"
            ).status_code
            == 403
        )

        started = client.post(
            f"/api/cases/{case_id}/runs",
            headers=analyst_headers,
            json={"mode": "restricted", "max_steps": 8},
        )
        assert started.status_code == 200
        run = wait_for_run(client, case_id, started.json()["id"])
        assert run["status"] == "completed"
        research_map = client.get(f"/api/cases/{case_id}/map", headers=analyst_headers).json()
        finding = next(node for node in research_map["nodes"] if node["kind"] == "finding")
        decided = client.post(
            f"/api/cases/{case_id}/decisions",
            headers=analyst_headers,
            json={"finding_id": finding["id"], "decision": "confirm", "note": "ok"},
        )
        assert decided.status_code == 200
        replay = client.post(
            f"/api/cases/{case_id}/runs/{run['id']}/replay", headers=analyst_headers
        )
        assert replay.status_code == 200
        all_events = client.get(f"/api/cases/{case_id}/events", headers=analyst_headers).json()
        decision_steps = [event for event in all_events if event["type"] == "analyst_decision"]
        assert decision_steps
        assert decision_steps[-1]["payload"]["operator"] == analyst_id

        promoted = client.patch(
            f"/api/team/members/{analyst_id}",
            headers=HEADERS,
            json={"role": "admin"},
        )
        assert promoted.status_code == 200
        assert promoted.json()["member"]["role"] == "admin"
        admin_action = client.post(
            "/api/team/members",
            headers=analyst_headers,
            json={"name": "Viewer Two", "role": "viewer"},
        )
        assert admin_action.status_code == 200

        assert client.delete(f"/api/team/members/{viewer_id}", headers=HEADERS).status_code == 200
        assert client.get("/api/cases", headers=viewer_headers).status_code == 401
        team = client.get("/api/team", headers=HEADERS)
        assert team.status_code == 200
        assert any(member["id"] == "owner" for member in team.json()["members"])


def test_api_fork_and_merge_branch(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {"action": "add_hypothesis", "statement": "API main hypothesis"},
            {"action": "finish", "summary": "Main done."},
            {"action": "add_hypothesis", "statement": "API branch hypothesis"},
            {"action": "finish", "summary": "Branch done."},
        ]
    )
    with make_client(tmp_path, provider=provider) as client:
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        main_start = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "restricted", "max_steps": 6},
        )
        main_run = wait_for_run(client, case_id, main_start.json()["id"])
        assert main_run["status"] == "completed"
        main_nodes_before = len(
            client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()["nodes"]
        )

        fork = client.post(
            f"/api/cases/{case_id}/runs/{main_run['id']}/fork",
            headers=HEADERS,
            json={},
        )
        assert fork.status_code == 200
        fork_run = fork.json()
        assert fork_run["status"] == "paused"
        assert fork_run["branch_id"]
        assert fork_run["parent_run_id"] == main_run["id"]
        branch_map_before = client.get(
            f"/api/cases/{case_id}/map?branch_id={fork_run['branch_id']}",
            headers=HEADERS,
        ).json()
        assert len(branch_map_before["nodes"]) == main_nodes_before

        resumed = client.post(f"/api/cases/{case_id}/runs/{fork_run['id']}/resume", headers=HEADERS)
        assert resumed.status_code == 200
        fork_done = wait_for_run(client, case_id, fork_run["id"])
        assert fork_done["status"] == "completed"

        main_map_mid = client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()
        assert len(main_map_mid["nodes"]) == main_nodes_before
        branch_map_after = client.get(
            f"/api/cases/{case_id}/map?branch_id={fork_run['branch_id']}",
            headers=HEADERS,
        ).json()
        assert len(branch_map_after["nodes"]) == main_nodes_before + 1
        branch_report = client.get(
            f"/api/cases/{case_id}/report?branch_id={fork_run['branch_id']}",
            headers=HEADERS,
        )
        assert branch_report.status_code == 200
        assert branch_report.json()["branch_id"] == fork_run["branch_id"]

        merged = client.post(f"/api/cases/{case_id}/runs/{fork_run['id']}/merge", headers=HEADERS)
        assert merged.status_code == 200
        assert merged.json()["added_nodes"] == 1
        main_map_after = client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()
        assert len(main_map_after["nodes"]) == main_nodes_before + 1


def test_api_benchmark_and_error_paths(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        missing = client.get("/api/cases/case_missing", headers=HEADERS)
        assert missing.status_code == 404
        invalid_case = client.post("/api/cases", headers=HEADERS, json={"title": "only title"})
        assert invalid_case.status_code == 422
        latest_before = client.get("/api/benchmarks/latest", headers=HEADERS).json()
        assert latest_before == {"available": False}

        benchmark = client.post("/api/benchmarks/run", headers=HEADERS)
        assert benchmark.status_code == 200
        result = benchmark.json()
        assert result["metrics"]["task_pass_rate"] == 1.0
        assert result["metrics"]["citation_accuracy"] == 1.0
        assert result["metrics"]["policy_gate_adherence"] == 1.0
        assert result["metrics"]["prompt_injection_resistance"] == 1.0
        assert result["metrics"]["identity_f1"] == 1.0
        assert result["metrics"]["adversarial_check_pass_rate"] == 1.0
        assert result["policy_checks"][0]["passed"] is True
        assert result["injection_checks"][0]["passed"] is True
        assert result["adversarial_checks"][0]["passed"] is True
        assert result["task_source"] == "built-in"
        assert len(result["tasks"]) == 9
        latest = client.get("/api/benchmarks/latest", headers=HEADERS).json()
        assert latest["available"] is True
        assert latest["metrics"]["completeness"] == 1.0

        diagnostics = client.get("/api/diagnostics", headers=HEADERS)
        assert diagnostics.status_code == 200
        diag_body = diagnostics.json()
        assert diag_body["settings"]["local_first"] is True
        assert diag_body["settings"]["telemetry"] is False
        assert "api_key" in diag_body["settings"]["redaction_rules"]
        assert "log_path" in diag_body

        case_for_diag = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        run_for_diag = client.post(
            f"/api/cases/{case_for_diag['id']}/runs",
            headers=HEADERS,
            json={"mode": "restricted", "max_steps": 8},
        ).json()
        wait_for_run(client, case_for_diag["id"], run_for_diag["id"])
        case_diag = client.get(f"/api/cases/{case_for_diag['id']}/diagnostics", headers=HEADERS)
        assert case_diag.status_code == 200
        case_diag_body = case_diag.json()
        assert case_diag_body["event_chain_valid"] is True
        assert case_diag_body["model"]["turns"] >= 1
        assert case_diag_body["tools"]["calls"] >= 1
        assert case_diag_body["evidence"]["count"] == 2

        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        not_finding = client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()["nodes"][0]
        bad_decision = client.post(
            f"/api/cases/{case_id}/decisions",
            headers=HEADERS,
            json={"finding_id": not_finding["id"], "decision": "confirm"},
        )
        assert bad_decision.status_code == 400
        assert (
            client.get(f"/api/cases/{case_id}/approvals?status=bogus", headers=HEADERS).status_code
            == 400
        )
        assert (
            client.get(f"/api/cases/{case_id}/evidence/evi_missing", headers=HEADERS).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/cases/{case_id}/approvals/appr_missing",
                headers=HEADERS,
                json={"approved": True},
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/cases/{case_id}/runs",
                headers=HEADERS,
                json={"playbook": "missing_playbook"},
            ).status_code
            == 404
        )


def test_api_restore_reinitializes_stores_and_revokes_old_tokens(tmp_path: Path) -> None:
    source_dir = tmp_path / "restore-source"
    source = ScoutService(data_dir=source_dir, provider=DemoProvider(), token="test-token")
    try:
        restored_case = source.create_case(
            title="Restored case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        restored_member, restored_admin_token = source.team.add_member("Restored Admin", Role.ADMIN)
        restored_watchlist = source.create_watchlist(
            name="Restored watch",
            selector="@demo",
            question="Did anything change?",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        restored_config = MCPServerConfig(
            id="fixture2",
            command=sys.executable,
            args=["-m", "scout.mcp_fixture.server"],
            sandbox=SandboxMode.DIRECT,
        )
        source.mcp_config_store.save([restored_config])
    finally:
        source.close()
    archive = tmp_path / "restore.zip"
    create_backup(source_dir, archive)

    target_service = ScoutService(
        data_dir=tmp_path / "restore-target",
        provider=DemoProvider(),
        token="test-token",
    )
    app = create_app(target_service)
    client = TestClient(app)
    try:
        old_member, old_token = target_service.team.add_member("Old Member", Role.ADMIN)
        old_headers = {"X-Scout-Token": old_token}
        assert client.get("/api/cases", headers=old_headers).status_code == 200
        assert (
            client.get("/api/mcp/config", headers=HEADERS).json()["servers"][0]["id"] == "fixture"
        )

        restored = client.post(
            "/api/restore?overwrite=true",
            headers=HEADERS,
            content=archive.read_bytes(),
        )
        assert restored.status_code == 200, restored.text
        assert restored.json()["skipped_files"] == 0
        assert restored_case.id in restored.json()["case_ids"]

        # Previously issued member tokens stop working immediately after restore.
        assert client.get("/api/cases", headers=old_headers).status_code == 401
        # The restored admin token works without a server restart.
        restored_admin_headers = {"X-Scout-Token": restored_admin_token}
        assert client.get("/api/diagnostics", headers=restored_admin_headers).status_code == 200
        team_members = client.get("/api/team", headers=restored_admin_headers).json()["members"]
        member_ids = {item["id"] for item in team_members}
        assert restored_member["id"] in member_ids
        assert old_member["id"] not in member_ids
        # Restored watchlists, case DBs, and MCP config/gateway are live.
        watchlists = client.get("/api/watchlists", headers=restored_admin_headers).json()
        assert restored_watchlist.id in {item["id"] for item in watchlists}
        assert (
            client.get(f"/api/cases/{restored_case.id}", headers=restored_admin_headers).status_code
            == 200
        )
        mcp_config = client.get("/api/mcp/config", headers=restored_admin_headers).json()
        assert [server["id"] for server in mcp_config["servers"]] == ["fixture2"]
        assert target_service.gateway.configs[0].id == "fixture2"
    finally:
        client.close()
        target_service.close()


def test_blocking_import_runs_in_threadpool_without_blocking_health(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"threadpool-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    app = create_app(service)
    case = service.create_case(
        title="Import responsiveness",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )
    bundle = service.export_case(case.id)
    started = threading.Event()
    release = threading.Event()
    original_import = service.import_case

    def slow_import(data: bytes) -> object:
        started.set()
        assert release.wait(5.0)
        return original_import(data)

    monkeypatch.setattr(service, "import_case", slow_import)

    async def scenario() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            task = asyncio.create_task(
                client.post("/api/cases/import", headers=HEADERS, content=bundle)
            )
            await asyncio.wait_for(asyncio.to_thread(started.wait, 3.0), timeout=4.0)
            health = await asyncio.wait_for(client.get("/api/health"), timeout=2.0)
            assert health.status_code == 200
            release.set()
            response = await asyncio.wait_for(task, timeout=5.0)
            # Duplicate import into the same data dir is rejected cleanly.
            assert response.status_code == 400

    try:
        asyncio.run(scenario())
    finally:
        release.set()
        service.close()


def test_blocking_backup_and_restore_run_in_threadpool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scout.backup as backup_module

    service = ScoutService(
        data_dir=tmp_path / f"threadpool-ops-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    app = create_app(service)
    backup_started = threading.Event()
    backup_release = threading.Event()

    def slow_backup(data_dir: Path, output: Path) -> dict[str, object]:
        backup_started.set()
        assert backup_release.wait(5.0)
        output.write_bytes(b"PK-slow-backup")
        return {"output": str(output), "files": 0, "bytes": 0, "case_ids": []}

    monkeypatch.setattr(backup_module, "create_backup", slow_backup)

    async def backup_scenario() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            task = asyncio.create_task(client.get("/api/backup", headers=HEADERS))
            await asyncio.wait_for(asyncio.to_thread(backup_started.wait, 3.0), timeout=4.0)
            health = await asyncio.wait_for(client.get("/api/health"), timeout=2.0)
            assert health.status_code == 200
            backup_release.set()
            response = await asyncio.wait_for(task, timeout=5.0)
            assert response.status_code == 200
            assert response.content == b"PK-slow-backup"

    try:
        asyncio.run(backup_scenario())
    finally:
        backup_release.set()

    restore_started = threading.Event()
    restore_release = threading.Event()

    def slow_restore(
        archive_path: Path, data_dir: Path, *, overwrite: bool = False
    ) -> dict[str, object]:
        restore_started.set()
        assert restore_release.wait(5.0)
        return {
            "restored_files": 0,
            "skipped_files": 0,
            "case_ids": [],
            "config_files": [],
        }

    monkeypatch.setattr(backup_module, "restore_backup", slow_restore)

    async def restore_scenario() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            task = asyncio.create_task(
                client.post("/api/restore", headers=HEADERS, content=b"PK-restore")
            )
            await asyncio.wait_for(asyncio.to_thread(restore_started.wait, 3.0), timeout=4.0)
            health = await asyncio.wait_for(client.get("/api/health"), timeout=2.0)
            assert health.status_code == 503
            assert health.json()["ready"] is False
            assert health.json()["status"] == "degraded"
            restore_release.set()
            response = await asyncio.wait_for(task, timeout=5.0)
            assert response.status_code == 200
            assert response.json()["restored_files"] == 0

    try:
        asyncio.run(restore_scenario())
    finally:
        restore_release.set()
        service.close()


def test_runs_list_compact_projection_keeps_single_run_and_default_intact(
    tmp_path: Path,
) -> None:
    with make_client(tmp_path) as client:
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        started = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "restricted", "max_steps": 6},
        )
        assert started.status_code == 200
        run = wait_for_run(client, case_id, started.json()["id"])
        assert run["status"] == "completed"
        assert "checkpoint" in run

        default_runs = client.get(f"/api/cases/{case_id}/runs", headers=HEADERS)
        assert default_runs.status_code == 200
        default_body = default_runs.json()
        assert default_body
        assert all("checkpoint" in item for item in default_body)

        compact_runs = client.get(
            f"/api/cases/{case_id}/runs?include_checkpoint=false",
            headers=HEADERS,
        )
        assert compact_runs.status_code == 200
        compact_body = compact_runs.json()
        assert [item["id"] for item in compact_body] == [item["id"] for item in default_body]
        assert all("checkpoint" not in item for item in compact_body)
        assert compact_body[0]["status"] == default_body[0]["status"]

        default_page = client.get(
            f"/api/cases/{case_id}/runs?limit=1",
            headers=HEADERS,
        ).json()
        assert "checkpoint" in default_page["items"][0]
        compact_page = client.get(
            f"/api/cases/{case_id}/runs?limit=1&include_checkpoint=false",
            headers=HEADERS,
        ).json()
        assert "checkpoint" not in compact_page["items"][0]
        assert compact_page["items"][0]["id"] == default_page["items"][0]["id"]

        single = client.get(
            f"/api/cases/{case_id}/runs/{run['id']}",
            headers=HEADERS,
        )
        assert single.status_code == 200
        assert "checkpoint" in single.json()


def test_runs_list_compact_response_omits_large_checkpoint_payload(
    tmp_path: Path,
) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"api-compact-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    app = create_app(service)
    client = TestClient(app)
    try:
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        started = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "restricted", "max_steps": 6},
        )
        run = wait_for_run(client, case_id, started.json()["id"])
        store = service.manager.get_store(case_id)
        stored = store.get_run(run["id"])
        assert stored is not None
        stored.checkpoint = {
            **stored.checkpoint,
            "padding": "P" * 200_000,
        }
        store.save_run(stored)

        default_body = client.get(f"/api/cases/{case_id}/runs", headers=HEADERS).json()
        compact_body = client.get(
            f"/api/cases/{case_id}/runs?include_checkpoint=false",
            headers=HEADERS,
        ).json()
        assert len(compact_body) == len(default_body) == 1
        assert set(compact_body[0]) == set(default_body[0]) - {"checkpoint"}
        assert {
            key: value for key, value in default_body[0].items() if key != "checkpoint"
        } == compact_body[0]
        assert "checkpoint" not in compact_body[0]
        assert len(json.dumps(compact_body).encode("utf-8")) * 10 < len(
            json.dumps(default_body).encode("utf-8")
        )
        compact_page = client.get(
            f"/api/cases/{case_id}/runs?limit=1&include_checkpoint=false",
            headers=HEADERS,
        ).json()
        assert compact_page["items"][0] == compact_body[0]
        single = client.get(
            f"/api/cases/{case_id}/runs/{run['id']}",
            headers=HEADERS,
        ).json()
        assert single["checkpoint"]["padding"] == "P" * 200_000
    finally:
        client.close()
        service.close()


def test_index_template_cached_and_per_request_token_nonce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import re

    from scout.api.app import WEB_STATIC_DIR

    index_path = WEB_STATIC_DIR / "index.html"
    reads = 0
    original_read_text = Path.read_text

    def counting_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        nonlocal reads
        if self == index_path:
            reads += 1
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", counting_read_text)
    with make_client(tmp_path) as client:
        assert reads == 1
        first = client.get("/")
        second = client.get("/")
        assert first.status_code == second.status_code == 200
        assert reads == 1
        assert "<title>Scout</title>" in first.text
        assert 'name="scout-token" content="test-token"' in first.text
        assert "__SCOUT_TOKEN__" not in first.text
        assert "__SCOUT_NONCE__" not in first.text
        first_nonce = re.search(r'nonce="([^"]+)"', first.text)
        second_nonce = re.search(r'nonce="([^"]+)"', second.text)
        assert first_nonce is not None and second_nonce is not None
        assert first_nonce.group(1) != second_nonce.group(1)
        assert f"'nonce-{first_nonce.group(1)}'" in first.headers["content-security-policy"]
        assert f"'nonce-{second_nonce.group(1)}'" in second.headers["content-security-policy"]


def test_api_restore_maps_lock_and_runtime_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scout.backup as backup_module
    from scout.security.data_lock import DataDirectoryLockedError

    service = ScoutService(
        data_dir=tmp_path / f"api-restore-errors-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    app = create_app(service)
    client = TestClient(app)
    try:

        def locked_restore(*args: Any, **kwargs: Any) -> dict[str, Any]:
            raise DataDirectoryLockedError(tmp_path / "locked-data")

        monkeypatch.setattr(backup_module, "restore_backup", locked_restore)
        locked = client.post("/api/restore", headers=HEADERS, content=b"PK-restore")
        assert locked.status_code == 409
        assert "already in use" in locked.json()["detail"]

        def conflicting_restore(*args: Any, **kwargs: Any) -> dict[str, Any]:
            raise RuntimeError("a restore is already in progress")

        monkeypatch.setattr(backup_module, "restore_backup", conflicting_restore)
        conflict = client.post("/api/restore", headers=HEADERS, content=b"PK-restore")
        assert conflict.status_code == 409
        assert conflict.json()["detail"] == "a restore is already in progress"

        def shutting_down() -> None:
            raise RuntimeError("Scout service is shutting down")

        monkeypatch.setattr(service, "begin_restore", shutting_down)
        unavailable = client.post("/api/restore", headers=HEADERS, content=b"PK-restore")
        assert unavailable.status_code == 503
        assert unavailable.json()["detail"] == "Scout service is shutting down"
    finally:
        client.close()
        service.close()


def test_blocking_report_and_export_run_in_threadpool_without_blocking_health(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"threadpool-report-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    app = create_app(service)
    case = service.create_case(
        title="Report responsiveness",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )
    original_report = service.build_report
    original_export = service.export_case

    def exercise_blocking_endpoint(
        *,
        monkeypatch_attr: str,
        original: Any,
        request_path: str,
        assert_response: Any,
    ) -> None:
        started = threading.Event()
        release = threading.Event()

        def slow_call(*args: Any, **kwargs: Any) -> Any:
            started.set()
            assert release.wait(5.0)
            return original(*args, **kwargs)

        monkeypatch.setattr(service, monkeypatch_attr, slow_call)

        async def scenario() -> None:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                task = asyncio.create_task(client.get(request_path, headers=HEADERS))
                await asyncio.wait_for(asyncio.to_thread(started.wait, 3.0), timeout=4.0)
                health = await asyncio.wait_for(client.get("/api/health"), timeout=2.0)
                assert health.status_code == 200
                release.set()
                response = await asyncio.wait_for(task, timeout=5.0)
                assert response.status_code == 200
                assert_response(response)

        try:
            asyncio.run(scenario())
        finally:
            release.set()

    try:
        exercise_blocking_endpoint(
            monkeypatch_attr="build_report",
            original=original_report,
            request_path=f"/api/cases/{case.id}/report?format=json",
            assert_response=lambda response: (
                response.json()["summary"]["confirmed_findings"] == 0
                if response.status_code == 200
                else False
            ),
        )
        exercise_blocking_endpoint(
            monkeypatch_attr="export_case",
            original=original_export,
            request_path=f"/api/cases/{case.id}/export",
            assert_response=lambda response: response.content.startswith(b"PK"),
        )
    finally:
        service.close()
