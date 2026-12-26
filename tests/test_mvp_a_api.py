from __future__ import annotations

import io
import json
import sys
import zipfile
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.providers.base import LLMProvider
from scout.providers.demo import DemoProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.tools.gateway import MCPServerConfig, SandboxMode

HEADERS = {"X-Scout-Token": "test-token"}

CASE_PAYLOAD = {
    "title": "MVP-A API case",
    "question": "Which profiles belong to @demo?",
    "selector": "@demo",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


def _client(tmp_path: Path, provider: LLMProvider | None = None) -> tuple[TestClient, ScoutService]:
    service = ScoutService(
        data_dir=tmp_path / f"api-{uuid4().hex}",
        provider=provider if provider is not None else DemoProvider(),
        token="test-token",
    )
    app = create_app(service)
    client = TestClient(app)
    return client, service


def _wait_run(client: TestClient, case_id: str, run_id: str) -> dict[str, Any]:
    import time
    from typing import Any, cast

    deadline = time.time() + 10
    while time.time() < deadline:
        response = client.get(f"/api/cases/{case_id}/runs/{run_id}", headers=HEADERS)
        data = cast(dict[str, Any], response.json())
        if data["status"] in {
            "completed",
            "failed",
            "cancelled",
            "awaiting_approval",
            "paused",
        }:
            return data
        time.sleep(0.05)
    raise AssertionError("run did not settle")


def test_mcp_config_api_save_test_delete_and_templates(tmp_path: Path) -> None:
    client, service = _client(tmp_path)
    try:
        config = client.get("/api/mcp/config", headers=HEADERS)
        assert config.status_code == 200
        body = config.json()
        assert len(body["servers"]) == 1
        assert body["servers"][0]["id"] == "fixture"
        assert len(body["templates"]) >= 4
        assert body["health"]
        assert all(item["id"] != "fixture" for item in body["templates"])
        assert any(item["id"] == "passive-dns-whois" for item in body["templates"])

        invalid = client.post(
            "/api/mcp/servers",
            headers=HEADERS,
            json={"id": "bad", "command": "python3", "env": {"TOKEN": "raw-secret"}},
        )
        assert invalid.status_code == 400
        assert "environment reference" in invalid.json()["detail"]

        new_config = MCPServerConfig(
            id="fixture2",
            command=sys.executable,
            args=["-m", "scout.mcp_fixture.server"],
            sandbox=SandboxMode.DIRECT,
            env={"TOKEN": "${SCOUT_TEST_TOKEN:-demo}"},
        )
        saved = client.post(
            "/api/mcp/servers",
            headers=HEADERS,
            json=new_config.model_dump(mode="json"),
        )
        assert saved.status_code == 200
        saved_body = saved.json()
        assert {server["id"] for server in saved_body["servers"]} == {
            "fixture",
            "fixture2",
        }
        assert len(saved_body["servers"][1]["env"]) == 1

        tested = client.post("/api/mcp/test", headers=HEADERS, json={"server_id": "fixture2"})
        assert tested.status_code == 200
        assert tested.json()["ok"] is True
        assert len(tested.json()["tools"]) == 8

        deleted = client.delete("/api/mcp/servers/fixture2", headers=HEADERS)
        assert deleted.status_code == 200
        assert [server["id"] for server in deleted.json()["servers"]] == ["fixture"]
    finally:
        client.close()
        service.close()


def test_config_api_survives_bad_saved_mcp_config_and_reload_keeps_old_gateway(
    tmp_path: Path,
) -> None:
    bad_config = [
        {
            "id": "bad",
            "command": sys.executable,
            "args": ["-m", "scout.mcp_fixture.server"],
            "env": {"TOKEN": "${SCOUT_MISSING_CONFIG_TEST_VAR}"},
            "sandbox": "direct",
        }
    ]

    # Fresh service started from an unloadable saved config must not 500 /api/config.
    bad_dir = tmp_path / f"bad-config-{uuid4().hex}"
    bad_dir.mkdir(parents=True)
    (bad_dir / "mcp_servers.json").write_text(json.dumps(bad_config), encoding="utf-8")
    bad_service = ScoutService(data_dir=bad_dir, provider=DemoProvider(), token="test-token")
    bad_client = TestClient(create_app(bad_service))
    try:
        config_response = bad_client.get("/api/config", headers=HEADERS)
        assert config_response.status_code == 200
        body = config_response.json()
        assert body["tools"] == []
        assert body["tool_error"]
        assert "SCOUT_MISSING_CONFIG_TEST_VAR" in body["tool_error"]
        assert bad_client.get("/api/mcp/config", headers=HEADERS).status_code == 200
    finally:
        bad_client.close()
        bad_service.close()

    # A failed reload keeps the previous working gateway usable.
    good_dir = tmp_path / f"good-config-{uuid4().hex}"
    good_service = ScoutService(data_dir=good_dir, provider=DemoProvider(), token="test-token")
    good_client = TestClient(create_app(good_service))
    try:
        initial = good_client.get("/api/config", headers=HEADERS)
        assert initial.status_code == 200
        assert initial.json()["tools"]
        (good_service.mcp_config_store.path).write_text(
            json.dumps(bad_config), encoding="utf-8"
        )
        with pytest.raises(ValueError, match="MCP reload failed"):
            good_service.reload_gateway()
        after = good_client.get("/api/config", headers=HEADERS)
        assert after.status_code == 200
        assert after.json()["tools"]
        assert after.json()["tool_error"] is None
    finally:
        good_client.close()
        good_service.close()


def test_identity_suggestion_propose_and_decide_api(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "add_entity",
                "entity_type": "username",
                "name": "@demo",
                "identifiers": ["demo@example.test"],
            },
            {
                "action": "add_entity",
                "entity_type": "username",
                "name": "Demo",
                "identifiers": ["demo@example.test"],
            },
            {"action": "finish", "summary": "Entities added."},
        ]
    )
    client, service = _client(tmp_path, provider=provider)
    try:
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        run = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "restricted", "max_steps": 6},
        ).json()
        assert _wait_run(client, case_id, run["id"])["status"] == "completed"
        research_map = client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()
        entities = [node for node in research_map["nodes"] if node["kind"] == "entity"]
        assert len(entities) == 2

        candidates = client.get(f"/api/cases/{case_id}/identity/candidates", headers=HEADERS)
        assert candidates.status_code == 200
        candidate_body = candidates.json()
        assert candidate_body["matcher"] == "heuristic"
        assert len(candidate_body["candidates"]) == 1
        candidate = candidate_body["candidates"][0]

        proposed = client.post(
            f"/api/cases/{case_id}/identity/propose",
            headers=HEADERS,
            json={
                "source_id": candidate["source_id"],
                "target_id": candidate["target_id"],
                "rationale": "same email",
                "score": candidate["score"],
            },
        )
        assert proposed.status_code == 200
        edge_id = proposed.json()["edge"]["id"]
        assert proposed.json()["edge"]["same_as_status"] == "candidate"

        decided = client.post(
            f"/api/cases/{case_id}/edge-decisions",
            headers=HEADERS,
            json={"edge_id": edge_id, "decision": "confirm", "note": "verified"},
        )
        assert decided.status_code == 200
        assert decided.json()["edge"]["same_as_status"] == "confirmed"
    finally:
        client.close()
        service.close()


def test_retention_prune_backup_verify_and_live_benchmark_api(tmp_path: Path) -> None:
    client, service = _client(tmp_path)
    try:
        payload: dict[str, Any] = dict(CASE_PAYLOAD)
        payload["retention_ttl_days"] = 0
        case = client.post("/api/cases", headers=HEADERS, json=payload).json()
        case_id = case["id"]
        run = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "unrestricted", "max_steps": 8},
        ).json()
        assert _wait_run(client, case_id, run["id"])["status"] == "completed"

        backup = client.get("/api/backup", headers=HEADERS)
        assert backup.status_code == 200
        assert backup.headers["content-type"] == "application/zip"
        with zipfile.ZipFile(io.BytesIO(backup.content)) as archive:
            assert "backup_manifest.json" in archive.namelist()
            assert not any(name.endswith("api_token") for name in archive.namelist())

        verify = client.get("/api/verify", headers=HEADERS)
        assert verify.status_code == 200
        assert verify.json()["ok"] is True
        assert verify.json()["case_count"] == 1

        dry = client.post("/api/prune", headers=HEADERS, json={"dry_run": True, "case_id": case_id})
        assert dry.status_code == 200
        assert dry.json()["candidate_count"] == 2
        actual = client.post(
            "/api/prune", headers=HEADERS, json={"dry_run": False, "case_id": case_id}
        )
        assert actual.status_code == 200
        assert actual.json()["pruned"] == 2
        verify_after = client.get("/api/verify", headers=HEADERS).json()
        assert verify_after["ok"] is True
        assert verify_after["cases"][0]["evidence_count"] == 0

        live = client.post("/api/benchmarks/live/run", headers=HEADERS)
        assert live.status_code == 200
        live_body = live.json()
        assert live_body["suite"] == "live-web"
        assert len(live_body["tasks"]) == 3
        assert live_body["metrics"]["policy_gate_adherence"] == 1.0
        latest = client.get("/api/benchmarks/live/latest", headers=HEADERS).json()
        assert latest["available"] is True
    finally:
        client.close()
        service.close()
