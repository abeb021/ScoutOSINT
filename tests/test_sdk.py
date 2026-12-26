from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutAPIError, ScoutClient


def test_sdk_client_end_to_end(tmp_path: Path) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"sdk-{uuid4().hex}",
        provider=DemoProvider(),
        token="sdk-token",
    )
    app = create_app(service)
    test_client = TestClient(app)
    try:
        with ScoutClient(token="sdk-token", client=test_client) as client:
            me = client.me()
            assert me["id"] == "owner"
            assert me["role"] == "admin"

            case = client.create_case(
                title="SDK case",
                question="Which profiles belong to @demo?",
                selector="@demo",
                scope="Synthetic fixture only",
                authorization="Synthetic fixture data",
            )
            case_id = str(case["id"])
            assert any(item["id"] == case_id for item in client.list_cases())

            run = client.start_run(
                case_id,
                mode="restricted",
                playbook="person_username",
                max_steps=8,
                wait=True,
            )
            assert run["status"] == "completed"
            assert client.get_run(case_id, str(run["id"]))["status"] == "completed"
            assert client.replay_run(case_id, str(run["id"]))["chain_valid"] is True
            assert len(client.list_run_events(case_id, str(run["id"]))) > 0

            research_map = client.get_map(case_id)
            dossier = client.get_dossier(case_id)
            assert dossier["case_id"] == case_id
            assert dossier["summary"]["evidence"] == 2
            assert len(dossier["sources"]) == 2
            finding = next(n for n in research_map["nodes"] if n["kind"] == "finding")
            assert finding["status"] == "needs_review"
            decision = client.decide_finding(
                case_id, finding["id"], decision="confirm", note="sdk note"
            )
            assert decision["node"]["status"] == "confirmed"

            report = client.get_report_json(case_id)
            assert report["summary"]["confirmed_findings"] == 1
            markdown = client.export_report(case_id, "markdown")
            assert b"## Confirmed findings" in markdown
            pdf = client.export_report(case_id, "pdf")
            assert pdf.startswith(b"%PDF-1.4")
            assert client.generate_report(case_id)["summary"]["confirmed_findings"] == 1

            evidence = client.list_evidence(case_id)
            assert len(evidence) == 2
            detail = client.get_evidence(case_id, evidence[0]["id"])
            assert detail["raw_text"]
            raw = client.get_evidence_raw(case_id, evidence[0]["id"])
            assert raw
            diagnostics = client.case_diagnostics(case_id)
            assert diagnostics["event_chain_valid"] is True
            assert client.diagnostics()["settings"]["local_first"] is True

            bundle = client.export_case(case_id)
            assert bundle.startswith(b"PK")

            member_result = client.add_team_member("SDK Viewer", "viewer")
            assert member_result["member"]["role"] == "viewer"
            assert member_result["token"].startswith("scout_")
            viewer_token = member_result["token"]
            member_id = member_result["member"]["id"]
            assert any(item["id"] == member_id for item in client.list_team()["members"])
            assert client.update_team_member(member_id, "analyst")["member"]["role"] == "analyst"
            assert client.remove_team_member(member_id)["removed"] == member_id

            with ScoutClient(token=viewer_token, client=test_client) as viewer:
                try:
                    viewer.create_case(
                        title="forbidden",
                        question="q",
                        selector="s",
                        scope="s",
                        authorization="a",
                    )
                    raise AssertionError("viewer should be forbidden")
                except ScoutAPIError as exc:
                    assert exc.status_code in {401, 403}
    finally:
        test_client.close()
        service.close()


def test_sdk_waits_for_approval_flow(tmp_path: Path) -> None:
    from scout.providers.scripted import ScriptedProvider

    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "@demo"},
            },
            {"action": "finish", "summary": "done"},
        ]
    )
    service = ScoutService(
        data_dir=tmp_path / f"sdk-{uuid4().hex}",
        provider=provider,
        token="sdk-token",
    )
    app = create_app(service)
    test_client = TestClient(app)
    try:
        with ScoutClient(token="sdk-token", client=test_client) as client:
            case = client.create_case(
                title="Approval SDK",
                question="q",
                selector="@demo",
                scope="s",
                authorization="a",
            )
            case_id = str(case["id"])
            run = client.start_run(case_id, mode="restricted", max_steps=6, wait=True)
            assert run["status"] == "awaiting_approval"
            steered = client.steer_run(case_id, str(run["id"]), "check policy")
            assert steered["checkpoint"]["steering"]
            pending = client.list_approvals(case_id, status="pending")
            assert len(pending) == 1
            resolved = client.resolve_approval(
                case_id,
                str(pending[0]["id"]),
                approved=True,
                note="ok",
                wait=True,
            )
            assert resolved["approval"]["status"] == "approved"
            assert resolved["run"]["status"] == "completed"
    finally:
        test_client.close()
        service.close()


def test_sdk_default_token_path_honors_scout_data_dir_and_home_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pathlib import Path as _Path

    monkeypatch.delenv("SCOUT_API_TOKEN", raising=False)
    data_dir = tmp_path / "custom-data"
    data_dir.mkdir()
    (data_dir / "api_token").write_text("custom-data-token\n", encoding="utf-8")
    monkeypatch.setenv("SCOUT_DATA_DIR", str(data_dir))
    with ScoutClient() as client:
        assert client.token == "custom-data-token"

    home_dir = tmp_path / "home"
    fallback_dir = home_dir / ".local" / "share" / "scout"
    fallback_dir.mkdir(parents=True)
    (fallback_dir / "api_token").write_text("home-fallback-token\n", encoding="utf-8")
    monkeypatch.delenv("SCOUT_DATA_DIR", raising=False)
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setattr(_Path, "home", classmethod(lambda cls: home_dir))
    with ScoutClient() as client:
        assert client.token == "home-fallback-token"
