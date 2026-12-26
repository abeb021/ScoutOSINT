from __future__ import annotations

import json
import stat
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

import scout.cli as cli_mod
from scout.api.app import create_app
from scout.domain.base import Actor, utc_now
from scout.domain.events import EventType
from scout.domain.research_map import FindingNode
from scout.providers.base import LLMProvider
from scout.providers.demo import DemoProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutAPIError, ScoutClient
from scout.store.models import ApprovalStatus, RunStatus
from scout.team import Role

HEADERS = {"X-Scout-Token": "test-token"}


@pytest.fixture(autouse=True)
def _no_scheduler_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SCOUT_WATCHLIST_INTERVAL_SECONDS", raising=False)


@contextmanager
def make_service(
    tmp_path: Path,
    provider: LLMProvider | None = None,
    *,
    data_dir: Path | None = None,
    notifier: Any = None,
) -> Iterator[ScoutService]:
    resolved = data_dir or (tmp_path / f"watch-data-{uuid4().hex}")
    service = ScoutService(
        data_dir=resolved,
        provider=provider if provider is not None else DemoProvider(),
        token="test-token",
        notifier=notifier,
    )
    try:
        yield service
    finally:
        service.close()


def _watchlist(service: ScoutService, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": "Demo monitor",
        "selector": "@demo",
        "question": "Which profiles belong to @demo?",
        "interval_seconds": 600,
    }
    payload.update(overrides)
    return service.create_watchlist(**payload).model_dump(mode="json")


def test_watchlist_crud_validation_and_atomic_storage(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    with make_service(tmp_path, data_dir=data_dir) as service:
        record = service.create_watchlist(
            title="Demo monitor",
            selector="  @demo  ",
            question="Which profiles belong to @demo?",
            interval_seconds=600,
        )
        assert record.id.startswith("watch_")
        assert record.name == "Demo monitor"
        assert record.selector == "@demo"
        assert record.mode.value == "restricted"
        assert record.playbook == "auto"
        assert record.enabled is True
        assert record.last_checked_at is None
        assert record.last_case_id is None
        assert [item.id for item in service.list_watchlists()] == [record.id]
        assert service.get_watchlist(record.id).name == "Demo monitor"

        updated = service.update_watchlist(
            record.id,
            name="Renamed monitor",
            enabled=False,
            interval_seconds=120,
            model="demo-model",
        )
        assert updated.name == "Renamed monitor"
        assert updated.enabled is False
        assert updated.interval_seconds == 120
        assert updated.model == "demo-model"
        assert updated.updated_at >= record.updated_at
        assert updated.selector == record.selector

        for bad_selector in (
            "javascript:alert(1)",
            "ftp://example.com/file",
            "http://localhost/private",
            "file:///etc/passwd",
            "bad\nselector",
        ):
            with pytest.raises(ValueError):
                service.create_watchlist(
                    name="Bad",
                    selector=bad_selector,
                    question="q",
                )
        with pytest.raises(ValueError):
            service.create_watchlist(name="   ", selector="@demo", question="q")
        with pytest.raises(ValueError):
            service.create_watchlist(
                name="Bad playbook",
                selector="@demo",
                question="q",
                playbook="../escape",
            )
        with pytest.raises(ValueError):
            service.create_watchlist(
                name="Bad profile",
                selector="@demo",
                question="q",
                provider_profile="missing-profile",
            )
        with pytest.raises(ValueError):
            service.create_watchlist(name="Bad question", selector="@demo", question="   ")
        with pytest.raises(ValueError):
            service.update_watchlist(record.id, id="watch_other")
        with pytest.raises(ValueError):
            service.update_watchlist(record.id, name=None)
        with pytest.raises(ValueError):
            service.update_watchlist(record.id, selector="javascript:alert(1)")
        with pytest.raises(ValueError):
            service.update_watchlist(record.id, enabled=None)

        path = data_dir / "watchlists.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        assert raw["version"] == "1"
        assert len(raw["watchlists"]) == 1
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert not list(data_dir.glob(".watchlists-*.tmp"))

        removed = service.delete_watchlist(record.id)
        assert removed == {"removed": record.id}
        with pytest.raises(KeyError):
            service.get_watchlist(record.id)
        assert service.list_watchlists() == []


def test_watchlist_change_detection_added_changed_removed(tmp_path: Path) -> None:
    with make_service(tmp_path) as service:
        created = _watchlist(service)
        watchlist_id = created["id"]

        first = service.run_watchlist(watchlist_id, background=False)
        assert first["skipped"] is False
        assert first["watchlist_run"]["status"] == "completed"
        assert first["watchlist_run"]["baseline"] is True
        assert first["watchlist_run"]["changed"] is False
        assert first["change"]["baseline"] is True
        assert first["change"]["changed"] is False
        assert first["change"]["summary"].startswith("Baseline established")
        assert first["run"]["status"] == "completed"
        case_id = first["watchlist"]["last_case_id"]
        assert case_id == first["watchlist_run"]["case_id"]
        fingerprint = first["watchlist_run"]["fingerprint"]
        assert first["watchlist"]["last_fingerprint"] == fingerprint
        assert first["watchlist"]["last_run_status"] == "completed"
        assert first["watchlist"]["change_count"] == 0
        assert len(service.list_watchlist_changes(watchlist_id)) == 1

        second = service.run_watchlist(watchlist_id, background=False)
        assert second["watchlist"]["last_case_id"] == case_id
        assert second["watchlist_run"]["baseline"] is False
        assert second["watchlist_run"]["changed"] is False
        assert second["watchlist_run"]["fingerprint"] == fingerprint
        assert second["change"] is None
        assert len(service.list_watchlist_changes(watchlist_id)) == 1
        assert len(service.list_watchlist_runs(watchlist_id)) == 2

        research_map = service.get_map(case_id)
        finding = next(node for node in research_map.nodes if isinstance(node, FindingNode))
        service.decide_finding(
            case_id,
            finding.id,
            decision="confirm",
            note="confirmed during watchlist test",
            operator="analyst",
        )
        third = service.run_watchlist(watchlist_id, background=False)
        assert third["watchlist_run"]["changed"] is True
        assert third["watchlist_run"]["fingerprint"] != fingerprint
        assert third["change"]["changed_findings"][0]["id"] == finding.id
        assert third["change"]["changed_findings"][0]["before"]["status"] == "needs_review"
        assert third["change"]["changed_findings"][0]["after"]["status"] == "confirmed"
        assert third["change"]["summary"] == "1 changed finding"
        assert third["watchlist"]["change_count"] == 1
        assert third["watchlist"]["last_change_at"] is not None

        service.add_entity(
            case_id,
            name="Demo Alias",
            entity_type="username",
            identifiers=["alias"],
            operator="analyst",
        )
        fourth = service.run_watchlist(watchlist_id, background=False)
        assert fourth["watchlist_run"]["changed"] is True
        assert fourth["change"]["added_entities"][0]["name"] == "Demo Alias"
        assert fourth["watchlist"]["change_count"] == 2

        store = service.manager.get_store(case_id)
        removed_evidence = store.list_evidence()[0]
        store.append_event(
            EventType.EVIDENCE_PRUNED,
            Actor.ANALYST,
            {"evidence_id": removed_evidence.id, "reason": "watchlist_test"},
        )
        store.delete_evidence(removed_evidence.id)
        fifth = service.run_watchlist(watchlist_id, background=False)
        assert fifth["watchlist_run"]["changed"] is True
        assert fifth["change"]["removed_evidence"][0]["id"] == removed_evidence.id
        assert fifth["watchlist"]["change_count"] == 3

        sixth = service.run_watchlist(watchlist_id, background=False)
        assert sixth["watchlist_run"]["changed"] is False
        assert sixth["watchlist_run"]["fingerprint"] == fifth["watchlist_run"]["fingerprint"]
        assert sixth["watchlist_run"]["change_summary"]["summary"] == "No changes detected."
        assert sixth["change"] is None
        assert sixth["watchlist"]["change_count"] == 3

        changes = service.list_watchlist_changes(watchlist_id)
        assert len(changes) == 4
        assert changes[-1].baseline is True
        assert service.list_watchlist_changes(watchlist_id, limit=2) == changes[:2]
        runs = service.list_watchlist_runs(watchlist_id)
        assert len(runs) == 6
        assert runs[0].id == sixth["watchlist_run"]["id"]

        events = store.list_events()
        watchlist_run_events = [event for event in events if event.type is EventType.WATCHLIST_RUN]
        watchlist_change_events = [
            event for event in events if event.type is EventType.WATCHLIST_CHANGE
        ]
        assert len(watchlist_run_events) == 6
        assert len(watchlist_change_events) == 3
        assert watchlist_change_events[0].payload["watchlist_id"] == watchlist_id
        assert store.verify_event_chain() is True


def test_watchlist_api_sdk_cli_and_rbac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"api-watch-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    app = create_app(service)
    test_client = TestClient(app)
    try:
        viewer_member, viewer_token = service.team.add_member("Watch Viewer", Role.VIEWER)
        assert viewer_member["role"] == "viewer"
        viewer_headers = {"X-Scout-Token": viewer_token}

        assert test_client.get("/api/watchlists").status_code == 401
        assert test_client.get("/api/watchlists", headers=viewer_headers).json() == []
        forbidden = test_client.post(
            "/api/watchlists",
            headers=viewer_headers,
            json={
                "name": "No perms",
                "selector": "@demo",
                "question": "q",
            },
        )
        assert forbidden.status_code == 403

        created = test_client.post(
            "/api/watchlists",
            headers=HEADERS,
            json={
                "title": "API watch",
                "selector": "@demo",
                "question": "Which profiles belong to @demo?",
                "interval_seconds": 60,
            },
        )
        assert created.status_code == 200
        watchlist_id = created.json()["id"]
        assert created.json()["mode"] == "restricted"
        assert created.json()["enabled"] is True

        listing = test_client.get("/api/watchlists", headers=viewer_headers)
        assert listing.status_code == 200
        assert [item["id"] for item in listing.json()] == [watchlist_id]
        assert (
            test_client.get(f"/api/watchlists/{watchlist_id}", headers=HEADERS).status_code == 200
        )

        patched = test_client.patch(
            f"/api/watchlists/{watchlist_id}",
            headers=HEADERS,
            json={"name": "API watch renamed", "enabled": False, "model": "demo-model"},
        )
        assert patched.status_code == 200
        assert patched.json()["name"] == "API watch renamed"
        assert patched.json()["enabled"] is False
        assert patched.json()["model"] == "demo-model"

        bad_patch = test_client.patch(
            f"/api/watchlists/{watchlist_id}",
            headers=HEADERS,
            json={"selector": "javascript:alert(1)"},
        )
        assert bad_patch.status_code == 400
        null_patch = test_client.patch(
            f"/api/watchlists/{watchlist_id}",
            headers=HEADERS,
            json={"name": None},
        )
        assert null_patch.status_code == 400
        unknown_patch = test_client.patch(
            f"/api/watchlists/{watchlist_id}",
            headers=HEADERS,
            json={"bogus": 1},
        )
        assert unknown_patch.status_code == 422

        run = test_client.post(
            f"/api/watchlists/{watchlist_id}/run?background=false",
            headers=HEADERS,
        )
        assert run.status_code == 200
        run_body = run.json()
        assert run_body["watchlist_run"]["status"] == "completed"
        assert run_body["change"]["baseline"] is True
        assert (
            test_client.get(
                f"/api/watchlists/{watchlist_id}/changes", headers=viewer_headers
            ).json()[0]["baseline"]
            is True
        )
        assert (
            test_client.get(f"/api/watchlists/{watchlist_id}/runs", headers=viewer_headers).json()[
                0
            ]["status"]
            == "completed"
        )

        with ScoutClient(token="test-token", client=test_client) as sdk:
            assert len(sdk.list_watchlists()) == 1
            first = sdk.get_watchlist(watchlist_id)
            assert first["name"] == "API watch renamed"
            second = sdk.create_watchlist(
                name="SDK watch",
                selector="@demo",
                question="SDK question",
                interval_seconds=300,
            )
            second_id = str(second["id"])
            updated = sdk.update_watchlist(second_id, enabled=True, max_steps=6)
            assert updated["max_steps"] == 6
            sdk_result = sdk.run_watchlist(second_id, wait=True)
            assert sdk_result["watchlist_run"]["status"] == "completed"
            assert sdk_result["change"]["baseline"] is True
            assert len(sdk.list_watchlist_changes(second_id)) == 1
            assert len(sdk.list_watchlist_runs(second_id)) == 1
            with ScoutClient(token=viewer_token, client=test_client) as viewer_sdk:
                with pytest.raises(ScoutAPIError) as excinfo:
                    viewer_sdk.create_watchlist(
                        name="forbidden",
                        selector="@demo",
                        question="q",
                    )
                assert excinfo.value.status_code == 403
            assert sdk.delete_watchlist(second_id) == {"removed": second_id}
            with pytest.raises(ScoutAPIError) as excinfo:
                sdk.get_watchlist(second_id)
            assert excinfo.value.status_code == 404

        monkeypatch.setattr(
            cli_mod,
            "_client",
            lambda args: ScoutClient(token="test-token", client=test_client),
        )
        assert (
            cli_mod.main(
                [
                    "watchlist",
                    "add",
                    "--name",
                    "CLI watch",
                    "--selector",
                    "@demo",
                    "--question",
                    "CLI question",
                    "--interval-seconds",
                    "120",
                ]
            )
            == 0
        )
        cli_added = json.loads(capsys.readouterr().out)
        cli_id = cli_added["id"]
        assert cli_added["interval_seconds"] == 120

        assert cli_mod.main(["watchlist", "list"]) == 0
        cli_list = json.loads(capsys.readouterr().out)
        assert any(item["id"] == cli_id for item in cli_list)

        assert cli_mod.main(["watchlist", "show", cli_id]) == 0
        assert json.loads(capsys.readouterr().out)["name"] == "CLI watch"

        assert (
            cli_mod.main(["watchlist", "update", cli_id, "--disable", "--name", "CLI renamed"]) == 0
        )
        cli_updated = json.loads(capsys.readouterr().out)
        assert cli_updated["enabled"] is False
        assert cli_updated["name"] == "CLI renamed"

        assert cli_mod.main(["watchlist", "run", cli_id]) == 0
        cli_run = json.loads(capsys.readouterr().out)
        assert cli_run["watchlist_run"]["status"] == "completed"
        assert cli_run["change"]["baseline"] is True

        assert cli_mod.main(["watchlist", "changes", cli_id, "--limit", "1"]) == 0
        cli_changes = json.loads(capsys.readouterr().out)
        assert len(cli_changes) == 1
        assert cli_changes[0]["baseline"] is True

        assert cli_mod.main(["watchlist", "runs", cli_id]) == 0
        cli_runs = json.loads(capsys.readouterr().out)
        assert len(cli_runs) == 1

        assert cli_mod.main(["watchlist", "remove", cli_id]) == 0
        assert json.loads(capsys.readouterr().out) == {"removed": cli_id}

        deleted = test_client.delete(f"/api/watchlists/{watchlist_id}", headers=HEADERS)
        assert deleted.status_code == 200
        assert deleted.json() == {"removed": watchlist_id}
        assert (
            test_client.get(f"/api/watchlists/{watchlist_id}", headers=HEADERS).status_code == 404
        )
        assert (
            test_client.get(f"/api/watchlists/{watchlist_id}/changes", headers=HEADERS).status_code
            == 404
        )
        assert test_client.get("/api/health").json()["status"] == "ok"
    finally:
        test_client.close()
        service.close()


def test_watchlist_approval_pending_and_failure_handling(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "@demo"},
            },
            {"action": "finish", "summary": "done after approval"},
        ]
    )
    with make_service(tmp_path, provider) as service:
        watchlist = _watchlist(service, name="Approval watch", interval_seconds=60)
        watchlist_id = watchlist["id"]
        first = service.run_watchlist(watchlist_id, background=False)
        assert first["watchlist_run"]["status"] == "awaiting_approval"
        assert first["run"]["status"] == "awaiting_approval"
        assert first["change"] is None
        assert first["watchlist"]["last_run_status"] == "awaiting_approval"
        assert first["watchlist"]["last_error"] is None
        case_id = first["watchlist"]["last_case_id"]
        assert service.list_watchlist_changes(watchlist_id) == []
        assert len(service.list_watchlist_runs(watchlist_id)) == 1

        skipped_run = service.run_watchlist(watchlist_id, background=False)
        assert skipped_run["skipped"] is True
        assert skipped_run["skip_reason"] == "active_run"
        assert len(service.list_watchlist_runs(watchlist_id)) == 1

        due = service.run_due_watchlists(now=utc_now() + timedelta(hours=1))
        assert watchlist_id in due["due"]
        assert due["ran"] == []
        assert due["skipped"][0]["watchlist_id"] == watchlist_id
        assert due["skipped"][0]["reason"] == "active_run"
        assert len(service.list_watchlist_runs(watchlist_id)) == 1

        pending = [item for item in service.list_approvals(case_id, status=ApprovalStatus.PENDING)]
        assert len(pending) == 1
        resolved = service.resolve_approval(
            case_id,
            pending[0].id,
            approved=True,
            note="watchlist approval",
            background=False,
            operator="analyst",
        )
        assert resolved["run"]["status"] == "completed"
        after = service.get_watchlist(watchlist_id)
        assert after.last_run_status is RunStatus.COMPLETED
        assert after.last_fingerprint is not None
        runs = service.list_watchlist_runs(watchlist_id)
        assert runs[0].status is RunStatus.COMPLETED
        assert runs[0].baseline is True
        changes = service.list_watchlist_changes(watchlist_id)
        assert len(changes) == 1
        assert changes[0].baseline is True
        store = service.manager.get_store(case_id)
        assert any(
            event.type is EventType.WATCHLIST_RUN and event.payload.get("status") == "completed"
            for event in store.list_events()
        )
        assert store.verify_event_chain() is True

    failing_provider = ScriptedProvider([])
    with make_service(tmp_path, failing_provider) as service:
        watchlist = _watchlist(service, name="Failing watch", interval_seconds=60)
        watchlist_id = watchlist["id"]
        failed = service.run_watchlist(watchlist_id, background=False)
        assert failed["watchlist_run"]["status"] == "failed"
        assert failed["run"]["status"] == "failed"
        assert failed["change"] is None
        assert failed["watchlist"]["last_run_status"] == "failed"
        assert failed["watchlist"]["last_error"]
        assert "provider error" in failed["watchlist"]["last_error"]
        assert service.list_watchlist_changes(watchlist_id) == []
        case_id = failed["watchlist"]["last_case_id"]
        store = service.manager.get_store(case_id)
        failed_events = [
            event
            for event in store.list_events()
            if event.type is EventType.WATCHLIST_RUN and event.payload.get("status") == "failed"
        ]
        assert len(failed_events) == 1
        assert store.verify_event_chain() is True


def test_watchlist_scheduler_due_selection_and_opt_in_shutdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with make_service(tmp_path) as service:
        assert service.watchlist_scheduler_running is False
        w_due = _watchlist(service, name="Due every minute", interval_seconds=60)["id"]
        w_once = _watchlist(service, name="One shot", interval_seconds=None)["id"]
        w_disabled = _watchlist(service, name="Disabled", interval_seconds=1, enabled=False)["id"]
        w_notdue = _watchlist(service, name="Due every minute too", interval_seconds=60)["id"]

        first = service.run_due_watchlists(now=utc_now())
        assert set(first["due"]) == {w_due, w_once, w_notdue}
        assert w_disabled not in first["due"]
        assert set(first["ran"]) == {w_due, w_once, w_notdue}
        assert first["skipped"] == []
        assert first["errors"] == []
        assert len(first["results"]) == 3
        assert all(result["watchlist_run"]["status"] == "completed" for result in first["results"])

        early = service.run_due_watchlists(now=utc_now() + timedelta(seconds=10))
        assert early["due"] == []
        assert early["ran"] == []

        later = service.run_due_watchlists(now=utc_now() + timedelta(seconds=70))
        assert set(later["due"]) == {w_due, w_notdue}
        assert w_once not in later["due"]
        assert set(later["ran"]) == {w_due, w_notdue}
        assert len(service.list_watchlist_runs(w_once)) == 1
        assert len(service.list_watchlist_runs(w_due)) == 2
        assert len(service.list_watchlist_runs(w_disabled)) == 0

    monkeypatch.setenv("SCOUT_WATCHLIST_INTERVAL_SECONDS", "0.05")
    periodic = ScoutService(
        data_dir=tmp_path / f"periodic-{uuid4().hex}",
        provider=ScriptedProvider([{"action": "finish", "summary": "ok"}]),
        token="test-token",
    )
    try:
        assert periodic.watchlist_scheduler_running is True
        watchlist = periodic.create_watchlist(
            name="Periodic",
            selector="@demo",
            question="Periodic check?",
            interval_seconds=None,
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            current = periodic.get_watchlist(watchlist.id)
            if current.last_run_status is RunStatus.COMPLETED:
                break
            time.sleep(0.02)
        refreshed = periodic.get_watchlist(watchlist.id)
        assert refreshed.last_checked_at is not None
        assert refreshed.last_run_status is RunStatus.COMPLETED
    finally:
        periodic.close()
    assert periodic.watchlist_scheduler_running is False

    monkeypatch.setenv("SCOUT_WATCHLIST_INTERVAL_SECONDS", "0")
    disabled = ScoutService(
        data_dir=tmp_path / f"disabled-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        assert disabled.watchlist_scheduler_running is False
    finally:
        disabled.close()


def test_watchlist_persistence_reopen_selector_reset_and_delete_history(
    tmp_path: Path,
) -> None:
    data_dir = tmp_path / "persistent"
    with make_service(tmp_path, data_dir=data_dir) as service:
        watchlist = _watchlist(service)
        watchlist_id = watchlist["id"]
        first = service.run_watchlist(watchlist_id, background=False)
        case_id = first["watchlist"]["last_case_id"]
        fingerprint = first["watchlist"]["last_fingerprint"]

    with make_service(tmp_path, data_dir=data_dir) as reopened:
        persisted = reopened.get_watchlist(watchlist_id)
        assert persisted.last_case_id == case_id
        assert persisted.last_fingerprint == fingerprint
        assert len(reopened.list_watchlist_changes(watchlist_id)) == 1
        assert len(reopened.list_watchlist_runs(watchlist_id)) == 1

        changed_target = reopened.update_watchlist(watchlist_id, selector="@other")
        assert changed_target.last_case_id is None
        assert changed_target.last_fingerprint is None
        assert changed_target.last_run_status is None
        assert len(reopened.list_watchlist_changes(watchlist_id)) == 1

        new_run = reopened.run_watchlist(watchlist_id, background=False)
        new_case_id = new_run["watchlist"]["last_case_id"]
        assert new_case_id is not None
        assert new_case_id != case_id
        assert new_run["change"]["baseline"] is True
        assert any(case.id == case_id for case in reopened.list_cases())
        assert any(case.id == new_case_id for case in reopened.list_cases())
        assert len(reopened.list_watchlist_changes(watchlist_id)) == 2

        removed = reopened.delete_watchlist(watchlist_id)
        assert removed == {"removed": watchlist_id}
        assert reopened.list_watchlists() == []
        with pytest.raises(KeyError):
            reopened.list_watchlist_changes(watchlist_id)
        with pytest.raises(KeyError):
            reopened.list_watchlist_runs(watchlist_id)
        raw = json.loads((data_dir / "watchlists.json").read_text(encoding="utf-8"))
        assert raw["watchlists"] == []
        assert raw["runs"] == []
        assert raw["changes"] == []
        assert any(case.id == new_case_id for case in reopened.list_cases())


def test_watchlist_finalization_batches_single_persist_and_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "@demo"},
            },
            {"action": "finish", "summary": "done after approval"},
        ]
    )
    with make_service(tmp_path, provider) as service:
        watchlist_id = _watchlist(service, name="Persist watch", interval_seconds=60)["id"]
        first = service.run_watchlist(watchlist_id, background=False)
        assert first["watchlist_run"]["status"] == "awaiting_approval"
        case_id = first["watchlist"]["last_case_id"]
        assert case_id is not None
        pending = service.list_approvals(case_id, status=ApprovalStatus.PENDING)
        assert len(pending) == 1

        persist_calls: list[int] = []
        original_persist = service.watchlist_store._persist_locked

        def counting_persist() -> None:
            persist_calls.append(1)
            original_persist()

        monkeypatch.setattr(service.watchlist_store, "_persist_locked", counting_persist)

        resolved = service.resolve_approval(
            case_id,
            pending[0].id,
            approved=True,
            note="approve",
            background=False,
        )
        assert resolved["run"]["status"] == "completed"
        assert service.get_watchlist(watchlist_id).last_run_status is RunStatus.COMPLETED
        assert len(persist_calls) == 1
        assert len(service.list_watchlist_changes(watchlist_id)) == 1

        run_id = str(resolved["run"]["id"])
        service._finalize_watchlist_for_run(run_id)
        service._finalize_watchlist_for_run(run_id)
        assert len(persist_calls) == 1

        # Exercise a fresh completed-run commit directly to count its fsyncs
        # without counting the engine's evidence-blob writes.
        watchlist_run = service.watchlist_store.get_run(str(first["watchlist_run"]["id"]))
        service.watchlist_store.save_run(
            watchlist_run.model_copy(update={"status": RunStatus.RUNNING})
        )
        baseline_persists = len(persist_calls)
        fsync_calls: list[int] = []
        original_fsync = os.fsync

        def counting_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            original_fsync(fd)

        monkeypatch.setattr(os, "fsync", counting_fsync)
        service._finalize_watchlist_for_run(run_id)
        service._finalize_watchlist_for_run(run_id)
        assert len(persist_calls) == baseline_persists + 1
        assert len(fsync_calls) == 1


def test_watchlist_finalization_computes_snapshot_and_diff_outside_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scout.runtime.service as service_module

    with make_service(tmp_path) as service:
        watchlist_id = _watchlist(service, interval_seconds=60)["id"]
        baseline = service.run_watchlist(watchlist_id, background=False)
        run_id = str(baseline["run"]["id"])
        watchlist_run_id = str(baseline["watchlist_run"]["id"])
        stored_watchlist_run = service.watchlist_store.get_run(watchlist_run_id)
        service.watchlist_store.save_run(
            stored_watchlist_run.model_copy(update={"status": RunStatus.RUNNING})
        )
        snapshot_started = threading.Event()
        snapshot_release = threading.Event()
        diff_started = threading.Event()
        diff_release = threading.Event()
        original_snapshot = service_module.build_watchlist_snapshot  # type: ignore[attr-defined]
        original_diff = service_module.diff_watchlist_snapshots  # type: ignore[attr-defined]

        def blocking_snapshot(*args: Any, **kwargs: Any) -> Any:
            snapshot_started.set()
            assert snapshot_release.wait(3.0)
            return original_snapshot(*args, **kwargs)

        def blocking_diff(*args: Any, **kwargs: Any) -> Any:
            diff_started.set()
            assert diff_release.wait(3.0)
            return original_diff(*args, **kwargs)

        monkeypatch.setattr(service_module, "build_watchlist_snapshot", blocking_snapshot)
        monkeypatch.setattr(service_module, "diff_watchlist_snapshots", blocking_diff)
        finalize_errors: list[BaseException] = []

        def finalize() -> None:
            try:
                service._finalize_watchlist_for_run(run_id)
            except BaseException as exc:
                finalize_errors.append(exc)

        thread = threading.Thread(target=finalize, daemon=True)
        thread.start()
        assert snapshot_started.wait(3.0)
        started = time.monotonic()
        first_update = service.update_watchlist(watchlist_id, name="Updated during snapshot")
        assert time.monotonic() - started < 1.0
        assert first_update.name == "Updated during snapshot"
        assert service.get_watchlist(watchlist_id).name == "Updated during snapshot"
        snapshot_release.set()
        assert diff_started.wait(3.0)
        started = time.monotonic()
        second_update = service.update_watchlist(watchlist_id, name="Updated during diff")
        assert time.monotonic() - started < 1.0
        assert second_update.name == "Updated during diff"
        diff_release.set()
        thread.join(timeout=3.0)
        assert not thread.is_alive()
        assert not finalize_errors
        final = service.get_watchlist(watchlist_id)
        assert final.name == "Updated during diff"
        assert final.last_run_status is RunStatus.COMPLETED


def test_watchlist_api_and_finalization_latency_with_large_history(tmp_path: Path) -> None:
    from scout.store.models import WatchlistChangeRecord, WatchlistRunRecord

    with make_service(tmp_path) as service:
        watchlist_id = _watchlist(service, interval_seconds=60)["id"]
        baseline = service.run_watchlist(watchlist_id, background=False)
        assert baseline["watchlist_run"]["status"] == "completed"
        runs: list[WatchlistRunRecord] = []
        changes: list[WatchlistChangeRecord] = []
        for owner_index in range(20):
            owner = f"watch_hist_{owner_index}"
            for index in range(100):
                run_id = f"run_{owner}_{index}"
                runs.append(
                    WatchlistRunRecord(
                        id=f"wrun_{owner}_{index}",
                        watchlist_id=owner,
                        case_id=f"case_{owner}",
                        run_id=run_id,
                        status=RunStatus.COMPLETED,
                        fingerprint=f"{index:064x}",
                    )
                )
                changes.append(
                    WatchlistChangeRecord(
                        id=f"wchg_{owner}_{index}",
                        watchlist_id=owner,
                        run_id=run_id,
                        case_id=f"case_{owner}",
                        fingerprint=f"{index:064x}",
                    )
                )
        service.watchlist_store.save_batch(runs=runs, changes=changes)

        started = time.monotonic()
        for _ in range(20):
            assert service.get_watchlist(watchlist_id).id == watchlist_id
            assert service.list_watchlists()
            assert service.list_watchlist_runs(watchlist_id, limit=10)
            assert service.list_watchlist_changes(watchlist_id, limit=10)
        assert time.monotonic() - started < 5.0

        started = time.monotonic()
        second = service.run_watchlist(watchlist_id, background=False)
        elapsed = time.monotonic() - started
        assert second["watchlist_run"]["status"] == "completed"
        assert elapsed < 5.0


def test_watchlist_notification_does_not_hold_watchlist_lock(
    tmp_path: Path,
) -> None:
    class BlockingNotifier:
        def __init__(self) -> None:
            self.entered = threading.Event()
            self.release = threading.Event()
            self.calls: list[str] = []

        def notify_change(self, target_name: str) -> bool:
            self.calls.append(target_name)
            self.entered.set()
            assert self.release.wait(3.0)
            return True

    notifier = BlockingNotifier()
    with make_service(tmp_path, notifier=notifier) as service:
        watchlist_id = _watchlist(service, interval_seconds=60)["id"]
        baseline = service.run_watchlist(watchlist_id, background=False)
        case_id = baseline["watchlist"]["last_case_id"]
        assert case_id is not None
        research_map = service.get_map(case_id)
        finding = next(node for node in research_map.nodes if isinstance(node, FindingNode))
        service.decide_finding(
            case_id,
            finding.id,
            decision="confirm",
            note="confirm for notification lock test",
            operator="analyst",
        )
        result: dict[str, Any] = {}
        errors: list[BaseException] = []

        def run_watch() -> None:
            try:
                result["outcome"] = service.run_watchlist(watchlist_id, background=False)
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=run_watch, daemon=True)
        thread.start()
        assert notifier.entered.wait(3.0)
        started = time.monotonic()
        updated = service.update_watchlist(watchlist_id, name="Renamed during notify")
        assert time.monotonic() - started < 1.0
        assert updated.name == "Renamed during notify"
        assert service.get_watchlist(watchlist_id).name == "Renamed during notify"
        notifier.release.set()
        thread.join(timeout=3.0)
        assert not thread.is_alive()
        assert not errors
        assert result["outcome"]["watchlist_run"]["changed"] is True
        assert service.get_watchlist(watchlist_id).last_run_status is RunStatus.COMPLETED
