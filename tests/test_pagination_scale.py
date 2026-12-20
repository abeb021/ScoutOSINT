from __future__ import annotations

import sqlite3
import tracemalloc
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.domain.base import Actor, new_id, utc_now
from scout.domain.events import EventEnvelope, EventType
from scout.domain.evidence import EvidenceRecord
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutClient
from scout.store.case_store import CaseStore
from scout.store.models import ApprovalRecord, ApprovalStatus

HEADERS = {"X-Scout-Token": "test-token"}
CASE_PAYLOAD = {
    "title": "Pagination case",
    "question": "Which profiles belong to @demo?",
    "selector": "@demo",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


@contextmanager
def make_env(tmp_path: Path) -> Iterator[tuple[TestClient, ScoutService]]:
    service = ScoutService(
        data_dir=tmp_path / f"page-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client, service
    finally:
        client.close()
        service.close()


def _seed_approvals(service: ScoutService, case_id: str) -> list[ApprovalRecord]:
    store = service.manager.get_store(case_id)
    base_time = utc_now()
    approvals: list[ApprovalRecord] = []
    for index in range(3):
        record = ApprovalRecord(
            id=new_id("appr"),
            case_id=case_id,
            run_id=new_id("run"),
            tool_id="fixture.active_probe",
            tool_name="Active probe",
            arguments={"index": index},
            status=ApprovalStatus.PENDING,
            created_at=base_time + timedelta(seconds=index),
        )
        store.save_approval(record)
        approvals.append(record)
    return approvals


def test_optional_cursor_pagination_preserves_default_list_contracts(tmp_path: Path) -> None:
    with make_env(tmp_path) as (client, service):
        cases = [
            client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
            for _ in range(3)
        ]
        case_id = str(cases[0]["id"])
        run = service.start_run(case_id, max_steps=8, background=False)
        fork = service.fork_run(case_id, run.id)
        _seed_approvals(service, case_id)

        # Cases: no params remains a bare list; limit/cursor returns an envelope.
        default_cases = client.get("/api/cases", headers=HEADERS)
        assert default_cases.status_code == 200
        default_case_list = default_cases.json()
        assert isinstance(default_case_list, list)
        assert len(default_case_list) == 3
        page1 = client.get("/api/cases?limit=2", headers=HEADERS).json()
        assert isinstance(page1, dict)
        assert page1["limit"] == 2 and page1["has_more"] is True
        assert page1["next_cursor"]
        page2 = client.get(
            f"/api/cases?limit=2&cursor={page1['next_cursor']}", headers=HEADERS
        ).json()
        assert page2["has_more"] is False and page2["next_cursor"] is None
        combined = [*page1["items"], *page2["items"]]
        assert len(combined) == 3
        assert {item["id"] for item in combined} == {
            item["id"] for item in default_case_list
        }
        assert (
            client.get("/api/cases?limit=0", headers=HEADERS).status_code == 400
        )
        assert (
            client.get("/api/cases?limit=201", headers=HEADERS).status_code == 400
        )
        assert (
            client.get("/api/cases?cursor=not-a-cursor", headers=HEADERS).status_code == 400
        )

        # Evidence: bare list default; page envelope with opaque rowid cursor.
        default_evidence = client.get(
            f"/api/cases/{case_id}/evidence", headers=HEADERS
        ).json()
        assert isinstance(default_evidence, list) and len(default_evidence) == 2
        evidence_page1 = client.get(
            f"/api/cases/{case_id}/evidence?limit=1", headers=HEADERS
        ).json()
        assert isinstance(evidence_page1, dict)
        assert len(evidence_page1["items"]) == 1
        assert evidence_page1["has_more"] is True
        evidence_page2 = client.get(
            f"/api/cases/{case_id}/evidence?limit=1"
            f"&cursor={evidence_page1['next_cursor']}",
            headers=HEADERS,
        ).json()
        assert evidence_page2["has_more"] is False
        evidence_ids = [
            *[item["id"] for item in evidence_page1["items"]],
            *[item["id"] for item in evidence_page2["items"]],
        ]
        assert evidence_ids == [item["id"] for item in default_evidence]
        assert (
            client.get(
                f"/api/cases/{case_id}/evidence?cursor=bad", headers=HEADERS
            ).status_code
            == 400
        )

        # Runs: default list, optional cursor pages.
        default_runs = client.get(
            f"/api/cases/{case_id}/runs", headers=HEADERS
        ).json()
        assert isinstance(default_runs, list) and len(default_runs) >= 2
        runs_page1 = client.get(
            f"/api/cases/{case_id}/runs?limit=1", headers=HEADERS
        ).json()
        assert isinstance(runs_page1, dict)
        assert runs_page1["has_more"] is True
        runs_page2 = client.get(
            f"/api/cases/{case_id}/runs?limit=1&cursor={runs_page1['next_cursor']}",
            headers=HEADERS,
        ).json()
        assert len(runs_page1["items"]) == 1
        assert {runs_page1["items"][0]["id"], runs_page2["items"][0]["id"]} <= {
            item["id"] for item in default_runs
        }

        # Approvals: status filter preserved in paginated envelope.
        default_approvals = client.get(
            f"/api/cases/{case_id}/approvals?status=pending", headers=HEADERS
        ).json()
        assert isinstance(default_approvals, list) and len(default_approvals) == 3
        approvals_page1 = client.get(
            f"/api/cases/{case_id}/approvals?status=pending&limit=2", headers=HEADERS
        ).json()
        assert isinstance(approvals_page1, dict)
        assert approvals_page1["has_more"] is True
        approvals_page2 = client.get(
            f"/api/cases/{case_id}/approvals?status=pending&limit=2"
            f"&cursor={approvals_page1['next_cursor']}",
            headers=HEADERS,
        ).json()
        approval_ids = [
            *[item["id"] for item in approvals_page1["items"]],
            *[item["id"] for item in approvals_page2["items"]],
        ]
        assert approval_ids == [item["id"] for item in default_approvals]
        assert (
            client.get(
                f"/api/cases/{case_id}/approvals?status=bogus", headers=HEADERS
            ).status_code
            == 400
        )

        # Events: after_seq stays compatible; optional limit returns envelope.
        default_events = client.get(
            f"/api/cases/{case_id}/events?after_seq=0", headers=HEADERS
        ).json()
        assert isinstance(default_events, list)
        events_page1 = client.get(
            f"/api/cases/{case_id}/events?limit=2", headers=HEADERS
        ).json()
        assert isinstance(events_page1, dict)
        assert len(events_page1["items"]) == 2
        assert events_page1["has_more"] is True
        events_page2 = client.get(
            f"/api/cases/{case_id}/events?limit=2"
            f"&after_seq={events_page1['next_after_seq']}",
            headers=HEADERS,
        ).json()
        assert [item["seq"] for item in events_page1["items"]] == [1, 2]
        assert events_page2["items"][0]["seq"] == 3
        run_events_page = client.get(
            f"/api/cases/{case_id}/runs/{run.id}/events?limit=1", headers=HEADERS
        ).json()
        assert isinstance(run_events_page, dict)
        assert len(run_events_page["items"]) == 1

        with ScoutClient(token="test-token", client=client) as sdk:
            assert isinstance(sdk.list_cases(), list)
            sdk_cases_page = sdk.list_cases(limit=2)
            assert isinstance(sdk_cases_page, dict)
            assert sdk_cases_page["limit"] == 2
            assert isinstance(sdk.list_cases_page(limit=2), dict)
            sdk_evidence_page = sdk.list_evidence_page(case_id, limit=1)
            assert len(sdk_evidence_page["items"]) == 1
            sdk_runs_page = sdk.list_runs_page(case_id, limit=1)
            assert len(sdk_runs_page["items"]) == 1
            sdk_approvals_page = sdk.list_approvals_page(
                case_id, status="pending", limit=2
            )
            assert len(sdk_approvals_page["items"]) == 2
            sdk_events_page = sdk.list_case_events(case_id, limit=2)
            assert len(sdk_events_page["items"]) == 2
            sdk_run_events_page = sdk.list_run_events(
                case_id, str(fork.id), after_seq=0, limit=1
            )
            assert len(sdk_run_events_page["items"]) == 1


def test_schema_migration_helper_upgrades_legacy_case_store(tmp_path: Path) -> None:
    case_dir = tmp_path / "legacy-case"
    store = CaseStore(case_dir)
    fresh_info = store.schema_info()
    assert fresh_info["current"] == "2"
    assert fresh_info["expected"] == "2"
    assert fresh_info["ok"] is True
    assert [item["version"] for item in fresh_info["applied"]] == ["1", "2"]

    # Simulate a database created by the previous schema version (1).
    conn = sqlite3.connect(case_dir / "case.sqlite")
    try:
        conn.execute("DROP TABLE schema_migrations")
        conn.execute("DROP INDEX IF EXISTS idx_events_case_seq")
        conn.execute("DROP INDEX IF EXISTS idx_events_type")
        conn.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
        conn.commit()
    finally:
        conn.close()

    upgraded = CaseStore(case_dir)
    info = upgraded.schema_info()
    assert info["current"] == "2"
    assert info["ok"] is True
    assert [item["version"] for item in info["applied"]] == ["1", "2"]
    conn = sqlite3.connect(case_dir / "case.sqlite")
    try:
        indexes = {
            str(row[1]) for row in conn.execute("PRAGMA index_list(events)").fetchall()
        }
        meta_version = conn.execute(
            "SELECT value FROM meta WHERE key = 'schema_version'"
        ).fetchone()[0]
    finally:
        conn.close()
    assert "idx_events_case_seq" in indexes
    assert "idx_events_type" in indexes
    assert meta_version == "2"


def test_large_event_and_evidence_histories_are_bounded(tmp_path: Path) -> None:
    with make_env(tmp_path) as (client, service):
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = str(case["id"])
        store = service.manager.get_store(case_id)

        start_seq = store.latest_seq() + 1
        total_events = 1600
        conn = store._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for offset in range(total_events):
                seq = start_seq + offset
                marker = f"needle-{offset}" if offset % 80 == 0 else "filler"
                event = EventEnvelope(
                    id=new_id("evt"),
                    case_id=case_id,
                    seq=seq,
                    type=EventType.USER_MESSAGE,
                    actor=Actor.ANALYST,
                    timestamp=utc_now(),
                    payload={"index": offset, "text": marker},
                )
                store._insert_event(conn, event)
            conn.commit()
        finally:
            conn.close()
        expected_total = store.latest_seq()
        assert expected_total == start_seq + total_events - 1

        tracemalloc.start()
        seen = 0
        last_seq = 0
        for event in store.iter_events(batch_size=64):
            seen += 1
            assert event.seq > last_seq
            last_seq = event.seq
        _, stream_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert seen == expected_total
        assert last_seq == expected_total
        assert stream_peak < 12 * 1024 * 1024

        tracemalloc.start()
        search_result = service.search(
            query="needle", case_id=case_id, limit=10, offset=0
        )
        _, search_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert search_result["total"] >= 2
        assert len(search_result["results"]) == min(10, search_result["total"])
        assert len(search_result["results"]) <= 10
        assert search_peak < 25 * 1024 * 1024

        events_page = client.get(
            f"/api/cases/{case_id}/events?limit=50", headers=HEADERS
        )
        assert events_page.status_code == 200
        page_body = events_page.json()
        assert len(page_body["items"]) == 50
        assert page_body["has_more"] is True
        assert page_body["next_after_seq"] == 50

        # Insert many evidence rows directly; paged listing only returns the page.
        evidence_count = 260
        conn = store._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for index in range(evidence_count):
                digest = f"{index:064x}"
                record = EvidenceRecord(
                    id=f"evi_scale_{index}",
                    case_id=case_id,
                    source_url=f"fixture://scale/{index}",
                    retrieved_at=utc_now(),
                    content_type="text/plain",
                    sha256=digest,
                    size_bytes=0,
                    blob_ref=f"sha256/{digest}",
                    tool_call_id=f"call_scale_{index}",
                    parser_version="scale@1",
                )
                conn.execute(
                    "INSERT OR REPLACE INTO evidence(id, data_json) VALUES (?, ?)",
                    (record.id, record.model_dump_json()),
                )
            conn.commit()
        finally:
            conn.close()
        evidence_page = client.get(
            f"/api/cases/{case_id}/evidence?limit=25", headers=HEADERS
        )
        assert evidence_page.status_code == 200
        evidence_body: dict[str, Any] = evidence_page.json()
        assert len(evidence_body["items"]) == 25
        assert evidence_body["has_more"] is True
        assert evidence_body["next_cursor"]
