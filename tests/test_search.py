from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout import cli
from scout.api.app import create_app
from scout.domain.base import Actor, new_id, utc_now
from scout.domain.events import EventType
from scout.domain.evidence import EvidenceRecord
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutClient

HEADERS = {"X-Scout-Token": "test-token"}
CASE_PAYLOAD = {
    "title": "Nebula Search Case",
    "question": "Which profiles belong to @demo?",
    "selector": "@demo",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


@contextmanager
def make_client(tmp_path: Path) -> Iterator[TestClient]:
    service = ScoutService(
        data_dir=tmp_path / f"search-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client
    finally:
        client.close()
        service.close()


def _wait_run(client: TestClient, case_id: str, run_id: str) -> dict[str, Any]:
    import time

    deadline = time.time() + 10
    while time.time() < deadline:
        response = client.get(f"/api/cases/{case_id}/runs/{run_id}", headers=HEADERS)
        body: dict[str, Any] = response.json()
        if body["status"] in {
            "completed",
            "failed",
            "cancelled",
            "awaiting_approval",
            "paused",
        }:
            return body
        time.sleep(0.05)
    raise AssertionError("run did not settle")


def _seed_searchable_case(client: TestClient) -> tuple[str, str]:
    case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
    case_id = str(case["id"])
    started = client.post(
        f"/api/cases/{case_id}/runs",
        headers=HEADERS,
        json={"mode": "restricted", "max_steps": 8},
    )
    run = _wait_run(client, case_id, started.json()["id"])
    assert run["status"] == "completed"

    entity_response = client.post(
        f"/api/cases/{case_id}/entities",
        headers=HEADERS,
        json={"name": "Nebula Entity", "entity_type": "username"},
    )
    assert entity_response.status_code == 200
    entity_id = entity_response.json()["node"]["id"]
    research_map = client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()
    question = next(node for node in research_map["nodes"] if node["kind"] == "question")
    relationship = client.post(
        f"/api/cases/{case_id}/relationships",
        headers=HEADERS,
        json={
            "source_id": question["id"],
            "target_id": entity_id,
            "kind": "related_to",
            "note": "Nebula edge note",
        },
    )
    assert relationship.status_code == 200

    service_obj: ScoutService = client.app.state.service  # type: ignore[attr-defined]
    store = service_obj.manager.get_store(case_id)
    sha256, size_bytes, blob_ref = store.blobs.put(
        b"prefix needle-in-raw-evidence-payload suffix"
    )
    record = EvidenceRecord(
        id=new_id("evi"),
        case_id=case_id,
        source_url="fixture://evidence-source",
        retrieved_at=utc_now(),
        content_type="text/plain",
        sha256=sha256,
        size_bytes=size_bytes,
        blob_ref=blob_ref,
        tool_call_id=new_id("call"),
        tool_inputs={"query": "needle-meta-input"},
        parser_version="test@1",
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json")},
    )
    store.append_event(
        EventType.REPORT_GENERATED,
        Actor.AGENT,
        {
            "report_id": "rep_nebula",
            "summary": "Nebula report summary",
            "stop_reason": "manual",
        },
    )
    store.append_event(
        EventType.USER_MESSAGE,
        Actor.ANALYST,
        {"content": "Nebula event payload"},
    )
    return case_id, record.id


def test_search_api_kinds_pagination_and_validation(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        assert client.get("/api/search?q=Nebula", headers={}).status_code == 401
        case_id, evidence_id = _seed_searchable_case(client)

        response = client.get(
            f"/api/search?q=Nebula&case_id={case_id}&limit=100",
            headers=HEADERS,
        )
        assert response.status_code == 200
        body = response.json()
        assert body["query"] == "Nebula"
        assert body["case_id"] == case_id
        assert body["total"] >= 5
        assert len(body["results"]) <= 100
        kinds = {item["kind"] for item in body["results"]}
        assert {"case", "node", "edge", "event", "report"}.issubset(kinds)
        for item in body["results"]:
            assert item["case_id"] == case_id
            assert {"kind", "id", "case_id", "title", "snippet", "score"}.issubset(item)
            assert isinstance(item["title"], str)
            assert isinstance(item["snippet"], str)
        report = next(item for item in body["results"] if item["kind"] == "report")
        assert report["id"] == "rep_nebula"
        assert report["seq"] is not None

        repeated = client.get(
            f"/api/search?q=Nebula&case_id={case_id}&limit=100",
            headers=HEADERS,
        )
        assert repeated.json() == body

        page1 = client.get(
            f"/api/search?q=Nebula&case_id={case_id}&limit=2&offset=0",
            headers=HEADERS,
        ).json()
        page2 = client.get(
            f"/api/search?q=Nebula&case_id={case_id}&limit=2&offset=2",
            headers=HEADERS,
        ).json()
        assert page1["total"] == page2["total"] == body["total"]
        assert len(page1["results"]) == 2
        assert page1["results"] + page2["results"] == body["results"][:4]

        evidence = client.get(
            f"/api/search?q=needle-in-raw&case_id={case_id}",
            headers=HEADERS,
        ).json()
        evidence_hit = next(
            item
            for item in evidence["results"]
            if item["kind"] == "evidence" and item["id"] == evidence_id
        )
        assert "needle-in-raw-evidence-payload" in evidence_hit["snippet"]

        meta_evidence = client.get(
            f"/api/search?q=needle-meta-input&case_id={case_id}",
            headers=HEADERS,
        ).json()
        assert any(item["kind"] == "evidence" for item in meta_evidence["results"])

        assert client.get("/api/search?q=", headers=HEADERS).status_code == 400
        assert (
            client.get(f"/api/search?q={'x' * 201}", headers=HEADERS).status_code == 400
        )
        assert (
            client.get("/api/search?q=Nebula&limit=0", headers=HEADERS).status_code == 400
        )
        assert (
            client.get("/api/search?q=Nebula&limit=101", headers=HEADERS).status_code == 400
        )
        assert (
            client.get("/api/search?q=Nebula&offset=-1", headers=HEADERS).status_code == 400
        )
        assert (
            client.get("/api/search?q=Nebula&case_id=case_missing", headers=HEADERS).status_code
            == 404
        )


def test_search_sdk_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with make_client(tmp_path) as client:
        case_id, _ = _seed_searchable_case(client)
        with ScoutClient(token="test-token", client=client) as sdk:
            result = sdk.search("Nebula", case_id=case_id, limit=3)
            assert result["case_id"] == case_id
            assert result["query"] == "Nebula"
            assert len(result["results"]) <= 3
            assert result["total"] >= 5

        def fake_client(_: Any) -> ScoutClient:
            return ScoutClient(token="test-token", client=client)

        monkeypatch.setattr(cli, "_client", fake_client)
        import io
        from contextlib import redirect_stdout

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.main(
                [
                    "search",
                    "Nebula",
                    "--case-id",
                    case_id,
                    "--limit",
                    "2",
                    "--json",
                ]
            )
        assert code == 0
        parsed = json.loads(buffer.getvalue())
        assert parsed["case_id"] == case_id
        assert len(parsed["results"]) == 2

        human = io.StringIO()
        with redirect_stdout(human):
            code = cli.main(["search", "Nebula", "--case-id", case_id, "--limit", "1"])
        assert code == 0
        assert "match(es)" in human.getvalue()
        assert "Nebula" in human.getvalue()
