from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutClient

HEADERS = {"X-Scout-Token": "test-token"}

CASE_PAYLOAD = {
    "title": "Link chart API case",
    "question": "Which profiles belong to @demo?",
    "selector": "@demo",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


@contextmanager
def make_client(tmp_path: Path) -> Iterator[TestClient]:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.search_username",
                "arguments": {"username": "demo"},
            },
            {"action": "finish", "summary": "Evidence collected."},
        ]
    )
    service = ScoutService(
        data_dir=tmp_path / f"link-chart-{uuid4().hex}",
        provider=provider,
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client
    finally:
        client.close()
        service.close()


def _wait_run(client: TestClient, case_id: str, run_id: str) -> dict[str, Any]:
    deadline = time.time() + 10
    last: dict[str, Any] = {}
    while time.time() < deadline:
        last = cast(
            dict[str, Any],
            client.get(f"/api/cases/{case_id}/runs/{run_id}", headers=HEADERS).json(),
        )
        if last["status"] in {"completed", "failed", "cancelled", "awaiting_approval", "paused"}:
            return last
        time.sleep(0.05)
    raise AssertionError(f"run did not settle: {last}")


def test_link_chart_entities_relationships_diagram_formats_and_sdk(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        created = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD)
        assert created.status_code == 200
        case_id = created.json()["id"]
        run = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "restricted", "max_steps": 4},
        ).json()
        assert _wait_run(client, case_id, run["id"])["status"] == "completed"
        evidence = client.get(f"/api/cases/{case_id}/evidence", headers=HEADERS).json()
        evidence_id = evidence[0]["id"]

        first = client.post(
            f"/api/cases/{case_id}/entities",
            headers=HEADERS,
            json={
                "name": "Demo Person",
                "entity_type": "person",
                "identifiers": ["@demo"],
                "notes": "Primary subject",
            },
        )
        assert first.status_code == 200
        person = first.json()["node"]
        assert person["kind"] == "entity"

        second = client.post(
            f"/api/cases/{case_id}/entities",
            headers=HEADERS,
            json={
                "name": "demo.example",
                "entity_type": "domain",
                "identifiers": ["demo.example"],
            },
        )
        assert second.status_code == 200
        domain = second.json()["node"]

        relationship = client.post(
            f"/api/cases/{case_id}/relationships",
            headers=HEADERS,
            json={
                "source_id": person["id"],
                "target_id": domain["id"],
                "kind": "owns",
                "note": "Profile references the domain",
                "evidence_ids": [evidence_id],
                "confidence": 0.8,
            },
        )
        assert relationship.status_code == 200
        edge = relationship.json()["edge"]
        assert edge["kind"] == "owns"
        assert edge["evidence_ids"] == [evidence_id]
        assert edge["confidence"] == 0.8

        same_as = client.post(
            f"/api/cases/{case_id}/relationships",
            headers=HEADERS,
            json={
                "source_id": person["id"],
                "target_id": domain["id"],
                "kind": "same_as",
            },
        )
        assert same_as.status_code == 200
        assert same_as.json()["edge"]["same_as_status"] == "candidate"

        invalid = client.post(
            f"/api/cases/{case_id}/relationships",
            headers=HEADERS,
            json={
                "source_id": person["id"],
                "target_id": domain["id"],
                "kind": "supports",
            },
        )
        assert invalid.status_code == 400
        missing = client.post(
            f"/api/cases/{case_id}/relationships",
            headers=HEADERS,
            json={"source_id": "ent_missing", "target_id": domain["id"], "kind": "owns"},
        )
        assert missing.status_code == 404

        chart_response = client.get(f"/api/cases/{case_id}/diagram", headers=HEADERS)
        assert chart_response.status_code == 200
        chart = chart_response.json()
        assert chart["schema"] == "scout.link_chart.v1"
        assert chart["summary"]["entities"] == 2
        assert chart["summary"]["relationships"] == 2
        assert chart["summary"]["evidence_links"] == 1
        assert {node["id"] for node in chart["nodes"]} == {person["id"], domain["id"]}
        owns = next(item for item in chart["edges"] if item["kind"] == "owns")
        assert owns["evidence"][0]["id"] == evidence_id
        assert "markdown" in chart["renderers"]

        markdown = client.get(f"/api/cases/{case_id}/diagram?format=markdown", headers=HEADERS)
        assert markdown.status_code == 200
        assert "# Relationship chart" in markdown.text
        assert "Demo Person" in markdown.text
        assert evidence_id in markdown.text
        assert "Agent notes" in markdown.text

        mermaid = client.get(f"/api/cases/{case_id}/diagram?format=mermaid", headers=HEADERS)
        assert mermaid.status_code == 200
        assert "flowchart LR" in mermaid.text
        assert "owns" in mermaid.text
        assert evidence_id in mermaid.text

        svg = client.get(f"/api/cases/{case_id}/diagram?format=svg", headers=HEADERS)
        assert svg.status_code == 200
        assert svg.headers["content-type"].startswith("image/svg+xml")
        assert "<svg" in svg.text
        assert "Demo Person" in svg.text
        assert "demo.example" in svg.text

        assert (
            client.get(f"/api/cases/{case_id}/diagram?format=bogus", headers=HEADERS).status_code
            == 400
        )
        dossier_md = client.get(f"/api/cases/{case_id}/dossier?format=markdown", headers=HEADERS)
        assert dossier_md.status_code == 200
        assert "## Relationships" in dossier_md.text
        assert "Profile references the domain" in dossier_md.text

        sdk = ScoutClient(client=client, token="test-token")
        sdk_entity = sdk.add_entity(
            case_id, name="Albert", entity_type="person", identifiers=["@abeb021"]
        )
        assert sdk_entity["node"]["name"] == "Albert"
        sdk_chart = cast(dict[str, Any], sdk.get_diagram(case_id))
        assert sdk_chart["summary"]["entities"] == 3
        sdk_rel = sdk.add_relationship(
            case_id,
            source_id=person["id"],
            target_id=sdk_entity["node"]["id"],
            kind="associated_with",
            note="SDK relationship",
        )
        assert sdk_rel["edge"]["kind"] == "associated_with"
        assert isinstance(sdk.get_diagram(case_id, format="markdown"), str)
        dossier_markdown = sdk.get_dossier_markdown(case_id)
        assert "# Dossier" in dossier_markdown
        assert "SDK relationship" in dossier_markdown
