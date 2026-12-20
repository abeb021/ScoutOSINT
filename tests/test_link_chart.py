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


def test_link_chart_identity_fields_validation_exports_and_dossier(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        case_payload = {
            **CASE_PAYLOAD,
            "question": "Which profiles belong to @alice?",
            "selector": "@alice",
        }
        created = client.post("/api/cases", headers=HEADERS, json=case_payload)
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

        bad_url = client.post(
            f"/api/cases/{case_id}/entities",
            headers=HEADERS,
            json={
                "name": "Unsafe Photo",
                "entity_type": "person",
                "photo_url": "javascript:alert(1)",
            },
        )
        assert bad_url.status_code == 400
        assert "http" in bad_url.json()["detail"].lower()

        bad_evidence = client.post(
            f"/api/cases/{case_id}/entities",
            headers=HEADERS,
            json={
                "name": "Missing evidence",
                "entity_type": "person",
                "evidence_ids": ["evi_missing"],
            },
        )
        assert bad_evidence.status_code == 400

        first = client.post(
            f"/api/cases/{case_id}/entities",
            headers=HEADERS,
            json={
                "name": "Alice Profile",
                "entity_type": "profile",
                "identifiers": ["@alice", "github:alice"],
                "username": "alice",
                "email": "alice@example.org",
                "phone": "+15550100",
                "organization": "Example Org",
                "location": "Berlin, DE",
                "profile_url": "https://github.com/alice",
                "avatar_url": "https://cdn.example.org/alice.png",
                "platforms": ["GitHub", "Mastodon", "GitHub"],
                "status": "confirmed",
                "confidence": 0.87,
                "evidence_ids": [evidence_id],
                "attributes": {"source": "manual"},
                "notes": "Observed public profile",
            },
        )
        assert first.status_code == 200
        node = first.json()["node"]
        assert node["entity_type"] == "profile"
        assert node["username"] == "alice"
        assert node["email"] == "alice@example.org"
        assert node["phone"] == "+15550100"
        assert node["organization"] == "Example Org"
        assert node["location"] == "Berlin, DE"
        assert node["profile_url"] == "https://github.com/alice"
        assert node["photo_url"] == "https://cdn.example.org/alice.png"
        assert node["platforms"] == ["GitHub", "Mastodon"]
        assert node["status"] == "confirmed"
        assert node["confidence"] == 0.87
        assert node["evidence_ids"] == [evidence_id]
        assert node["attributes"] == {"source": "manual"}

        photo = client.post(
            f"/api/cases/{case_id}/entities",
            headers=HEADERS,
            json={
                "name": "alice-avatar.png",
                "entity_type": "photo",
                "photo_url": "https://cdn.example.org/alice.png",
            },
        )
        assert photo.status_code == 200
        photo_node = photo.json()["node"]
        assert photo_node["entity_type"] == "photo"

        relationship = client.post(
            f"/api/cases/{case_id}/relationships",
            headers=HEADERS,
            json={
                "source_id": node["id"],
                "target_id": photo_node["id"],
                "kind": "has_photo",
                "note": "Profile avatar matches photo node",
                "evidence_ids": [evidence_id],
                "confidence": 0.8,
            },
        )
        assert relationship.status_code == 200
        assert relationship.json()["edge"]["kind"] == "has_photo"

        chart = client.get(f"/api/cases/{case_id}/diagram", headers=HEADERS).json()
        assert chart["summary"]["entities"] == 2
        assert chart["summary"]["entity_evidence_links"] == 1
        assert chart["summary"]["entity_types"]["profile"] == 1
        assert chart["summary"]["entity_types"]["photo"] == 1
        chart_node = next(item for item in chart["nodes"] if item["id"] == node["id"])
        assert chart_node["photo_url"] == "https://cdn.example.org/alice.png"
        assert chart_node["username"] == "alice"
        assert chart_node["email"] == "alice@example.org"
        assert chart_node["status"] == "confirmed"
        assert chart_node["mark_family"] == "identity"
        assert chart_node["mark_shape"] == "circle"
        assert chart_node["evidence_ids"] == [evidence_id]
        assert chart_node["evidence"][0]["id"] == evidence_id
        chart_photo = next(item for item in chart["nodes"] if item["id"] == photo_node["id"])
        assert chart_photo["mark_family"] == "artifact"
        assert chart_photo["mark_shape"] == "diamond"
        chart_edge = next(item for item in chart["edges"] if item["kind"] == "has_photo")
        assert chart_edge["evidence_ids"] == [evidence_id]
        assert chart_edge["label"] == "has photo"

        markdown = client.get(f"/api/cases/{case_id}/diagram?format=markdown", headers=HEADERS).text
        assert "## Identities" in markdown
        assert "username: `alice`" in markdown
        assert "email: `alice@example.org`" in markdown
        assert "photo: https://cdn.example.org/alice.png" in markdown
        assert "status: `confirmed`" in markdown
        assert evidence_id in markdown
        assert "`has_photo`" in markdown

        mermaid = client.get(f"/api/cases/{case_id}/diagram?format=mermaid", headers=HEADERS).text
        assert "flowchart LR" in mermaid
        assert "classDef profile" in mermaid
        assert "classDef photo" in mermaid
        assert "Alice Profile (profile) · alice" in mermaid
        assert "has photo" in mermaid
        assert evidence_id in mermaid

        svg = client.get(f"/api/cases/{case_id}/diagram?format=svg", headers=HEADERS)
        assert svg.status_code == 200
        assert "<svg" in svg.text
        assert "Alice Profile" in svg.text
        assert "alice@example.org" in svg.text
        assert 'href="https://cdn.example.org/alice.png"' in svg.text
        assert "<image" in svg.text
        assert "lc-status-confirmed" in svg.text
        assert "confirmed" in svg.text
        assert "lc-type-shape" in svg.text
        assert "lc-status-ring" in svg.text
        assert 'data-mark-family="identity"' in svg.text
        assert 'data-mark-shape="circle"' in svg.text
        assert 'data-mark-shape="diamond"' in svg.text

        dossier = client.get(f"/api/cases/{case_id}/dossier", headers=HEADERS).json()
        assert dossier["target"]["name"] == "Alice Profile"
        assert dossier["target"]["username"] == "alice"
        assert dossier["target"]["email"] == "alice@example.org"
        assert dossier["target"]["photo_url"] == "https://cdn.example.org/alice.png"
        assert dossier["target"]["status"] == "confirmed"
        assert dossier["target"]["evidence_ids"] == [evidence_id]
        dossier_entity = next(item for item in dossier["entities"] if item["id"] == node["id"])
        assert dossier_entity["photo_url"] == "https://cdn.example.org/alice.png"
        assert dossier_entity["platforms"] == ["GitHub", "Mastodon"]
        assert dossier["relationships"][0]["kind"] == "has_photo"
        dossier_md = client.get(
            f"/api/cases/{case_id}/dossier?format=markdown", headers=HEADERS
        ).text
        assert "## Entities" in dossier_md
        assert "**Photo:** https://cdn.example.org/alice.png" in dossier_md
        assert "**Username:** `alice`" in dossier_md
        assert "username: `alice`" in dossier_md
        assert "email: `alice@example.org`" in dossier_md

        sdk = ScoutClient(client=client, token="test-token")
        sdk_identity = sdk.add_entity(
            case_id,
            name="Bob Email",
            entity_type="email",
            identifiers=["bob@example.org"],
            email="bob@example.org",
            username="bob",
            profile_url="https://example.org/bob",
            photo_url="https://cdn.example.org/bob.png",
            platforms=["Mastodon"],
            status="probable",
            confidence=0.6,
            evidence_ids=[evidence_id],
        )
        assert sdk_identity["node"]["email"] == "bob@example.org"
        assert sdk_identity["node"]["photo_url"] == "https://cdn.example.org/bob.png"
        assert sdk_identity["node"]["evidence_ids"] == [evidence_id]
        sdk_chart = sdk.get_diagram(case_id)
        assert any(item["name"] == "Bob Email" for item in sdk_chart["nodes"])
        assert isinstance(sdk.get_diagram(case_id, format="markdown"), str)


def test_link_chart_shape_families_status_rings_and_excluded_hatch_exports(
    tmp_path: Path,
) -> None:
    with make_client(tmp_path) as client:
        created = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD)
        assert created.status_code == 200
        case_id = created.json()["id"]

        def add_entity(payload: dict[str, object]) -> dict[str, Any]:
            response = client.post(f"/api/cases/{case_id}/entities", headers=HEADERS, json=payload)
            assert response.status_code == 200, response.text
            return cast(dict[str, Any], response.json()["node"])

        person = add_entity({"name": "Alice", "entity_type": "person", "status": "confirmed"})
        username = add_entity({"name": "@alice", "entity_type": "username", "status": "candidate"})
        email = add_entity(
            {
                "name": "alice@example.org",
                "entity_type": "email",
                "email": "alice@example.org",
                "status": "open",
            }
        )
        domain = add_entity({"name": "example.org", "entity_type": "domain", "status": "probable"})
        photo = add_entity({"name": "alice.png", "entity_type": "photo", "status": "excluded"})
        note = add_entity({"name": "Uncategorised lead", "entity_type": "other"})

        for source, target, kind in (
            (person["id"], username["id"], "has_username"),
            (person["id"], email["id"], "has_email"),
            (person["id"], domain["id"], "owns"),
            (person["id"], photo["id"], "has_photo"),
        ):
            response = client.post(
                f"/api/cases/{case_id}/relationships",
                headers=HEADERS,
                json={"source_id": source, "target_id": target, "kind": kind},
            )
            assert response.status_code == 200, response.text

        chart = client.get(f"/api/cases/{case_id}/diagram", headers=HEADERS).json()
        by_id = {node["id"]: node for node in chart["nodes"]}
        expected = {
            person["id"]: ("identity", "circle"),
            username["id"]: ("identity", "circle"),
            email["id"]: ("contact", "triangle"),
            domain["id"]: ("infrastructure", "square"),
            photo["id"]: ("artifact", "diamond"),
            note["id"]: ("note", "hollow"),
        }
        for node_id, (family, shape) in expected.items():
            assert by_id[node_id]["mark_family"] == family
            assert by_id[node_id]["mark_shape"] == shape
        assert by_id[person["id"]]["degree"] == 4

        svg = client.get(f"/api/cases/{case_id}/diagram?format=svg", headers=HEADERS)
        assert svg.status_code == 200
        body = svg.text
        for shape in ("circle", "triangle", "square", "diamond", "hollow"):
            assert f'data-mark-shape="{shape}"' in body
        assert 'class="lc-type-shape"' in body
        assert 'class="lc-status-ring"' in body
        assert 'pathLength="100" stroke-dasharray="0 8 84 8"' in body
        assert 'stroke-dasharray="4 3"' in body
        assert 'font-style="italic"' in body
        assert 'class="lc-hatch"' in body
        assert "url(#lc-hatch)" in body
        assert 'text-decoration="line-through"' in body
        assert 'data-mark-family="contact"' in body
        assert 'data-mark-family="infrastructure"' in body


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
