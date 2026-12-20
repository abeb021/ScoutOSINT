from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.domain.base import Actor
from scout.domain.events import EventType
from scout.domain.research_map import EvidenceNode
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutClient

HEADERS = {"X-Scout-Token": "test-token"}

CASE_PAYLOAD = {
    "title": "Identity CRUD case",
    "question": "Which profiles belong to @alice?",
    "selector": "@alice",
    "scope": "Public sources only",
    "authorization": "Public sources only",
}


@contextmanager
def make_client(tmp_path: Path) -> Iterator[tuple[TestClient, ScoutService]]:
    service = ScoutService(
        data_dir=tmp_path / f"identity-crud-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client, service
    finally:
        client.close()
        service.close()


def _create_case(client: TestClient) -> str:
    response = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD)
    assert response.status_code == 200, response.text
    return cast(str, response.json()["id"])


def _add_evidence(service: ScoutService, case_id: str, evidence_id: str) -> str:
    store = service.manager.get_store(case_id)
    node = EvidenceNode(
        id=evidence_id,
        evidence_id=evidence_id,
        case_id=case_id,
        created_by=Actor.ANALYST,
        kind="evidence",
        summary=f"evidence {evidence_id}",
    )
    store.append_event(
        EventType.NODE_ADDED,
        Actor.ANALYST,
        {"node": node.model_dump(mode="json")},
    )
    return evidence_id


def _add_entity(client: TestClient, case_id: str, **payload: Any) -> dict[str, Any]:
    response = client.post(f"/api/cases/{case_id}/entities", headers=HEADERS, json=payload)
    assert response.status_code == 200, response.text
    return cast(dict[str, Any], response.json()["node"])


def _add_relationship(client: TestClient, case_id: str, **payload: Any) -> dict[str, Any]:
    response = client.post(
        f"/api/cases/{case_id}/relationships",
        headers=HEADERS,
        json=payload,
    )
    assert response.status_code == 200, response.text
    return cast(dict[str, Any], response.json()["edge"])


def test_entity_update_validation_audit_and_exports(tmp_path: Path) -> None:
    with make_client(tmp_path) as (client, service):
        case_id = _create_case(client)
        evi_a = _add_evidence(service, case_id, "evi_alpha")
        ent = _add_entity(
            client,
            case_id,
            name="Alice Profile",
            entity_type="profile",
            identifiers=["@alice"],
            username="alice",
            status="candidate",
            confidence=0.4,
            notes="Initial note",
        )
        question_id = next(
            node["id"]
            for node in client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()["nodes"]
            if node["kind"] == "question"
        )

        # Validation failures keep the map untouched.
        bad_name = client.patch(
            f"/api/cases/{case_id}/entities/{ent['id']}",
            headers=HEADERS,
            json={"name": "   "},
        )
        assert bad_name.status_code == 400
        bad_url = client.patch(
            f"/api/cases/{case_id}/entities/{ent['id']}",
            headers=HEADERS,
            json={"photo_url": "javascript:alert(1)"},
        )
        assert bad_url.status_code == 400
        assert "http" in bad_url.json()["detail"].lower()
        missing = client.patch(
            f"/api/cases/{case_id}/entities/ent_missing",
            headers=HEADERS,
            json={"name": "Nobody"},
        )
        assert missing.status_code == 404
        wrong_kind = client.patch(
            f"/api/cases/{case_id}/entities/{question_id}",
            headers=HEADERS,
            json={"name": "Not an entity"},
        )
        assert wrong_kind.status_code == 400

        updated = client.patch(
            f"/api/cases/{case_id}/entities/{ent['id']}",
            headers=HEADERS,
            json={
                "name": "Alice Updated",
                "username": "alice2",
                "email": "alice2@example.org",
                "phone": "+15550123",
                "organization": "Example Org",
                "location": "Berlin, DE",
                "profile_url": "https://github.com/alice2",
                "photo_url": "https://cdn.example.org/alice2.png",
                "platforms": ["GitHub", "Mastodon", "GitHub"],
                "identifiers": ["@alice2", "github:alice2", "@alice2"],
                "attributes": {"source": "analyst", "verified": True},
                "status": "confirmed",
                "confidence": 0.92,
                "notes": None,
                "evidence_ids": [evi_a],
            },
        )
        assert updated.status_code == 200, updated.text
        body = updated.json()
        node = body["node"]
        assert node["name"] == "Alice Updated"
        assert node["username"] == "alice2"
        assert node["email"] == "alice2@example.org"
        assert node["platforms"] == ["GitHub", "Mastodon"]
        assert node["identifiers"] == ["@alice2", "github:alice2"]
        assert node["attributes"] == {"source": "analyst", "verified": True}
        assert node["status"] == "confirmed"
        assert node["confidence"] == 0.92
        assert node["notes"] is None
        assert node["evidence_ids"] == [evi_a]
        assert "username" in body["updated_fields"]
        assert "photo_url" in body["updated_fields"]

        store = service.manager.get_store(case_id)
        assert store.verify_event_chain() is True
        events = store.list_events()
        update_event = next(
            event
            for event in reversed(events)
            if event.type is EventType.NODE_UPDATED
            and cast(dict[str, Any], event.payload.get("node") or {}).get("id") == ent["id"]
        )
        assert update_event.payload["operator"] == "owner"
        assert update_event.payload["origin"] == "link_chart"
        assert "email" in cast(list[str], update_event.payload["updated_fields"])

        # No-op updates do not append another node_updated event.
        before_count = len(store.list_events())
        noop = client.patch(
            f"/api/cases/{case_id}/entities/{ent['id']}",
            headers=HEADERS,
            json={"email": "alice2@example.org"},
        )
        assert noop.status_code == 200
        assert noop.json()["updated_fields"] == []
        assert len(store.list_events()) == before_count

        # Exports, link chart and dossier reflect the update and keep chain valid.
        chart = client.get(f"/api/cases/{case_id}/diagram", headers=HEADERS).json()
        chart_node = next(item for item in chart["nodes"] if item["id"] == ent["id"])
        assert chart_node["name"] == "Alice Updated"
        assert chart_node["email"] == "alice2@example.org"
        svg = client.get(f"/api/cases/{case_id}/diagram?format=svg", headers=HEADERS).text
        assert "Alice Updated" in svg
        assert "alice2@example.org" in svg
        dossier = client.get(f"/api/cases/{case_id}/dossier", headers=HEADERS).json()
        dossier_entity = next(item for item in dossier["entities"] if item["id"] == ent["id"])
        assert dossier_entity["email"] == "alice2@example.org"
        assert dossier_entity["status"] == "confirmed"
        assert store.verify_event_chain() is True


def test_entity_delete_cascades_incident_edges_with_audit(tmp_path: Path) -> None:
    with make_client(tmp_path) as (client, service):
        case_id = _create_case(client)
        first = _add_entity(client, case_id, name="Alice", entity_type="person")
        second = _add_entity(client, case_id, name="github.com", entity_type="domain")
        edge = _add_relationship(
            client,
            case_id,
            source_id=first["id"],
            target_id=second["id"],
            kind="owns",
            note="Profile references domain",
        )
        question_id = next(
            node["id"]
            for node in client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()["nodes"]
            if node["kind"] == "question"
        )

        wrong_kind = client.delete(
            f"/api/cases/{case_id}/entities/{question_id}",
            headers=HEADERS,
        )
        assert wrong_kind.status_code == 400
        missing = client.delete(
            f"/api/cases/{case_id}/entities/ent_missing",
            headers=HEADERS,
        )
        assert missing.status_code == 404

        deleted = client.delete(
            f"/api/cases/{case_id}/entities/{first['id']}",
            headers=HEADERS,
        )
        assert deleted.status_code == 200, deleted.text
        payload = deleted.json()
        assert payload["removed"]["id"] == first["id"]
        assert payload["removed_edge_ids"] == [edge["id"]]
        map_ids = {node["id"] for node in payload["map"]["nodes"]}
        assert first["id"] not in map_ids
        assert second["id"] in map_ids
        assert payload["map"]["edges"] == []

        store = service.manager.get_store(case_id)
        assert store.verify_event_chain() is True
        events = store.list_events()
        removed_types = [
            event.type
            for event in events
            if event.type in {EventType.EDGE_REMOVED, EventType.NODE_REMOVED}
        ]
        assert removed_types == [EventType.EDGE_REMOVED, EventType.NODE_REMOVED]
        node_removed = next(event for event in events if event.type is EventType.NODE_REMOVED)
        assert node_removed.payload["node_id"] == first["id"]
        assert node_removed.payload["removed_edge_ids"] == [edge["id"]]
        assert node_removed.actor is Actor.ANALYST
        assert node_removed.payload["operator"] == "owner"

        chart = client.get(f"/api/cases/{case_id}/diagram", headers=HEADERS).json()
        assert [node["id"] for node in chart["nodes"]] == [second["id"]]
        assert chart["edges"] == []
        dossier = client.get(f"/api/cases/{case_id}/dossier", headers=HEADERS).json()
        assert [item["id"] for item in dossier["entities"]] == [second["id"]]


def test_entity_merge_combines_fields_rewires_edges_and_audits(tmp_path: Path) -> None:
    with make_client(tmp_path) as (client, service):
        case_id = _create_case(client)
        evi_a = _add_evidence(service, case_id, "evi_a")
        evi_b = _add_evidence(service, case_id, "evi_b")
        target = _add_entity(
            client,
            case_id,
            name="Alice Target",
            entity_type="person",
            identifiers=["shared", "target-only"],
            username="alice",
            status="confirmed",
            confidence=0.8,
            platforms=["GitHub"],
            attributes={"keep": "target", "target_attr": 1},
            evidence_ids=[evi_a],
        )
        source = _add_entity(
            client,
            case_id,
            name="Alice Duplicate",
            entity_type="profile",
            identifiers=["shared", "source-only"],
            email="alice@example.org",
            notes="Duplicate profile observation",
            status="probable",
            confidence=0.6,
            platforms=["GitHub", "Mastodon"],
            attributes={"keep": "source", "source_attr": 2},
            evidence_ids=[evi_b],
        )
        other = _add_entity(client, case_id, name="Organization", entity_type="organization")
        edge_target = _add_relationship(
            client,
            case_id,
            source_id=target["id"],
            target_id=other["id"],
            kind="works_at",
            note="Target relationship",
            evidence_ids=[evi_a],
            confidence=0.5,
        )
        edge_source = _add_relationship(
            client,
            case_id,
            source_id=source["id"],
            target_id=other["id"],
            kind="works_at",
            note="Source duplicate relationship",
            evidence_ids=[evi_b],
            confidence=0.7,
        )
        edge_same = _add_relationship(
            client,
            case_id,
            source_id=source["id"],
            target_id=target["id"],
            kind="same_as",
        )
        edge_related = _add_relationship(
            client,
            case_id,
            source_id=other["id"],
            target_id=source["id"],
            kind="related_to",
            note="Incoming relationship",
        )

        # Invalid merge requests are rejected.
        self_merge = client.post(
            f"/api/cases/{case_id}/entities/merge",
            headers=HEADERS,
            json={"target_id": target["id"], "source_ids": [target["id"]]},
        )
        assert self_merge.status_code == 400
        no_sources = client.post(
            f"/api/cases/{case_id}/entities/merge",
            headers=HEADERS,
            json={"target_id": target["id"]},
        )
        assert no_sources.status_code == 400
        missing_source = client.post(
            f"/api/cases/{case_id}/entities/merge",
            headers=HEADERS,
            json={"target_id": target["id"], "source_ids": ["ent_missing"]},
        )
        assert missing_source.status_code == 404

        merged_response = client.post(
            f"/api/cases/{case_id}/entities/merge",
            headers=HEADERS,
            json={"target_id": target["id"], "source_ids": [source["id"]]},
        )
        assert merged_response.status_code == 200, merged_response.text
        body = merged_response.json()
        node = body["node"]
        assert node["id"] == target["id"]
        assert node["name"] == "Alice Target"
        assert node["entity_type"] == "person"
        assert node["username"] == "alice"
        assert node["email"] == "alice@example.org"
        assert node["notes"] == "Duplicate profile observation"
        assert node["status"] == "confirmed"
        assert node["confidence"] == 0.8
        assert node["identifiers"] == ["shared", "target-only", "source-only"]
        assert node["platforms"] == ["GitHub", "Mastodon"]
        assert node["evidence_ids"] == [evi_a, evi_b]
        assert node["attributes"] == {
            "keep": "target",
            "target_attr": 1,
            "source_attr": 2,
        }
        assert body["merged_source_ids"] == [source["id"]]
        assert edge_same["id"] in body["removed_edge_ids"]
        assert edge_source["id"] in body["removed_edge_ids"]
        assert edge_target["id"] in body["rewired_edge_ids"]
        assert edge_related["id"] in body["rewired_edge_ids"]

        map_data = body["map"]
        node_ids = {item["id"] for item in map_data["nodes"]}
        assert target["id"] in node_ids
        assert source["id"] not in node_ids
        assert other["id"] in node_ids
        edges_by_id = {edge["id"]: edge for edge in map_data["edges"]}
        assert edge_same["id"] not in edges_by_id
        assert edge_source["id"] not in edges_by_id
        merged_works_at = edges_by_id[edge_target["id"]]
        assert merged_works_at["source_id"] == target["id"]
        assert merged_works_at["target_id"] == other["id"]
        assert set(merged_works_at["evidence_ids"]) == {evi_a, evi_b}
        assert merged_works_at["confidence"] == 0.7
        rewired_incoming = edges_by_id[edge_related["id"]]
        assert rewired_incoming["source_id"] == other["id"]
        assert rewired_incoming["target_id"] == target["id"]

        store = service.manager.get_store(case_id)
        assert store.verify_event_chain() is True
        events = store.list_events()
        merge_event = next(event for event in events if event.type is EventType.ENTITY_MERGED)
        assert merge_event.payload["target_id"] == target["id"]
        assert merge_event.payload["source_ids"] == [source["id"]]
        removed_edge_ids = cast(list[str], merge_event.payload["removed_edge_ids"])
        assert edge_same["id"] in removed_edge_ids
        assert edge_source["id"] in removed_edge_ids
        assert any(event.type is EventType.NODE_REMOVED for event in events)
        assert any(event.type is EventType.EDGE_REMOVED for event in events)
        assert any(
            event.type is EventType.NODE_UPDATED and event.payload.get("origin") == "merge_entities"
            for event in events
        )

        chart = client.get(f"/api/cases/{case_id}/diagram", headers=HEADERS).json()
        assert {item["id"] for item in chart["nodes"]} == {target["id"], other["id"]}
        assert chart["summary"]["entities"] == 2
        dossier = client.get(f"/api/cases/{case_id}/dossier", headers=HEADERS).json()
        assert {item["id"] for item in dossier["entities"]} == {target["id"], other["id"]}
        bundle = client.get(f"/api/cases/{case_id}/export", headers=HEADERS)
        assert bundle.status_code == 200
        assert bundle.content.startswith(b"PK")
        assert client.get("/api/verify", headers=HEADERS).json()["ok"] is True


def test_sdk_entity_update_delete_and_merge(tmp_path: Path) -> None:
    with make_client(tmp_path) as (client, _service):
        case_id = _create_case(client)
        sdk = ScoutClient(client=client, token="test-token")
        first = sdk.add_entity(case_id, name="Alpha", entity_type="person", username="alpha")
        second = sdk.add_entity(
            case_id,
            name="Alpha Two",
            entity_type="profile",
            email="alpha@example.org",
        )
        third = sdk.add_entity(case_id, name="Disposable", entity_type="other")

        updated = sdk.update_entity(
            case_id,
            first["node"]["id"],
            status="confirmed",
            notes="Verified",
            platforms=["GitHub"],
        )
        assert updated["node"]["status"] == "confirmed"
        assert updated["node"]["notes"] == "Verified"
        assert updated["node"]["platforms"] == ["GitHub"]

        merged = sdk.merge_entities(
            case_id,
            target_id=first["node"]["id"],
            source_ids=[second["node"]["id"]],
        )
        assert merged["node"]["email"] == "alpha@example.org"
        assert second["node"]["id"] in merged["merged_source_ids"]

        deleted = sdk.delete_entity(case_id, third["node"]["id"])
        assert deleted["removed"]["id"] == third["node"]["id"]
        remaining = {node["id"] for node in sdk.get_diagram(case_id)["nodes"]}
        assert remaining == {first["node"]["id"]}
