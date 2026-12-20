from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.branch_ops import MergeConflictError
from scout.domain.base import Actor
from scout.domain.events import EventType
from scout.domain.research_map import EdgeKind, EntityNode, EntityType, ResearchEdge
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutAPIError, ScoutClient

HEADERS = {"X-Scout-Token": "test-token"}
CASE_PAYLOAD = {
    "title": "Branch merge case",
    "question": "Which profiles belong to @demo?",
    "selector": "@demo",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


@contextmanager
def make_env(tmp_path: Path) -> Iterator[tuple[TestClient, ScoutService]]:
    service = ScoutService(
        data_dir=tmp_path / f"branch-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client, service
    finally:
        client.close()
        service.close()


def _append_branch_node(
    service: ScoutService,
    case_id: str,
    fork_run_id: str,
    node: EntityNode,
) -> None:
    store = service.manager.get_store(case_id)
    fork = service.get_run(case_id, fork_run_id)
    assert fork.branch_id is not None
    store.append_event(
        EventType.NODE_ADDED,
        Actor.AGENT,
        {"node": node.model_dump(mode="json")},
        run_id=fork.id,
        branch_id=fork.branch_id,
    )


def _append_branch_edge(
    service: ScoutService,
    case_id: str,
    fork_run_id: str,
    edge: ResearchEdge,
) -> None:
    store = service.manager.get_store(case_id)
    fork = service.get_run(case_id, fork_run_id)
    assert fork.branch_id is not None
    store.append_event(
        EventType.EDGE_ADDED,
        Actor.AGENT,
        {"edge": edge.model_dump(mode="json")},
        run_id=fork.id,
        branch_id=fork.branch_id,
    )


def test_branch_diff_merge_conflict_policies_and_audit(tmp_path: Path) -> None:
    with make_env(tmp_path) as (client, service):
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = str(case["id"])
        main_run = service.start_run(case_id, max_steps=8, background=False)
        assert main_run.status.value == "completed"

        entity_a = service.add_entity(
            case_id, name="Merge Entity A", entity_type="username"
        )["node"]
        entity_b = service.add_entity(
            case_id, name="Merge Entity B", entity_type="username"
        )["node"]
        relationship = service.add_relationship(
            case_id,
            source_id=entity_a["id"],
            target_id=entity_b["id"],
            kind="same_as",
            note="main same-as note",
        )
        edge_id = str(relationship["edge"]["id"])
        fork = service.fork_run(case_id, main_run.id)
        assert fork.branch_id is not None
        store = service.manager.get_store(case_id)
        main_map_before = store.get_map(case_id)
        finding = next(node for node in main_map_before.nodes if node.kind == "finding")
        finding_dump = finding.model_dump(mode="json")
        finding_dump["status"] = "confirmed"
        finding_dump["analyst_note"] = "branch conflict update"
        store.append_event(
            EventType.NODE_UPDATED,
            Actor.AGENT,
            {"node": finding_dump},
            run_id=fork.id,
            branch_id=fork.branch_id,
        )
        same_as_edge = next(
            edge for edge in main_map_before.edges if edge.id == edge_id
        )
        edge_dump = same_as_edge.model_dump(mode="json")
        edge_dump["same_as_status"] = "confirmed"
        edge_dump["note"] = "branch same-as note"
        store.append_event(
            EventType.EDGE_UPDATED,
            Actor.AGENT,
            {"edge": edge_dump},
            run_id=fork.id,
            branch_id=fork.branch_id,
        )

        branch_map = store.get_map(case_id, branch_id=fork.branch_id)
        assert any(node.id == finding.id for node in branch_map.nodes)

        diff = client.get(
            f"/api/cases/{case_id}/runs/{main_run.id}/diff/{fork.id}",
            headers=HEADERS,
        )
        assert diff.status_code == 200
        diff_body = diff.json()
        assert diff_body["run_a"]["branch_id"] is None
        assert diff_body["run_b"]["branch_id"] == fork.branch_id
        assert diff_body["map_diff"]["changed_nodes"]
        assert diff_body["map_diff"]["changed_edges"]
        node_conflict = next(
            item for item in diff_body["map_diff"]["changed_nodes"] if item["id"] == finding.id
        )
        assert node_conflict["status_changes"]["status"] == {
            "main": "needs_review",
            "branch": "confirmed",
        }
        edge_conflict = next(
            item
            for item in diff_body["map_diff"]["changed_edges"]
            if item["id"] == edge_id
        )
        assert edge_conflict["status_changes"]["same_as_status"] == {
            "main": "candidate",
            "branch": "confirmed",
        }
        assert diff_body["conflicts"] == diff_body["map_diff"]["conflicts"]

        # fail policy rejects the whole merge atomically and records an audit event.
        fail_response = client.post(
            f"/api/cases/{case_id}/runs/{fork.id}/merge",
            headers=HEADERS,
            json={"conflict_policy": "fail"},
        )
        assert fail_response.status_code == 409
        fail_body = fail_response.json()
        assert fail_body["conflicts"]
        after_fail_map = client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()
        assert after_fail_map == main_map_before.model_dump(mode="json")
        events_after_fail = store.list_events()
        failed_audit = next(
            event for event in events_after_fail if event.type is EventType.BRANCH_MERGE_FAILED
        )
        assert failed_audit.payload["conflict_policy"] == "fail"
        assert failed_audit.payload["conflicts"]
        assert failed_audit.payload["operator"] == "owner"
        assert not any(
            event.type is EventType.BRANCH_MERGED for event in events_after_fail
        )

        with pytest.raises(MergeConflictError):
            service.merge_run(case_id, fork.id, conflict_policy="fail")

        with ScoutClient(token="test-token", client=client) as sdk:
            try:
                sdk.merge_run(case_id, fork.id, conflict_policy="fail")
                raise AssertionError("expected conflict failure")
            except ScoutAPIError as exc:
                assert exc.status_code == 409

            prefer_main = sdk.merge_run(case_id, fork.id, conflict_policy="prefer_main")
        assert prefer_main["conflict_policy"] == "prefer_main"
        assert finding.id not in prefer_main["applied_node_ids"]
        assert finding.id in prefer_main["skipped_node_ids"]
        assert edge_id not in prefer_main["applied_edge_ids"]
        assert edge_id in prefer_main["skipped_edge_ids"]
        assert prefer_main["conflicts"]
        assert all(
            conflict["resolution"] == "prefer_main"
            for conflict in prefer_main["conflicts"]
        )
        main_after_main = store.get_map(case_id)
        finding_after_main = next(
            node for node in main_after_main.nodes if node.id == finding.id
        )
        assert finding_after_main.model_dump(mode="json") == finding.model_dump(mode="json")
        edge_after_main = next(
            edge for edge in main_after_main.edges if edge.id == edge_id
        )
        assert edge_after_main.model_dump(mode="json") == same_as_edge.model_dump(mode="json")

        # No-body merge preserves the original branch-wins behavior.
        prefer_branch = client.post(
            f"/api/cases/{case_id}/runs/{fork.id}/merge",
            headers=HEADERS,
        )
        assert prefer_branch.status_code == 200
        branch_body = prefer_branch.json()
        assert branch_body["conflict_policy"] == "prefer_branch"
        assert finding.id in branch_body["applied_node_ids"]
        assert edge_id in branch_body["applied_edge_ids"]
        assert branch_body["updated_nodes"] >= 1
        assert branch_body["updated_edges"] >= 1
        assert all(
            conflict["resolution"] == "prefer_branch"
            for conflict in branch_body["conflicts"]
        )
        main_after_branch = store.get_map(case_id)
        finding_after_branch = next(
            node for node in main_after_branch.nodes if node.id == finding.id
        )
        assert finding_after_branch.model_dump(mode="json")["status"] == "confirmed"
        edge_after_branch = next(
            edge for edge in main_after_branch.edges if edge.id == edge_id
        )
        assert edge_after_branch.same_as_status is not None
        assert edge_after_branch.same_as_status.value == "confirmed"
        merged_events = [
            event for event in store.list_events() if event.type is EventType.BRANCH_MERGED
        ]
        assert merged_events
        assert merged_events[-1].payload["conflict_policy"] == "prefer_branch"
        assert merged_events[-1].payload["applied_node_ids"]
        assert merged_events[-1].payload["conflicts"]
        assert store.verify_event_chain() is True


def test_branch_selective_merge_nodes_and_edges(tmp_path: Path) -> None:
    with make_env(tmp_path) as (client, service):
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = str(case["id"])
        main_run = service.start_run(case_id, max_steps=8, background=False)
        fork = service.fork_run(case_id, main_run.id)
        node_c = EntityNode(
            id="ent_branch_c",
            case_id=case_id,
            created_by=Actor.AGENT,
            kind="entity",
            entity_type=EntityType.OTHER,
            name="Branch C",
        )
        node_d = EntityNode(
            id="ent_branch_d",
            case_id=case_id,
            created_by=Actor.AGENT,
            kind="entity",
            entity_type=EntityType.OTHER,
            name="Branch D",
        )
        edge_cd = ResearchEdge(
            id="edge_branch_cd",
            case_id=case_id,
            created_by=Actor.AGENT,
            kind=EdgeKind.RELATED_TO,
            source_id=node_c.id,
            target_id=node_d.id,
            note="branch C-D edge",
        )
        _append_branch_node(service, case_id, fork.id, node_c)
        _append_branch_node(service, case_id, fork.id, node_d)
        _append_branch_edge(service, case_id, fork.id, edge_cd)

        first = client.post(
            f"/api/cases/{case_id}/runs/{fork.id}/merge",
            headers=HEADERS,
            json={"node_ids": [node_c.id]},
        )
        assert first.status_code == 200
        first_body = first.json()
        assert first_body["added_nodes"] == 1
        assert first_body["applied_node_ids"] == [node_c.id]
        assert first_body["added_edges"] == 0
        assert first_body["applied_edge_ids"] == []
        assert edge_cd.id in first_body["skipped_edge_ids"]
        map_after_first = service.get_map(case_id)
        assert any(node.id == node_c.id for node in map_after_first.nodes)
        assert all(node.id != node_d.id for node in map_after_first.nodes)

        second = client.post(
            f"/api/cases/{case_id}/runs/{fork.id}/merge",
            headers=HEADERS,
            json={"node_ids": [node_d.id], "edge_ids": [edge_cd.id]},
        )
        assert second.status_code == 200
        second_body = second.json()
        assert second_body["added_nodes"] == 1
        assert second_body["applied_node_ids"] == [node_d.id]
        assert second_body["added_edges"] == 1
        assert second_body["applied_edge_ids"] == [edge_cd.id]
        map_after_second = service.get_map(case_id)
        assert any(node.id == node_d.id for node in map_after_second.nodes)
        assert any(edge.id == edge_cd.id for edge in map_after_second.edges)

        unknown_node = client.post(
            f"/api/cases/{case_id}/runs/{fork.id}/merge",
            headers=HEADERS,
            json={"node_ids": ["node_missing"]},
        )
        assert unknown_node.status_code == 400
        unknown_edge = client.post(
            f"/api/cases/{case_id}/runs/{fork.id}/merge",
            headers=HEADERS,
            json={"edge_ids": ["edge_missing"]},
        )
        assert unknown_edge.status_code == 400
        bad_policy = client.post(
            f"/api/cases/{case_id}/runs/{fork.id}/merge",
            headers=HEADERS,
            json={"conflict_policy": "bogus"},
        )
        assert bad_policy.status_code == 422
