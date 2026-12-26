from __future__ import annotations

import random
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter

from scout.domain.base import Actor
from scout.domain.case import CaseRecord
from scout.domain.events import EventEnvelope, EventType
from scout.domain.evidence import EvidenceRecord
from scout.domain.research_map import (
    EdgeKind,
    EntityNode,
    EntityType,
    ResearchEdge,
    ResearchMap,
    ResearchNode,
)
from scout.providers.demo import DemoProvider
from scout.runtime.engine import EXISTING_EVIDENCE_LIMIT, RunEngine
from scout.runtime.service import ScoutService
from scout.store.case_store import (
    CaseStore,
    StoreManager,
    decrypt_data_dir,
    encrypt_data_dir,
    is_case_encrypted,
)
from scout.store.encryption import open_database as real_open_database
from scout.tools.gateway import MCPGateway

_NODE_ADAPTER: TypeAdapter[ResearchNode] = TypeAdapter(ResearchNode)


def _create_case(manager: StoreManager) -> CaseRecord:
    return manager.create_case(
        title="Performance case",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )


def _replay_map(
    events: list[EventEnvelope],
    *,
    case_id: str,
    branch_id: str | None,
) -> dict[str, Any]:
    nodes: dict[str, ResearchNode] = {}
    edges: dict[str, ResearchEdge] = {}
    if branch_id is None:
        selected = [event for event in events if event.branch_id is None]
    else:
        fork_event = next(
            (
                event
                for event in reversed(events)
                if event.type is EventType.BRANCH_FORKED and event.branch_id == branch_id
            ),
            None,
        )
        if fork_event is not None:
            raw_map = fork_event.payload.get("map")
            if isinstance(raw_map, dict):
                snapshot = ResearchMap.model_validate(raw_map)
                nodes.update({node.id: node for node in snapshot.nodes})
                edges.update({edge.id: edge for edge in snapshot.edges})
        selected = [
            event
            for event in events
            if event.branch_id == branch_id and event.type is not EventType.BRANCH_FORKED
        ]
    for event in selected:
        if event.type in {EventType.NODE_ADDED, EventType.NODE_UPDATED}:
            raw_node = event.payload.get("node")
            if not isinstance(raw_node, dict):
                raise AssertionError("missing node payload")
            node = _NODE_ADAPTER.validate_python(raw_node)
            nodes[node.id] = node
        elif event.type is EventType.NODE_REMOVED:
            raw_node_id = event.payload.get("node_id")
            if not isinstance(raw_node_id, str):
                raise AssertionError("missing node_id payload")
            nodes.pop(raw_node_id, None)
            for edge_id in [
                edge_id
                for edge_id, edge in edges.items()
                if edge.source_id == raw_node_id or edge.target_id == raw_node_id
            ]:
                edges.pop(edge_id, None)
        elif event.type in {EventType.EDGE_ADDED, EventType.EDGE_UPDATED}:
            raw_edge = event.payload.get("edge")
            if not isinstance(raw_edge, dict):
                raise AssertionError("missing edge payload")
            edge = ResearchEdge.model_validate(raw_edge)
            edges[edge.id] = edge
        elif event.type is EventType.EDGE_REMOVED:
            raw_edge_id = event.payload.get("edge_id")
            if not isinstance(raw_edge_id, str):
                raise AssertionError("missing edge_id payload")
            edges.pop(raw_edge_id, None)
    return ResearchMap(
        case_id=case_id,
        nodes=list(nodes.values()),
        edges=list(edges.values()),
    ).model_dump(mode="json")


def _entity(case_id: str, node_id: str, name: str, note: str | None = None) -> EntityNode:
    return EntityNode(
        id=node_id,
        case_id=case_id,
        created_by=Actor.AGENT,
        kind="entity",
        entity_type=EntityType.OTHER,
        name=name,
        notes=note,
    )


def _edge(case_id: str, edge_id: str, source: str, target: str, note: str = "rel") -> ResearchEdge:
    return ResearchEdge(
        id=edge_id,
        case_id=case_id,
        created_by=Actor.AGENT,
        kind=EdgeKind.RELATED_TO,
        source_id=source,
        target_id=target,
        note=note,
    )


def _evidence(case_id: str, index: int) -> EvidenceRecord:
    digest = f"{index:064x}"
    return EvidenceRecord(
        id=f"evi_{index:03d}",
        case_id=case_id,
        source_url=f"fixture://{index}",
        retrieved_at=datetime(2026, 12, 20, 12, 0, tzinfo=UTC),
        content_type="text/plain",
        sha256=digest,
        size_bytes=0,
        blob_ref=f"sha256/{digest}",
        tool_call_id=f"call_{index}",
        parser_version="fixture.tool@1",
    )


def test_connection_reused_across_operations_and_close_is_idempotent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opened: list[Path] = []

    def counted_open(
        db_path: Path,
        passphrase: str | None,
        *,
        check_same_thread: bool = True,
    ) -> Any:
        opened.append(Path(db_path))
        return real_open_database(db_path, passphrase, check_same_thread=check_same_thread)

    monkeypatch.setattr("scout.store.case_store.open_database", counted_open)
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        initial_opens = len(opened)
        assert initial_opens == 1
        store = manager.get_store(case.id)
        for index in range(15):
            store.append_event(
                EventType.NODE_ADDED,
                Actor.AGENT,
                {"node": _entity(case.id, f"ent_{index}", f"Node {index}").model_dump(mode="json")},
            )
            store.list_events()
            store.get_map(case.id)
            store.list_evidence()
            store.get_case()
        assert len(opened) == initial_opens
        assert manager.get_store(case.id) is store
        store.close()
        store.close()
        assert store._conn is None
        with pytest.raises(RuntimeError, match="closed"):
            store.list_events()
        manager.close()
        manager.close()
        assert manager._stores == {}
    finally:
        manager.close()


def test_manager_invalidate_reopens_store_and_service_close_releases_stores(
    tmp_path: Path,
) -> None:
    manager = StoreManager(tmp_path / "manager")
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        store.get_map(case.id)
        assert store._map_cache
        manager.invalidate(case.id)
        assert store.closed
        assert case.id not in manager._stores
        reopened = manager.get_store(case.id)
        assert reopened is not store
        assert reopened.get_map(case.id).nodes
    finally:
        manager.close()

    service = ScoutService(
        data_dir=tmp_path / "service",
        provider=DemoProvider(),
        token="test-token",
    )
    case = service.create_case(
        title="Service close case",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )
    service_store = service.manager.get_store(case.id)
    service.close()
    service.close()
    assert service_store.closed
    assert service.manager._stores == {}


def test_concurrent_append_and_get_map_are_serialized_and_consistent(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        start = store.latest_seq() + 1

        def writer() -> None:
            for index in range(60):
                store.append_event(
                    EventType.NODE_ADDED,
                    Actor.AGENT,
                    {
                        "node": _entity(case.id, f"ent_{index}", f"Node {index}").model_dump(
                            mode="json"
                        )
                    },
                )

        def reader() -> None:
            for _ in range(120):
                research_map = store.get_map(case.id)
                assert research_map.case_id == case.id
                store.latest_seq()

        with ThreadPoolExecutor(max_workers=2) as pool:
            writer_future = pool.submit(writer)
            reader_future = pool.submit(reader)
            writer_future.result()
            reader_future.result()

        assert store.latest_seq() == start + 59
        assert store.verify_event_chain() is True
        final_map = store.get_map(case.id)
        assert len(final_map.nodes) == 1 + 60
    finally:
        manager.close()


def test_cached_map_matches_fresh_replay_random_ops_and_cannot_be_poisoned(
    tmp_path: Path,
) -> None:
    rng = random.Random(1337)
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        store.append_event(
            EventType.NODE_ADDED,
            Actor.AGENT,
            {"node": _entity(case.id, "ent_0", "Entity 0").model_dump(mode="json")},
        )
        node_ids = ["ent_0"]
        edge_ids: list[str] = []
        branch_id = "branch_perf"
        fork_snapshot = store.get_map(case.id)
        store.append_event(
            EventType.BRANCH_FORKED,
            Actor.ANALYST,
            {
                "branch_id": branch_id,
                "map": fork_snapshot.model_dump(mode="json"),
            },
            branch_id=branch_id,
        )
        branch_node_ids = list(node_ids)

        for step in range(80):
            target_branch = branch_id if rng.random() < 0.4 else None
            current_nodes = branch_node_ids if target_branch else node_ids
            op = rng.choice(
                [
                    "add_node",
                    "update_node",
                    "remove_node",
                    "add_edge",
                    "update_edge",
                    "remove_edge",
                ]
            )
            if op == "add_node" or len(current_nodes) < 2:
                new_id = f"ent_{step}_{len(current_nodes)}"
                node = _entity(case.id, new_id, f"Entity {step}")
                store.append_event(
                    EventType.NODE_ADDED,
                    Actor.AGENT,
                    {"node": node.model_dump(mode="json")},
                    branch_id=target_branch,
                )
                current_nodes.append(new_id)
            elif op == "update_node":
                node_id = rng.choice(current_nodes)
                node = _entity(case.id, node_id, f"Entity {node_id} updated", f"step {step}")
                store.append_event(
                    EventType.NODE_UPDATED,
                    Actor.AGENT,
                    {"node": node.model_dump(mode="json")},
                    branch_id=target_branch,
                )
            elif op == "remove_node" and len(current_nodes) > 2:
                node_id = rng.choice(current_nodes[1:])
                store.append_event(
                    EventType.NODE_REMOVED,
                    Actor.AGENT,
                    {"node_id": node_id},
                    branch_id=target_branch,
                )
                current_nodes.remove(node_id)
            elif op == "add_edge":
                source, target = rng.sample(current_nodes, 2)
                edge_id = f"edge_{step}_{target_branch or 'main'}"
                edge = _edge(case.id, edge_id, source, target, f"edge {step}")
                store.append_event(
                    EventType.EDGE_ADDED,
                    Actor.AGENT,
                    {"edge": edge.model_dump(mode="json")},
                    branch_id=target_branch,
                )
                if target_branch is None:
                    edge_ids.append(edge_id)
            elif op == "update_edge" and target_branch is None and edge_ids:
                edge_id = rng.choice(edge_ids)
                source, target = rng.sample(current_nodes, 2)
                edge = _edge(case.id, edge_id, source, target, f"edge updated {step}")
                store.append_event(
                    EventType.EDGE_UPDATED,
                    Actor.AGENT,
                    {"edge": edge.model_dump(mode="json")},
                )
            elif op == "remove_edge" and target_branch is None and edge_ids:
                edge_id = edge_ids.pop(rng.randrange(len(edge_ids)))
                store.append_event(
                    EventType.EDGE_REMOVED,
                    Actor.ANALYST,
                    {"edge_id": edge_id, "reason": "test"},
                )
            else:
                continue

            if step % 5 == 0:
                events = store.list_events()
                assert store.get_map(case.id).model_dump(mode="json") == _replay_map(
                    events, case_id=case.id, branch_id=None
                )
                assert store.get_map(case.id, branch_id=branch_id).model_dump(
                    mode="json"
                ) == _replay_map(events, case_id=case.id, branch_id=branch_id)

        latest_main = store.get_map(case.id)
        store.append_event(
            EventType.BRANCH_FORKED,
            Actor.ANALYST,
            {"branch_id": branch_id, "map": latest_main.model_dump(mode="json")},
            branch_id=branch_id,
        )
        events = store.list_events()
        assert store.get_map(case.id, branch_id=branch_id).model_dump(mode="json") == _replay_map(
            events, case_id=case.id, branch_id=branch_id
        )

        poisoned = store.get_map(case.id)
        entity_node = next(node for node in poisoned.nodes if isinstance(node, EntityNode))
        entity_node.name = "Mutated by caller"
        poisoned.nodes.clear()
        fresh = store.get_map(case.id)
        assert fresh.model_dump(mode="json") == _replay_map(
            store.list_events(), case_id=case.id, branch_id=None
        )

        store.get_map(case.id)
        iter_calls: list[int] = []
        original_iter = store.iter_events

        def fail_iter(**_: object) -> Any:
            iter_calls.append(1)
            raise AssertionError("cache hit replayed full event history")

        store.iter_events = fail_iter  # type: ignore[method-assign]
        try:
            store.append_event(
                EventType.NODE_ADDED,
                Actor.AGENT,
                {"node": _entity(case.id, "ent_cached", "Cached").model_dump(mode="json")},
            )
            cached_map = store.get_map(case.id)
            assert any(node.id == "ent_cached" for node in cached_map.nodes)
        finally:
            store.iter_events = original_iter  # type: ignore[method-assign]
        assert not iter_calls
    finally:
        manager.close()


def test_append_event_hash_formula_matches_standalone_hash(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        envelope = EventEnvelope(
            id="evt_hash_parity",
            case_id=case.id,
            seq=3,
            type=EventType.USER_MESSAGE,
            actor=Actor.ANALYST,
            timestamp=datetime(2026, 12, 20, 12, 0, tzinfo=UTC),
            payload={"text": "unicode ✓ λ", "nested": {"z": 1, "a": [True, None]}},
            prev_hash="a" * 64,
        )
        payload_json = store._serialize_payload(envelope.payload)
        assert store._event_hash_from_payload_json(envelope, payload_json) == store._event_hash(
            envelope
        )
    finally:
        manager.close()


def test_list_recent_evidence_order_and_limit(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        for index in range(25):
            record = _evidence(case.id, index)
            store.append_event(
                EventType.EVIDENCE_STORED,
                Actor.SYSTEM,
                {"record": record.model_dump(mode="json")},
            )
        all_evidence = store.list_evidence()
        assert [item.id for item in store.list_recent_evidence(20)] == [
            item.id for item in all_evidence[-20:]
        ]
        assert [item.id for item in store.list_recent_evidence(5)] == [
            item.id for item in all_evidence[-5:]
        ]
        assert store.list_recent_evidence(100) == all_evidence
        assert store.list_recent_evidence(0) == []
        assert store.list_recent_evidence(-3) == []
    finally:
        manager.close()


def test_engine_existing_evidence_uses_recent_query(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        for index in range(EXISTING_EVIDENCE_LIMIT + 5):
            record = _evidence(case.id, index)
            store.append_event(
                EventType.EVIDENCE_STORED,
                Actor.SYSTEM,
                {"record": record.model_dump(mode="json")},
            )
        engine = RunEngine(store, DemoProvider(), MCPGateway([]))

        def fail_list_evidence() -> list[EvidenceRecord]:
            raise AssertionError("engine should not load full evidence history")

        store.list_evidence = fail_list_evidence  # type: ignore[method-assign]
        items = engine._existing_evidence_state()
        assert [item["evidence_id"] for item in items] == [
            f"evi_{index:03d}" for index in range(5, EXISTING_EVIDENCE_LIMIT + 5)
        ]
    finally:
        manager.close()


def test_encrypted_store_cache_reopen_and_migration_invalidation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    data_dir = tmp_path / "data"
    manager = StoreManager(data_dir)
    case = _create_case(manager)
    store = manager.get_store(case.id)
    raw = b"encrypted performance bytes"
    digest, size, ref = store.blobs.put(raw)
    record = _evidence(case.id, 0).model_copy(
        update={"sha256": digest, "size_bytes": size, "blob_ref": ref}
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json")},
    )
    store.get_map(case.id)
    assert store._map_cache
    assert is_case_encrypted(store.db_path) is False

    encrypt_data_dir(data_dir, "migrate-pass")
    assert is_case_encrypted(store.db_path) is True
    assert manager._stores == {}
    assert store._conn is None
    with pytest.raises(RuntimeError):
        manager.get_store(case.id)

    encrypted_manager = StoreManager(data_dir, passphrase="migrate-pass")
    try:
        encrypted_store = encrypted_manager.get_store(case.id)
        assert encrypted_store.verify_event_chain() is True
        assert encrypted_store.get_map(case.id).nodes
        expected_map = encrypted_store.get_map(case.id).model_dump(mode="json")

        encrypted_store.close()
        encrypted_store.close()
        reopened = encrypted_manager.get_store(case.id)
        assert reopened is not encrypted_store
        assert reopened.get_map(case.id).model_dump(mode="json") == expected_map
        assert reopened.verify_event_chain() is True

        decrypt_data_dir(data_dir, "migrate-pass")
        assert encrypted_manager._stores == {}
        assert reopened._conn is None
    finally:
        encrypted_manager.close()

    plain_manager = StoreManager(data_dir)
    try:
        plain_store = plain_manager.get_store(case.id)
        assert plain_store.verify_event_chain() is True
        assert plain_store.blobs.get(ref) == raw
        assert plain_store.get_map(case.id).nodes
    finally:
        plain_manager.close()


def test_schema_migration_adds_event_indexes_to_existing_v2_store(tmp_path: Path) -> None:
    store = CaseStore(tmp_path / "legacy-v2")
    try:
        assert store.schema_info()["current"] == "2"
    finally:
        store.close()
    conn = sqlite3.connect(tmp_path / "legacy-v2" / "case.sqlite")
    try:
        for name in (
            "idx_events_run_type_seq",
            "idx_events_branch_seq",
            "idx_events_branch_type_seq",
        ):
            conn.execute(f"DROP INDEX IF EXISTS {name}")
        conn.commit()
    finally:
        conn.close()

    reopened = CaseStore(tmp_path / "legacy-v2")
    try:
        info = reopened.schema_info()
        assert info["current"] == "2"
        assert [item["version"] for item in info["applied"]] == ["1", "2"]
    finally:
        reopened.close()
    conn = sqlite3.connect(tmp_path / "legacy-v2" / "case.sqlite")
    try:
        indexes = {str(row[1]) for row in conn.execute("PRAGMA index_list(events)").fetchall()}
    finally:
        conn.close()
    assert {
        "idx_events_run_type_seq",
        "idx_events_branch_seq",
        "idx_events_branch_type_seq",
    } <= indexes
