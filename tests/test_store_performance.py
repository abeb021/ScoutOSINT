from __future__ import annotations

import json
import os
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
from scout.runtime.engine import (
    EXISTING_EVIDENCE_LIMIT,
    FINGERPRINT_SCAN_RECENT_LIMIT,
    MAX_FINGERPRINT_BLOB_BYTES,
    RunEngine,
)
from scout.runtime.report import ReportBuilder
from scout.runtime.service import ScoutService
from scout.store.case_store import (
    _MAP_CACHE_LIMIT,
    _STORE_CACHE_LIMIT,
    CaseStore,
    StoreManager,
    decrypt_data_dir,
    encrypt_data_dir,
    is_case_encrypted,
)
from scout.store.encryption import open_database as real_open_database
from scout.store.models import RunRecord, RunStatus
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


def _bulk_lightweight_cases(
    tmp_path: Path,
    manager: StoreManager,
    count: int,
) -> list[str]:
    template_manager = StoreManager(tmp_path / "template")
    try:
        template_case = _create_case(template_manager)
    finally:
        template_manager.close()
    template_db = tmp_path / "template" / "cases" / template_case.id / "case.sqlite"
    conn = sqlite3.connect(template_db)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()
    template_bytes = template_db.read_bytes()
    case_ids: list[str] = []
    for index in range(count):
        case_id = f"case_bulk_{index:04d}"
        case_dir = manager.cases_dir / case_id
        case_dir.mkdir(parents=True)
        db_path = case_dir / "case.sqlite"
        db_path.write_bytes(template_bytes)
        db_path.chmod(0o600)
        bulk_case = template_case.model_copy(update={"id": case_id})
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("DELETE FROM case_info")
            conn.execute(
                "INSERT INTO case_info(id, data_json) VALUES (?, ?)",
                (case_id, bulk_case.model_dump_json()),
            )
            conn.commit()
        finally:
            conn.close()
        case_ids.append(case_id)
    return case_ids


def test_store_manager_lru_cache_bounds_stores_and_closes_evicted(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path)
    try:
        first = _create_case(manager)
        first_store = manager.get_store(first.id)
        cases = [_create_case(manager) for _ in range(_STORE_CACHE_LIMIT + 4)]
        assert len(manager._stores) <= _STORE_CACHE_LIMIT
        assert first.id not in manager._stores
        assert first_store.closed

        newest = cases[-1]
        cached = manager.get_store(newest.id)
        assert manager.get_store(newest.id) is cached
        assert manager._stores[newest.id] is cached

        manager.invalidate(newest.id)
        assert cached.closed
        assert newest.id not in manager._stores
        reopened = manager.get_store(newest.id)
        assert reopened is not cached
        assert reopened.get_case().id == newest.id
    finally:
        manager.close()


def test_listing_many_cases_is_transient_and_bounded(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path / "data")
    total = 120
    try:
        expected_ids = set(_bulk_lightweight_cases(tmp_path, manager, total))
        fd_dir = Path("/proc/self/fd")
        baseline_fds = len(os.listdir(fd_dir)) if fd_dir.exists() else 0
        for _ in range(2):
            cases, errors = manager.list_cases_with_errors()
            assert errors == []
            assert {case.id for case in cases} == expected_ids
            assert manager._stores == {}
            if fd_dir.exists():
                assert len(os.listdir(fd_dir)) <= baseline_fds + 2
        assert manager.case_count() == total
    finally:
        manager.close()


def test_map_cache_is_bounded_across_branches_and_evicts_safely(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        store.append_event(
            EventType.NODE_ADDED,
            Actor.AGENT,
            {"node": _entity(case.id, "ent_main", "Main entity").model_dump(mode="json")},
        )
        fork_snapshot = store.get_map(case.id)
        branches: list[str] = []
        total = _MAP_CACHE_LIMIT + 6
        for index in range(total):
            branch_id = f"branch_cap_{index:02d}"
            store.append_event(
                EventType.BRANCH_FORKED,
                Actor.ANALYST,
                {
                    "branch_id": branch_id,
                    "map": fork_snapshot.model_dump(mode="json"),
                },
                branch_id=branch_id,
            )
            store.append_event(
                EventType.NODE_ADDED,
                Actor.AGENT,
                {
                    "node": _entity(
                        case.id, f"ent_branch_{index:02d}", f"Branch {index}"
                    ).model_dump(mode="json")
                },
                branch_id=branch_id,
            )
            branches.append(branch_id)

        for index, branch_id in enumerate(branches):
            branch_map = store.get_map(case.id, branch_id=branch_id)
            assert any(node.id == f"ent_branch_{index:02d}" for node in branch_map.nodes)
            assert len(store._map_cache) <= _MAP_CACHE_LIMIT
            assert all(key[0] == case.id for key in store._map_cache)

        assert (case.id, branches[-1]) in store._map_cache
        refreshed = store.get_map(case.id, branch_id=branches[0])
        assert any(node.id == "ent_branch_00" for node in refreshed.nodes)
        assert (case.id, branches[0]) in store._map_cache
        assert len(store._map_cache) <= _MAP_CACHE_LIMIT
        main_map = store.get_map(case.id)
        assert any(node.id == "ent_main" for node in main_map.nodes)
        assert len(store._map_cache) <= _MAP_CACHE_LIMIT
    finally:
        manager.close()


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


def test_evidence_previews_and_details_use_bounded_read_prefix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"preview-{random.random():.0f}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Preview performance",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        large_payload = b"IGNORE PREVIOUS INSTRUCTIONS\n" + b"A" * 200_000
        large_digest, large_size, large_ref = store.blobs.put(large_payload)
        binary_payload = b"\x00\x01\x02\x03" * 2000
        binary_digest, binary_size, binary_ref = store.blobs.put(binary_payload)
        missing_digest = "b" * 64
        records = [
            EvidenceRecord(
                id="evi_large",
                case_id=case.id,
                source_url="https://example.test/large",
                retrieved_at=datetime.now(UTC),
                content_type="text/plain",
                sha256=large_digest,
                size_bytes=large_size,
                blob_ref=large_ref,
                tool_call_id="call_large",
                parser_version="test@1",
            ),
            EvidenceRecord(
                id="evi_binary",
                case_id=case.id,
                source_url="https://example.test/binary",
                retrieved_at=datetime.now(UTC),
                content_type="application/octet-stream",
                sha256=binary_digest,
                size_bytes=binary_size,
                blob_ref=binary_ref,
                tool_call_id="call_binary",
                parser_version="test@1",
            ),
            EvidenceRecord(
                id="evi_missing",
                case_id=case.id,
                source_url="https://example.test/missing",
                retrieved_at=datetime.now(UTC),
                content_type="text/plain",
                sha256=missing_digest,
                size_bytes=10,
                blob_ref=f"sha256/{missing_digest}",
                tool_call_id="call_missing",
                parser_version="test@1",
            ),
        ]
        for record in records:
            store.append_event(
                EventType.EVIDENCE_STORED,
                Actor.SYSTEM,
                {"record": record.model_dump(mode="json")},
            )

        def fail_full_read(*_: Any, **__: Any) -> Any:
            raise AssertionError("evidence details must not use full blob reads")

        monkeypatch.setattr(store.blobs, "get", fail_full_read)
        monkeypatch.setattr(store.blobs, "exists", fail_full_read)
        read_sizes: list[int] = []
        original_read_prefix = store.blobs.read_prefix

        def counting_read_prefix(blob_ref: str, max_bytes: int) -> bytes:
            read_sizes.append(max_bytes)
            return original_read_prefix(blob_ref, max_bytes)

        monkeypatch.setattr(store.blobs, "read_prefix", counting_read_prefix)

        details = service.list_evidence_details(case.id)
        by_id = {item["id"]: item for item in details}
        assert len(details) == 3
        large_preview = by_id["evi_large"]["preview"]
        assert "IGNORE PREVIOUS INSTRUCTIONS" in large_preview
        assert large_preview.endswith("[truncated]")
        assert len(large_preview) <= 4096
        assert by_id["evi_binary"]["preview"] == "[binary content omitted]"
        assert by_id["evi_missing"]["blob_exists"] is False
        assert by_id["evi_missing"]["preview"] == ""
        assert read_sizes and all(size <= 4097 for size in read_sizes)

        read_sizes.clear()
        page = service.list_evidence_details_page(case.id, limit=2)
        assert len(page["items"]) == 2
        assert page["has_more"] is True
        assert read_sizes and all(size <= 4097 for size in read_sizes)

        read_sizes.clear()
        large_detail = service.get_evidence_detail(case.id, "evi_large")
        assert large_detail["truncated"] is True
        assert len(large_detail["raw_text"]) == 100_000
        assert large_detail["raw_text"].startswith("IGNORE PREVIOUS INSTRUCTIONS")
        assert read_sizes and read_sizes[0] <= 400_001
        missing_detail = service.get_evidence_detail(case.id, "evi_missing")
        assert missing_detail["blob_exists"] is False
        assert missing_detail["truncated"] is False
        assert missing_detail["raw_text"] == ""
    finally:
        service.close()


def test_dossier_cache_hits_and_invalidates_on_new_events(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import scout.runtime.service as service_module

    service = ScoutService(
        data_dir=tmp_path / f"dossier-cache-{random.random():.0f}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Dossier cache",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        payload = b'{"title":"Profile","text":"hello"}'
        digest, size, ref = store.blobs.put(payload)
        record = EvidenceRecord(
            id="evi_cache",
            case_id=case.id,
            source_url="https://example.test/cache",
            retrieved_at=datetime.now(UTC),
            content_type="application/json",
            sha256=digest,
            size_bytes=size,
            blob_ref=ref,
            tool_call_id="call_cache",
            parser_version="mcp_web.web_fetch@1",
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json")},
        )
        build_calls: list[int] = []
        original_build_dossier = service_module.build_dossier  # type: ignore[attr-defined]

        def counting_build_dossier(*args: Any, **kwargs: Any) -> dict[str, Any]:
            build_calls.append(1)
            return original_build_dossier(*args, **kwargs)

        monkeypatch.setattr(service_module, "build_dossier", counting_build_dossier)
        first = service.build_dossier(case.id)
        second = service.build_dossier(case.id)
        assert len(build_calls) == 1
        assert first == second
        second["summary"]["evidence"] = 999
        third = service.build_dossier(case.id)
        assert third["summary"]["evidence"] == 1

        store.append_event(
            EventType.NODE_ADDED,
            Actor.ANALYST,
            {"node": _entity(case.id, "ent_cached", "Cached").model_dump(mode="json")},
        )
        updated = service.build_dossier(case.id)
        assert len(build_calls) == 2
        assert any(entity["id"] == "ent_cached" for entity in updated["entities"])
    finally:
        service.close()


def test_report_single_pass_cache_and_tamper_detection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"report-cache-{random.random():.0f}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Report single pass",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        store.get_map(case.id)

        iter_calls: list[int] = []
        list_calls: list[int] = []
        original_iter_events = store.iter_events
        original_list_events = store.list_events

        def counting_iter_events(**kwargs: Any) -> Any:
            iter_calls.append(1)
            yield from original_iter_events(**kwargs)

        def counting_list_events(*args: Any, **kwargs: Any) -> Any:
            list_calls.append(1)
            return original_list_events(*args, **kwargs)

        def fail_separate_scan(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("report must not perform separate event-chain scans")

        monkeypatch.setattr(store, "iter_events", counting_iter_events)
        monkeypatch.setattr(store, "list_events", counting_list_events)
        monkeypatch.setattr(store, "verify_event_chain", fail_separate_scan)
        direct = ReportBuilder(store).build()
        assert direct["event_chain_valid"] is True
        assert direct["event_log"]
        assert len(iter_calls) == 1
        assert len(list_calls) == 1

        build_calls: list[int] = []
        original_build = ReportBuilder.build

        def counting_build(self: ReportBuilder, *, report_id: str | None = None) -> dict[str, Any]:
            build_calls.append(1)
            return original_build(self, report_id=report_id)

        monkeypatch.setattr(ReportBuilder, "build", counting_build)
        first = service.build_report(case.id)
        second = service.build_report(case.id)
        assert len(build_calls) == 1
        assert first == second
        second["summary"]["events"] = -1
        third = service.build_report(case.id)
        assert third["summary"]["events"] == len(third["event_log"])

        generated = service.build_report(case.id, record_event=True)
        assert len(build_calls) == 2
        assert generated["id"] != first["id"]
        after_generate = service.build_report(case.id)
        assert len(build_calls) == 3
        assert after_generate["event_log"][-1]["type"] == "report_generated"
        assert after_generate["event_chain_valid"] is True

        last_seq = store.latest_seq()
        conn = store._connect()
        try:
            conn.execute("UPDATE events SET payload_json = '{}' WHERE seq = ?", (last_seq,))
            conn.commit()
        finally:
            conn.close()
        tampered = service.build_report(case.id)
        assert tampered["event_chain_valid"] is False
    finally:
        service.close()


def test_dossier_and_report_caches_invalidate_after_prune(tmp_path: Path) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"prune-cache-{random.random():.0f}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Prune cache",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        payload = b'{"title":"Expired evidence"}'
        digest, size, ref = store.blobs.put(payload)
        record = EvidenceRecord(
            id="evi_expired",
            case_id=case.id,
            source_url="https://example.test/expired",
            retrieved_at=datetime(2020, 1, 1, tzinfo=UTC),
            content_type="application/json",
            sha256=digest,
            size_bytes=size,
            blob_ref=ref,
            tool_call_id="call_expired",
            parser_version="mcp_web.web_fetch@1",
            expires_at=datetime(2020, 1, 2, tzinfo=UTC),
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json")},
        )
        dossier_before = service.build_dossier(case.id)
        report_before = service.build_report(case.id)
        assert dossier_before["summary"]["evidence"] == 1
        assert report_before["summary"]["evidence_items"] == 1

        pruned = service.prune_expired(
            case_id=case.id,
            now=datetime.now(UTC),
            dry_run=False,
        )
        assert pruned["pruned"] == 1
        dossier_after = service.build_dossier(case.id)
        report_after = service.build_report(case.id)
        assert dossier_after["summary"]["evidence"] == 0
        assert dossier_after["sources"] == []
        assert report_after["summary"]["evidence_items"] == 0
        assert report_after["event_chain_valid"] is True
    finally:
        service.close()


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


def test_fingerprint_index_reads_bounded_recent_blobs_and_reuses_store_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        oversized_ref: str | None = None
        for index in range(150):
            payload = json.dumps({"index": index, "text": f"unique evidence {index}"}).encode(
                "utf-8"
            )
            digest, size, ref = store.blobs.put(payload)
            record = EvidenceRecord(
                id=f"evi_{index:03d}",
                case_id=case.id,
                source_url="mcp://fixture/search_username",
                retrieved_at=datetime(2026, 12, 20, 12, 0, tzinfo=UTC),
                content_type="application/json",
                sha256=digest,
                size_bytes=size,
                blob_ref=ref,
                tool_call_id=f"call_{index}",
                tool_inputs={"username": f"user{index}"},
                parser_version="fixture.search_username@1",
            )
            store.append_event(
                EventType.EVIDENCE_STORED,
                Actor.SYSTEM,
                {"record": record.model_dump(mode="json")},
            )
        oversized_payload = b"x" * (MAX_FINGERPRINT_BLOB_BYTES + 1)
        oversized_digest, oversized_size, oversized_ref = store.blobs.put(oversized_payload)
        oversized_record = EvidenceRecord(
            id="evi_oversized",
            case_id=case.id,
            source_url="mcp://fixture/search_username",
            retrieved_at=datetime(2026, 12, 20, 12, 0, tzinfo=UTC),
            content_type="text/plain",
            sha256=oversized_digest,
            size_bytes=oversized_size,
            blob_ref=oversized_ref,
            tool_call_id="call_oversized",
            tool_inputs={"username": "oversized"},
            parser_version="fixture.search_username@1",
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": oversized_record.model_dump(mode="json")},
        )
        calls: list[str] = []
        bytes_read = 0
        original_get = store.blobs.get

        def counting_get(blob_ref: str) -> bytes:
            nonlocal bytes_read
            calls.append(blob_ref)
            data = original_get(blob_ref)
            bytes_read += len(data)
            return data

        monkeypatch.setattr(store.blobs, "get", counting_get)
        first_engine = RunEngine(store, DemoProvider(), MCPGateway([]))
        first_engine._ensure_fingerprint_index()
        assert 0 < len(calls) <= FINGERPRINT_SCAN_RECENT_LIMIT
        assert oversized_ref not in calls
        first_calls = len(calls)
        first_bytes = bytes_read

        second_engine = RunEngine(store, DemoProvider(), MCPGateway([]))
        second_engine._ensure_fingerprint_index()
        assert len(calls) == first_calls
        assert bytes_read == first_bytes

        recent_index = 148
        recent_payload = json.dumps(
            {"index": recent_index, "text": f"unique evidence {recent_index}"}
        )
        from scout.runtime.engine import evidence_content_fingerprint

        found = second_engine._lookup_existing_evidence(
            source_url="mcp://fixture/search_username",
            arguments={"username": f"user{recent_index}"},
            fingerprint=evidence_content_fingerprint(recent_payload),
        )
        assert found is not None
        assert found.id == f"evi_{recent_index:03d}"
        assert len(calls) == first_calls
    finally:
        manager.close()


def test_claim_verification_reuses_verified_evidence_text_and_detects_tamper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        evidence_text = json.dumps(
            {
                "username": "@demo",
                "display_name": "Demo Person",
                "platform": "GitHub",
                "bio": "Synthetic profile matches @demo",
            }
        )
        original_bytes = evidence_text.encode("utf-8")
        digest, size, ref = store.blobs.put(original_bytes)
        record = EvidenceRecord(
            id="evi_claim_cache",
            case_id=case.id,
            source_url="https://example.test/demo",
            retrieved_at=datetime(2026, 12, 20, 12, 0, tzinfo=UTC),
            content_type="application/json",
            sha256=digest,
            size_bytes=size,
            blob_ref=ref,
            tool_call_id="call_claim_cache",
            parser_version="fixture.profile@1",
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json")},
        )
        calls: list[str] = []
        bytes_read = 0
        original_get = store.blobs.get

        def counting_get(blob_ref: str) -> bytes:
            nonlocal bytes_read
            calls.append(blob_ref)
            data = original_get(blob_ref)
            bytes_read += len(data)
            return data

        monkeypatch.setattr(store.blobs, "get", counting_get)
        claim = "Username @demo matches synthetic profile Demo Person on GitHub."
        engine = RunEngine(store, DemoProvider(), MCPGateway([]))
        first = engine._verify_claim_semantics(claim, [record.id])
        second = engine._verify_claim_semantics(claim, [record.id])
        assert first is not None and first.supported is True
        assert second is not None and second.supported is True
        assert len(calls) == 1
        assert bytes_read == len(original_bytes)

        second_engine = RunEngine(store, DemoProvider(), MCPGateway([]))
        third = second_engine._verify_claim_semantics(claim, [record.id])
        assert third is not None and third.supported is True
        assert len(calls) == 1

        blob_path = store.blobs.path(ref)
        blob_path.write_bytes(b"tampered evidence payload with a different length")
        tampered = second_engine._verify_claim_semantics(claim, [record.id])
        assert tampered is not None
        assert tampered.supported is False
        assert "no readable evidence text" in tampered.reason
        assert len(calls) == 2

        blob_path.write_bytes(original_bytes)
        restored = second_engine._verify_claim_semantics(claim, [record.id])
        assert restored is not None and restored.supported is True
        assert len(calls) == 3
    finally:
        manager.close()


def test_compact_runs_skip_checkpoint_parse_dump_and_projection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        huge_checkpoint = {
            "observations": [{"result_text": "X" * 200_000}],
            "padding": "Y" * 50_000,
        }
        run = RunRecord(
            id="run_large_checkpoint",
            case_id=case.id,
            playbook="person_username",
            status=RunStatus.COMPLETED,
            checkpoint=huge_checkpoint,
        )
        store.save_run(run)

        validated_inputs: list[str] = []
        original_validate = RunRecord.model_validate_json

        def recording_validate(raw: Any, *args: Any, **kwargs: Any) -> RunRecord:
            validated_inputs.append(str(raw))
            return original_validate(raw, *args, **kwargs)

        monkeypatch.setattr(RunRecord, "model_validate_json", recording_validate)
        compact_runs = store.list_runs(include_checkpoint=False)
        assert [item.id for item in compact_runs] == [run.id]
        assert compact_runs[0].checkpoint == {}
        assert validated_inputs
        assert all('"checkpoint"' not in raw for raw in validated_inputs)

        validated_inputs.clear()
        full_runs = store.list_runs()
        assert full_runs[0].checkpoint == huge_checkpoint
        assert validated_inputs
        assert all('"checkpoint"' in raw for raw in validated_inputs)

        dump_kwargs: list[dict[str, Any]] = []
        original_dump = RunRecord.model_dump

        def recording_dump(self: RunRecord, *args: Any, **kwargs: Any) -> dict[str, Any]:
            dump_kwargs.append(dict(kwargs))
            return original_dump(self, *args, **kwargs)

        monkeypatch.setattr(RunRecord, "model_dump", recording_dump)
        compact_payload = ScoutService.serialize_run(full_runs[0], include_checkpoint=False)
        assert "checkpoint" not in compact_payload
        assert dump_kwargs[-1].get("exclude") == {"checkpoint"}
        full_payload = ScoutService.serialize_run(full_runs[0])
        assert full_payload["checkpoint"] == huge_checkpoint
        assert {
            key: value for key, value in full_payload.items() if key != "checkpoint"
        } == compact_payload
        assert len(json.dumps(compact_payload).encode("utf-8")) < 5_000
        assert len(json.dumps(full_payload).encode("utf-8")) > 250_000
    finally:
        manager.close()


def test_service_list_runs_page_compact_uses_store_projection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = ScoutService(
        data_dir=tmp_path / "compact-runs-service",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Compact runs page",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        huge_checkpoint = {"observations": [{"result_text": "Z" * 100_000}]}
        store.save_run(
            RunRecord(
                id="run_page_compact",
                case_id=case.id,
                playbook="person_username",
                status=RunStatus.COMPLETED,
                checkpoint=huge_checkpoint,
            )
        )
        include_flags: list[bool] = []
        original_list_runs = store.list_runs

        def recording_list_runs(*, include_checkpoint: bool = True) -> list[RunRecord]:
            include_flags.append(include_checkpoint)
            return original_list_runs(include_checkpoint=include_checkpoint)

        monkeypatch.setattr(store, "list_runs", recording_list_runs)
        page = service.list_runs_page(case.id, limit=10, include_checkpoint=False)
        assert include_flags == [False]
        assert len(page["items"]) == 1
        assert "checkpoint" not in page["items"][0]
        assert page["items"][0]["id"] == "run_page_compact"
        full_page = service.list_runs_page(case.id, limit=10, include_checkpoint=True)
        assert include_flags[-1] is True
        assert full_page["items"][0]["checkpoint"] == huge_checkpoint
    finally:
        service.close()
