from __future__ import annotations

import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from scout.domain.base import Actor
from scout.domain.case import CaseRecord
from scout.domain.events import EventType
from scout.domain.evidence import EvidenceRecord
from scout.domain.research_map import EvidenceNode
from scout.store.case_store import StoreManager


def _new_manager(tmp_path: Path) -> StoreManager:
    return StoreManager(tmp_path)


def _create_case(manager: StoreManager) -> CaseRecord:
    return manager.create_case(
        title="Test case",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )


def test_create_case_writes_initial_question_and_event_chain(tmp_path: Path) -> None:
    manager = _new_manager(tmp_path)
    case = _create_case(manager)
    store = manager.get_store(case.id)
    events = store.list_events()
    assert [event.seq for event in events] == [1, 2]
    assert events[0].type is EventType.CASE_CREATED
    assert events[1].type is EventType.NODE_ADDED
    research_map = store.get_map(case.id)
    assert len(research_map.nodes) == 1
    assert research_map.nodes[0].kind == "question"
    assert store.verify_event_chain() is True
    assert manager.list_cases()[0].id == case.id


def test_append_event_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    manager = _new_manager(tmp_path)
    case = _create_case(manager)
    store = manager.get_store(case.id)
    event = store.append_event(
        EventType.RUN_STARTED,
        Actor.SYSTEM,
        {"mode": "restricted"},
        run_id="run_1",
        timestamp=datetime(2026, 12, 19, 12, 0, tzinfo=UTC),
    )
    assert event.seq == 3
    assert event.event_hash is not None
    assert store.verify_event_chain() is True

    events = store.list_events(after_seq=2)
    assert len(events) == 1
    assert events[0].id == event.id
    assert store.list_events(run_id="run_1")[0].id == event.id

    # Tampering with the DB breaks chain verification.
    conn = store._connect()
    try:
        conn.execute("UPDATE events SET payload_json = '{}' WHERE seq = 3")
        conn.commit()
    finally:
        conn.close()
    assert store.verify_event_chain() is False


def test_evidence_stored_projects_into_evidence_table_and_map(tmp_path: Path) -> None:
    manager = _new_manager(tmp_path)
    case = _create_case(manager)
    store = manager.get_store(case.id)
    raw = b'{"matches": []}'
    digest, size, ref = store.blobs.put(raw)
    record = EvidenceRecord(
        id="evi_1",
        case_id=case.id,
        run_id="run_1",
        source_url="mcp://fixture/search_username",
        retrieved_at=datetime.now(UTC),
        content_type="application/json",
        sha256=digest,
        size_bytes=size,
        blob_ref=ref,
        tool_call_id="call_1",
        tool_inputs={"username": "demo"},
        parser_version="fixture.search_username@0.1.0",
    )
    node = EvidenceNode(
        id="evi_1",
        evidence_id="evi_1",
        case_id=case.id,
        created_by=Actor.AGENT,
        kind="evidence",
        summary="fixture output",
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json")},
        run_id="run_1",
    )
    store.append_event(
        EventType.NODE_ADDED,
        Actor.AGENT,
        {"node": node.model_dump(mode="json")},
        run_id="run_1",
    )
    assert store.get_evidence("evi_1") == record
    assert len(store.list_evidence()) == 1
    research_map = store.get_map(case.id)
    assert any(n.kind == "evidence" and n.id == "evi_1" for n in research_map.nodes)
    assert store.blobs.get(ref) == raw


def test_case_export_import_round_trip(tmp_path: Path) -> None:
    manager = _new_manager(tmp_path / "source")
    case = _create_case(manager)
    store = manager.get_store(case.id)
    raw = b"raw evidence bytes"
    digest, size, ref = store.blobs.put(raw)
    record = EvidenceRecord(
        id="evi_export",
        case_id=case.id,
        source_url="mcp://fixture/test",
        retrieved_at=datetime.now(UTC),
        content_type="text/plain",
        sha256=digest,
        size_bytes=size,
        blob_ref=ref,
        tool_call_id="call_export",
        parser_version="test@0.1.0",
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json")},
    )
    bundle = manager.export_case(case.id)

    target = _new_manager(tmp_path / "target")
    imported = target.import_case(bundle)
    assert imported.id == case.id
    imported_store = target.get_store(imported.id)
    assert imported_store.verify_event_chain() is True
    assert imported_store.get_evidence("evi_export") == record
    assert imported_store.blobs.get(ref) == raw
    assert len(imported_store.list_events()) == len(store.list_events())

    with pytest.raises(ValueError, match="already exists"):
        target.import_case(bundle)


def test_invalid_case_id_rejected(tmp_path: Path) -> None:
    manager = _new_manager(tmp_path)
    with pytest.raises(ValueError):
        manager.get_store("../escape")
    with pytest.raises(KeyError):
        manager.get_store("case_missing")


def test_blocking_event_subscriber_does_not_block_store_reads(tmp_path: Path) -> None:
    manager = _new_manager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)
        callback_entered = threading.Event()
        callback_release = threading.Event()
        versions: list[int] = []
        base_version = store.event_version()

        def blocking_subscriber(version: int) -> None:
            versions.append(version)
            callback_entered.set()
            assert callback_release.wait(3.0)

        unsubscribe = store.subscribe_events(blocking_subscriber)
        append_errors: list[BaseException] = []

        def first_append() -> None:
            try:
                store.append_event(
                    EventType.USER_MESSAGE,
                    Actor.ANALYST,
                    {"content": "first"},
                )
            except BaseException as exc:
                append_errors.append(exc)

        def second_append() -> None:
            try:
                store.append_event(
                    EventType.USER_MESSAGE,
                    Actor.ANALYST,
                    {"content": "second"},
                )
            except BaseException as exc:
                append_errors.append(exc)

        first_thread = threading.Thread(target=first_append, daemon=True)
        first_thread.start()
        assert callback_entered.wait(3.0)
        second_thread = threading.Thread(target=second_append, daemon=True)
        second_thread.start()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if len(store.list_events()) >= 4:
                break
            time.sleep(0.01)
        assert len(store.list_events()) >= 4

        started = time.monotonic()
        assert store.get_case().id == case.id
        assert store.get_map(case.id).nodes
        assert store.list_evidence() == []
        assert time.monotonic() - started < 1.0

        callback_release.set()
        first_thread.join(timeout=3.0)
        second_thread.join(timeout=3.0)
        assert not first_thread.is_alive()
        assert not second_thread.is_alive()
        unsubscribe()
        assert not append_errors
        assert versions == [base_version + 1, base_version + 2]
        assert store.event_version() == base_version + 2
    finally:
        manager.close()
