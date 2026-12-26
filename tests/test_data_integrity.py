from __future__ import annotations

import io
import json
import os
import sqlite3
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from scout.domain.attachment import AttachmentRecord
from scout.domain.base import Actor
from scout.domain.case import CaseRecord
from scout.domain.events import EventType
from scout.domain.policy import AutonomyMode
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.store.case_store import CaseStore, StoreManager


def _create_case(manager: StoreManager, *, retention_ttl_days: int | None = None) -> CaseRecord:
    return manager.create_case(
        title="Integrity case",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
        retention_ttl_days=retention_ttl_days,
    )


def _service(tmp_path: Path) -> ScoutService:
    return ScoutService(
        data_dir=tmp_path / "data",
        provider=DemoProvider(),
        token="test-token",
    )


def _rewrite_zip(
    data: bytes,
    replacements: dict[str, bytes | None],
) -> bytes:
    output = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(data), "r") as source,
        zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as target,
    ):
        for info in source.infolist():
            if info.filename in replacements:
                replacement = replacements[info.filename]
                if replacement is not None:
                    target.writestr(info.filename, replacement)
                continue
            target.writestr(info.filename, source.read(info.filename))
    return output.getvalue()


def _attachment_fixture(
    tmp_path: Path,
) -> tuple[StoreManager, CaseRecord, CaseStore, AttachmentRecord, bytes]:
    source = StoreManager(tmp_path / "source")
    case = _create_case(source)
    store = source.get_store(case.id)
    data = b"attachment raw bytes that must survive export/import"
    digest, size, blob_ref = store.blobs.put(data)
    record = AttachmentRecord(
        id="att_roundtrip",
        case_id=case.id,
        filename="notes.txt",
        content_type="text/plain",
        size_bytes=size,
        sha256=digest,
        blob_ref=blob_ref,
        source="fixture",
    )
    store.save_attachment(record)
    store.append_event(
        EventType.ATTACHMENT_STORED,
        Actor.ANALYST,
        {"attachment": record.model_dump(mode="json"), "operator": "analyst"},
    )
    return source, case, store, record, data


def test_attachment_export_import_round_trip_preserves_metadata_and_blob(
    tmp_path: Path,
) -> None:
    source, case, _store, record, data = _attachment_fixture(tmp_path)
    bundle = source.export_case(case.id)
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        assert "attachments.json" in archive.namelist()
        exported = json.loads(archive.read("attachments.json").decode("utf-8"))
        assert [item["id"] for item in exported] == [record.id]
        assert exported[0]["blob_ref"] == record.blob_ref

    target = StoreManager(tmp_path / "target")
    imported = target.import_case(bundle)
    imported_store = target.get_store(imported.id)
    assert imported_store.list_attachments() == [record]
    assert imported_store.get_attachment(record.id) == record
    assert imported_store.blobs.get(record.blob_ref) == data
    assert imported_store.verify_event_chain() is True


def test_legacy_bundle_without_attachments_json_reconstructs_from_events(
    tmp_path: Path,
) -> None:
    source, case, _store, record, data = _attachment_fixture(tmp_path)
    bundle = source.export_case(case.id)
    legacy = _rewrite_zip(bundle, {"attachments.json": None})

    target = StoreManager(tmp_path / "legacy-target")
    imported = target.import_case(legacy)
    imported_store = target.get_store(imported.id)
    assert imported_store.get_attachment(record.id) == record
    assert imported_store.blobs.get(record.blob_ref) == data


def test_redacted_export_omits_attachment_blobs_but_keeps_metadata(tmp_path: Path) -> None:
    source, case, _store, record, data = _attachment_fixture(tmp_path)
    redacted = source.export_case(case.id, redact_evidence=True)
    with zipfile.ZipFile(io.BytesIO(redacted)) as archive:
        names = set(archive.namelist())
        assert "REDACTION_NOTICE.txt" in names
        assert "attachments.json" in names
        assert not any(name.startswith("blobs/") for name in names)
        assert data not in archive.read("attachments.json")
        for name in names:
            assert data not in archive.read(name)

    target = StoreManager(tmp_path / "redacted-target")
    imported = target.import_case(redacted)
    imported_store = target.get_store(imported.id)
    assert imported_store.get_attachment(record.id) == record
    assert not imported_store.blobs.exists(record.blob_ref)


def test_tampered_attachment_metadata_is_rejected_on_import(tmp_path: Path) -> None:
    source, case, _store, _record, _data = _attachment_fixture(tmp_path)
    bundle = source.export_case(case.id)
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        original = json.loads(archive.read("attachments.json").decode("utf-8"))

    def tampered(
        name: str,
        mutate: Callable[[dict[str, Any]], None],
        match: str,
    ) -> None:
        items = json.loads(json.dumps(original))
        mutate(items[0])
        payload = _rewrite_zip(
            bundle,
            {"attachments.json": json.dumps(items).encode("utf-8")},
        )
        target = StoreManager(tmp_path / f"tampered-{name}")
        with pytest.raises(ValueError, match=match):
            target.import_case(payload)
        assert not (target.cases_dir / case.id).exists()

    tampered(
        "case",
        lambda item: item.update(case_id="case_other"),
        "case mismatch",
    )
    tampered(
        "blob-ref-format",
        lambda item: item.update(blob_ref="../../etc/passwd"),
        "invalid blob_ref",
    )
    tampered(
        "hash",
        lambda item: item.update(sha256="0" * 64),
        "does not match sha256",
    )
    tampered(
        "event-mismatch",
        lambda item: item.update(filename="tampered.txt"),
        "does not match event log",
    )

    items = json.loads(json.dumps(original))
    items[0]["size_bytes"] = int(items[0]["size_bytes"]) + 1
    size_payload = _rewrite_zip(
        bundle,
        {"attachments.json": json.dumps(items).encode("utf-8")},
    )
    target = StoreManager(tmp_path / "tampered-size")
    with pytest.raises(ValueError, match=r"size|metadata"):
        target.import_case(size_payload)
    assert not (target.cases_dir / case.id).exists()


def test_prune_keeps_blobs_referenced_by_attachments(tmp_path: Path) -> None:
    service = _service(tmp_path)
    try:
        case = _create_case(service.manager, retention_ttl_days=1)
        service.start_run(
            case.id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        store = service.manager.get_store(case.id)
        evidence = store.list_evidence()
        assert evidence
        shared_source = evidence[0]
        shared_raw = store.blobs.get(shared_source.blob_ref)
        shared_attachment = service.add_attachment(
            case.id,
            "shared.txt",
            shared_raw,
            source="fixture",
        )
        assert shared_attachment.blob_ref == shared_source.blob_ref
        only_data = b"attachment-only bytes that evidence does not reference"
        only_attachment = service.add_attachment(
            case.id,
            "only.txt",
            only_data,
            source="fixture",
        )

        future = datetime.now(UTC) + timedelta(days=2)
        result = service.prune_expired(case_id=case.id, now=future, dry_run=False)
        assert result["pruned"] == len(evidence)
        assert store.list_evidence() == []
        assert store.blobs.exists(shared_attachment.blob_ref)
        assert service.get_attachment_raw(case.id, shared_attachment.id)[0] == shared_raw
        assert store.blobs.exists(only_attachment.blob_ref)
        assert service.get_attachment_raw(case.id, only_attachment.id)[0] == only_data
    finally:
        service.close()


def test_list_cases_skips_corrupt_case_and_surfaces_error(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path / "data")
    good = _create_case(manager)
    corrupt_dir = manager.cases_dir / "case_corrupt"
    corrupt_dir.mkdir()
    (corrupt_dir / "case.sqlite").write_bytes(b"this is not a sqlite database")

    cases, errors = manager.list_cases_with_errors()
    assert [case.id for case in cases] == [good.id]
    assert len(errors) == 1
    assert errors[0]["case_id"] == "case_corrupt"
    assert "corrupt" in errors[0]["error"].lower() or "not a database" in errors[0]["error"].lower()

    assert [case.id for case in manager.list_cases()] == [good.id]
    assert manager.last_list_errors == errors
    assert manager.case_count() == 2


def test_list_cases_does_not_run_migrations_but_get_store_does(tmp_path: Path) -> None:
    data_dir = tmp_path / "legacy"
    manager = StoreManager(data_dir)
    case = _create_case(manager)
    db_path = manager.get_store(case.id).db_path
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("DROP TABLE schema_migrations")
        conn.execute("DROP INDEX IF EXISTS idx_events_case_seq")
        conn.execute("DROP INDEX IF EXISTS idx_events_type")
        conn.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
        conn.commit()
    finally:
        conn.close()

    reopened = StoreManager(data_dir)
    assert [item.id for item in reopened.list_cases()] == [case.id]
    conn = sqlite3.connect(db_path)
    try:
        tables = {
            str(row[0])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        version = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0]
    finally:
        conn.close()
    assert "schema_migrations" not in tables
    assert version == "1"

    info = reopened.get_store(case.id).schema_info()
    assert info["current"] == "2"
    assert info["ok"] is True
    assert [item["version"] for item in info["applied"]] == ["1", "2"]


def test_benchmark_result_writes_are_atomic_on_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import scout.benchmarks.live as live_benchmark_module
    import scout.benchmarks.runner as benchmark_module

    service = _service(tmp_path)
    try:
        monkeypatch.setattr(
            benchmark_module,
            "run_benchmark",
            lambda: {"tasks": [], "metrics": {"task_pass_rate": 1.0}},
        )
        monkeypatch.setattr(
            live_benchmark_module,
            "run_live_benchmark",
            lambda **kwargs: {"tasks": [], "metrics": {}},
        )
        old_payload = '{"old": true}\n'
        service.benchmark_results_path.write_text(old_payload, encoding="utf-8")

        def failing_replace(_src: object, _dst: object) -> None:
            raise OSError("simulated atomic replace failure")

        monkeypatch.setattr(os, "replace", failing_replace)
        with pytest.raises(OSError, match="simulated atomic replace failure"):
            service.run_benchmark()
        assert service.benchmark_results_path.read_text(encoding="utf-8") == old_payload
        assert service.latest_benchmark_results() == {"old": True}

        with pytest.raises(OSError, match="simulated atomic replace failure"):
            service.run_live_benchmark()
        assert not service.live_benchmark_results_path.exists()
        assert service.latest_live_benchmark_results() is None
        assert not list(service.data_dir.glob(".benchmark*.tmp"))
    finally:
        service.close()
