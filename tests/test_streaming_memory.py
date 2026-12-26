from __future__ import annotations

import asyncio
import hashlib
import io
import stat
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, cast
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request

import scout.api.security_middleware as middleware_module
from scout.api.app import _spool_limited_body, create_app
from scout.api.security_middleware import SecurityGuardMiddleware
from scout.domain.attachment import AttachmentRecord
from scout.domain.base import Actor
from scout.domain.events import EventType
from scout.domain.evidence import EvidenceRecord
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.store.blob_store import BlobStore
from scout.store.case_store import CaseStore, StoreManager

HEADERS = {"X-Scout-Token": "test-token"}


@contextmanager
def _service_client(tmp_path: Path) -> Iterator[tuple[ScoutService, TestClient]]:
    service = ScoutService(
        data_dir=tmp_path / f"streaming-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield service, client
    finally:
        client.close()
        service.close()


def _create_case(manager: StoreManager) -> Any:
    return manager.create_case(
        title="Streaming case",
        question="Question",
        selector="@demo",
        scope="Scope",
        authorization="Auth",
    )


def _add_evidence(
    store: CaseStore,
    case_id: str,
    evidence_id: str,
    payload: bytes,
    *,
    source_url: str = "https://example.test/report",
    content_type: str = "text/plain",
) -> EvidenceRecord:
    digest, size, ref = store.blobs.put(payload)
    record = EvidenceRecord(
        id=evidence_id,
        case_id=case_id,
        source_url=source_url,
        retrieved_at=datetime.now(UTC),
        content_type=content_type,
        sha256=digest,
        size_bytes=size,
        blob_ref=ref,
        tool_call_id=f"call_{evidence_id}",
        parser_version="test@0.1.0",
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json")},
    )
    return record


def _rewrite_zip(data: bytes, replacements: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(data), "r") as source,
        zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as target,
    ):
        for info in source.infolist():
            replacement = replacements.get(info.filename)
            target.writestr(
                info.filename,
                replacement if replacement is not None else source.read(info.filename),
            )
    return output.getvalue()


class _ChunkedReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self.offset = 0
        self.read_sizes: list[int] = []

    def read(self, size: int = -1) -> bytes:
        self.read_sizes.append(size)
        if self.offset >= len(self._data):
            return b""
        if size < 0:
            chunk = self._data[self.offset :]
            self.offset = len(self._data)
            return chunk
        chunk = self._data[self.offset : self.offset + size]
        self.offset += len(chunk)
        return chunk


def test_middleware_spools_large_body_replays_in_chunks_and_cleans_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spool_dir = tmp_path / "spool"
    spool_dir.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(spool_dir))
    monkeypatch.setattr(middleware_module, "BODY_SPOOL_THRESHOLD", 1024)
    monkeypatch.setattr(middleware_module, "BODY_SPOOL_REPLAY_CHUNK_SIZE", 512)
    payload = bytes(range(256)) * 40
    seen_scope: dict[str, Any] = {}
    replay_chunks: list[bytes] = []
    spool_existed_during_app = False

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal spool_existed_during_app
        seen_scope.update(scope)
        spool = scope.get(middleware_module.BODY_SPOOL_SCOPE_KEY)
        assert isinstance(spool, middleware_module.SpooledRequestBody)
        spool_existed_during_app = spool.path.exists()
        while True:
            message = await receive()
            if message["type"] != "http.request":
                break
            body = message.get("body", b"")
            if body:
                replay_chunks.append(body)
            if not message.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    source_chunks = [payload[index : index + 777] for index in range(0, len(payload), 777)]
    chunk_index = 0

    async def receive() -> dict[str, Any]:
        nonlocal chunk_index
        chunk = source_chunks[chunk_index]
        chunk_index += 1
        return {
            "type": "http.request",
            "body": chunk,
            "more_body": chunk_index < len(source_chunks),
        }

    messages: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/cases/import",
        "headers": [
            (b"host", b"localhost"),
            (b"content-length", str(len(payload)).encode("ascii")),
        ],
    }
    asyncio.run(SecurityGuardMiddleware(app)(scope, receive, send))
    assert messages[0]["status"] == 200
    assert spool_existed_during_app is True
    assert b"".join(replay_chunks) == payload
    assert len(replay_chunks) > 1
    spool = seen_scope[middleware_module.BODY_SPOOL_SCOPE_KEY]
    assert spool.size == len(payload)
    assert not spool.path.exists()
    assert list(spool_dir.iterdir()) == []


def test_middleware_oversized_chunked_body_cleans_spool_and_returns_413(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spool_dir = tmp_path / "spool"
    spool_dir.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(spool_dir))
    monkeypatch.setattr(middleware_module, "BODY_SPOOL_THRESHOLD", 8)
    monkeypatch.setattr(middleware_module, "BUNDLE_BODY_LIMIT", 32)
    called = False

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal called
        called = True

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"x" * 20, "more_body": True}

    messages: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/cases/import",
        "headers": [(b"host", b"localhost")],
    }
    asyncio.run(SecurityGuardMiddleware(app)(scope, receive, send))
    assert messages[0]["status"] == 413
    assert called is False
    assert list(spool_dir.iterdir()) == []


def test_spool_limited_body_reuses_middleware_spool_without_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    body_path = tmp_path / "spool-body.bin"
    body_path.write_bytes(b"abc" * 100)
    size = body_path.stat().st_size

    def fail_mkstemp(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("middleware spool should be reused without a second temp file")

    monkeypatch.setattr(tempfile, "mkstemp", fail_mkstemp)

    async def receive() -> dict[str, Any]:
        raise AssertionError("request stream should not be replayed for a reused spool file")

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/cases/import",
        "headers": [(b"content-length", str(size).encode("ascii"))],
        middleware_module.BODY_SPOOL_SCOPE_KEY: middleware_module.SpooledRequestBody(
            path=body_path, size=size
        ),
    }
    request = Request(scope, receive)
    path, returned_size, owned = asyncio.run(_spool_limited_body(request, 1000))
    assert path == body_path
    assert returned_size == size
    assert owned is False

    oversized_scope = {
        **scope,
        "headers": [(b"content-length", str(size).encode("ascii"))],
    }
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(_spool_limited_body(Request(oversized_scope, receive), 10))
    assert exc_info.value.status_code == 413


def test_blob_store_put_stream_chunks_validates_and_cleans_temp(tmp_path: Path) -> None:
    store = BlobStore(tmp_path)
    payload = bytes(range(251)) * 37
    reader = _ChunkedReader(payload)
    digest, size, ref = store.put_stream(cast(BinaryIO, reader), chunk_size=17)
    assert digest == hashlib.sha256(payload).hexdigest()
    assert size == len(payload)
    assert ref == f"sha256/{digest}"
    assert store.get(ref) == payload
    assert set(reader.read_sizes) == {17}
    assert len(reader.read_sizes) > 10
    assert stat.S_IMODE(store.path(ref).stat().st_mode) == 0o600

    with pytest.raises(ValueError, match="maximum size"):
        store.put_stream(io.BytesIO(b"12345"), max_bytes=4)
    with pytest.raises(ValueError, match="digest mismatch"):
        store.put_stream(io.BytesIO(b"data"), expected_sha256="0" * 64)
    with pytest.raises(ValueError, match="size mismatch"):
        store.put_stream(io.BytesIO(b"data"), expected_size=3)
    files = [path for path in store.blobs_dir.rglob("*") if path.is_file()]
    assert files == [store.path(ref)]

    verified = store.verified_path(ref)
    assert verified == store.path(ref)
    verified.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="integrity"):
        store.verified_path(ref)
    verified.write_bytes(payload)
    assert store.verified_path(ref) == verified


def test_export_streams_to_private_temp_file_round_trips_and_redacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCOUT_REDACTION_PRESETS", "pii_email")
    monkeypatch.delenv("SCOUT_REDACTION_PATTERNS", raising=False)
    source = StoreManager(tmp_path / "source")
    case = _create_case(source)
    store = source.get_store(case.id)
    payload = b"raw evidence analyst@example.test" * 100
    record = _add_evidence(
        store,
        case.id,
        "evi_export_stream",
        payload,
        source_url="https://example.test/?email=analyst@example.test",
    )

    output = tmp_path / "bundle.zip"
    store.export_bundle_to_file(output)
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    with zipfile.ZipFile(output) as archive:
        names = set(archive.namelist())
        assert {"case.json", "events.jsonl", "evidence.json"}.issubset(names)
        blob_name = f"blobs/sha256/{record.sha256[:2]}/{record.sha256}"
        assert archive.read(blob_name) == payload

    target = StoreManager(tmp_path / "target")
    imported = target.import_case(output)
    imported_store = target.get_store(imported.id)
    assert imported_store.blobs.get(record.blob_ref) == payload
    assert imported_store.verify_event_chain() is True

    redacted_output = tmp_path / "redacted.zip"
    store.export_bundle_to_file(redacted_output, redact_evidence=True)
    assert stat.S_IMODE(redacted_output.stat().st_mode) == 0o600
    with zipfile.ZipFile(redacted_output) as archive:
        names = set(archive.namelist())
        assert "REDACTION_NOTICE.txt" in names
        assert not any(name.startswith("blobs/") for name in names)
        assert b"analyst@example.test" not in archive.read("evidence.json")
    redacted_target = StoreManager(tmp_path / "redacted-target")
    redacted_imported = redacted_target.import_case(redacted_output)
    assert redacted_target.get_store(redacted_imported.id).verify_event_chain() is True


def test_import_streams_lines_and_blobs_and_cleans_up_after_partial_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = StoreManager(tmp_path / "source")
    case = _create_case(source)
    store = source.get_store(case.id)
    data_one = b"first blob payload" * 50
    data_two = b"second blob payload" * 50
    _add_evidence(store, case.id, "evi_one", data_one)
    _add_evidence(store, case.id, "evi_two", data_two)
    bundle = source.export_case(case.id)
    bundle_path = tmp_path / "stream-bundle.zip"
    bundle_path.write_bytes(bundle)

    original_read_member = StoreManager._read_import_member

    def guarded_read_member(archive: zipfile.ZipFile, name: str) -> bytes:
        if name == "events.jsonl":
            raise AssertionError("events.jsonl must be parsed line-by-line")
        return original_read_member(archive, name)

    def fail_put(self: BlobStore, data: bytes) -> tuple[str, int, str]:
        raise AssertionError("blob import must use put_stream rather than buffering bytes")

    monkeypatch.setattr(StoreManager, "_read_import_member", staticmethod(guarded_read_member))
    monkeypatch.setattr(BlobStore, "put", fail_put)
    target = StoreManager(tmp_path / "target")
    imported = target.import_case(bundle_path)
    imported_store = target.get_store(imported.id)
    assert imported_store.verify_event_chain() is True
    assert len(imported_store.list_evidence()) == 2
    monkeypatch.undo()

    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        blob_names = sorted(name for name in archive.namelist() if name.startswith("blobs/"))
    assert len(blob_names) == 2
    bad_bundle = _rewrite_zip(bundle, {blob_names[1]: b"tampered blob"})
    bad_path = tmp_path / "bad-bundle.zip"
    bad_path.write_bytes(bad_bundle)
    failing_target = StoreManager(tmp_path / "failing-target")
    with pytest.raises(ValueError, match="digest mismatch"):
        failing_target.import_case(bad_path)
    assert not (failing_target.cases_dir / case.id).exists()
    assert not any(path.name.endswith(".tmp") for path in failing_target.cases_dir.rglob("*"))


def test_large_api_uploads_and_imports_stream_and_clean_temp_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spool_dir = tmp_path / "spool"
    spool_dir.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(spool_dir))
    monkeypatch.setattr(middleware_module, "BODY_SPOOL_THRESHOLD", 1024)
    data = bytes((index * 37 + 11) % 256 for index in range(100_000))
    with _service_client(tmp_path) as (_source_service, source_client):
        created = source_client.post(
            "/api/cases",
            headers=HEADERS,
            json={
                "title": "Large upload",
                "question": "q",
                "selector": "@demo",
                "scope": "s",
                "authorization": "a",
            },
        )
        assert created.status_code == 200
        case_id = created.json()["id"]
        upload = source_client.post(
            f"/api/cases/{case_id}/attachments",
            headers=HEADERS,
            params={"filename": "large.bin"},
            content=data,
        )
        assert upload.status_code == 200, upload.text
        record = upload.json()
        assert record["size_bytes"] == len(data)
        assert record["sha256"] == hashlib.sha256(data).hexdigest()
        raw = source_client.get(
            f"/api/cases/{case_id}/attachments/{record['id']}/raw", headers=HEADERS
        )
        assert raw.status_code == 200
        assert raw.content == data
        assert not [path for path in spool_dir.iterdir() if path.name.startswith("scout-body-")]
        exported = source_client.get(f"/api/cases/{case_id}/export", headers=HEADERS)
        assert exported.status_code == 200
        bundle = exported.content

    with _service_client(tmp_path / "import-target") as (_target_service, target_client):
        imported = target_client.post("/api/cases/import", headers=HEADERS, content=bundle)
        assert imported.status_code == 200, imported.text
        imported_case_id = imported.json()["id"]
        raw = target_client.get(
            f"/api/cases/{imported_case_id}/attachments/{record['id']}/raw", headers=HEADERS
        )
        assert raw.status_code == 200
        assert raw.content == data
        invalid = target_client.post(
            "/api/cases/import", headers=HEADERS, content=b"not-a-zip" * 1000
        )
        assert invalid.status_code == 400
        assert not [path for path in spool_dir.iterdir() if path.name.startswith("scout-body-")]
        assert not [path for path in spool_dir.iterdir() if path.name.startswith("scout-upload-")]


def test_export_endpoint_cleans_temp_file_and_preserves_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    export_root = tmp_path / "exports"
    export_root.mkdir()
    original_mkdtemp = tempfile.mkdtemp
    created_dirs: list[Path] = []

    def recording_mkdtemp(*args: Any, **kwargs: Any) -> str:
        kwargs["dir"] = str(export_root)
        path = Path(original_mkdtemp(*args, **kwargs))
        created_dirs.append(path)
        return str(path)

    monkeypatch.setattr(tempfile, "mkdtemp", recording_mkdtemp)
    with _service_client(tmp_path) as (service, client):
        created = client.post(
            "/api/cases",
            headers=HEADERS,
            json={
                "title": "Export temp cleanup",
                "question": "q",
                "selector": "@demo",
                "scope": "s",
                "authorization": "a",
            },
        )
        case_id = created.json()["id"]
        response = client.get(f"/api/cases/{case_id}/export", headers=HEADERS)
        assert response.status_code == 200
        assert response.headers["content-type"] == "application/zip"
        assert (
            response.headers["content-disposition"]
            == f'attachment; filename="{case_id}-scout-bundle.zip"'
        )
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            assert "case.json" in archive.namelist()
        assert created_dirs
        assert all(not path.exists() for path in created_dirs)
        assert list(export_root.iterdir()) == []
        assert service.manager.case_dir(case_id).exists()


def test_raw_blob_responses_preserve_headers_and_detect_corruption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _service_client(tmp_path) as (service, client):
        created = client.post(
            "/api/cases",
            headers=HEADERS,
            json={
                "title": "Raw blobs",
                "question": "q",
                "selector": "@demo",
                "scope": "s",
                "authorization": "a",
            },
        )
        case_id = created.json()["id"]
        store = service.manager.get_store(case_id)
        payload = b"<html><script>alert(1)</script></html>"
        _add_evidence(store, case_id, "evi_raw_mem", payload, content_type="text/html")
        attachment = service.add_attachment(case_id, "../page.html", payload, source="test")

        def fail_get(self: BlobStore, blob_ref: str) -> bytes:
            raise AssertionError("raw responses must verify and stream without BlobStore.get")

        monkeypatch.setattr(BlobStore, "get", fail_get)

        evidence_raw = client.get(f"/api/cases/{case_id}/evidence/evi_raw_mem/raw", headers=HEADERS)
        assert evidence_raw.status_code == 200
        assert evidence_raw.content == payload
        assert evidence_raw.headers["content-type"] == "application/octet-stream"
        assert (
            evidence_raw.headers["content-disposition"]
            == 'attachment; filename="evidence-evi_raw_mem.bin"'
        )
        assert evidence_raw.headers["x-content-type-options"] == "nosniff"
        assert evidence_raw.headers["content-security-policy"] == "default-src 'none'; sandbox"
        assert evidence_raw.headers["cache-control"] == "no-store"

        attachment_raw = client.get(
            f"/api/cases/{case_id}/attachments/{attachment.id}/raw", headers=HEADERS
        )
        assert attachment_raw.status_code == 200
        assert attachment_raw.content == payload
        assert attachment_raw.headers["content-type"] == "application/octet-stream"
        assert attachment_raw.headers["content-disposition"] == 'attachment; filename="page.html"'
        assert attachment_raw.headers["x-content-type-options"] == "nosniff"
        assert attachment_raw.headers["content-security-policy"] == "sandbox"
        assert attachment_raw.headers["cache-control"] == "no-store"

        store.blobs.path(attachment.blob_ref).write_bytes(b"X" * len(payload))
        corrupted_attachment = client.get(
            f"/api/cases/{case_id}/attachments/{attachment.id}/raw", headers=HEADERS
        )
        assert corrupted_attachment.status_code == 400
        assert "integrity" in corrupted_attachment.json()["detail"]

        evidence_record = store.get_evidence("evi_raw_mem")
        assert evidence_record is not None
        store.blobs.path(evidence_record.blob_ref).write_bytes(b"Y" * len(payload))
        corrupted_evidence = client.get(
            f"/api/cases/{case_id}/evidence/evi_raw_mem/raw", headers=HEADERS
        )
        assert corrupted_evidence.status_code == 400
        assert "integrity" in corrupted_evidence.json()["detail"]

        missing_evidence = client.get(
            f"/api/cases/{case_id}/evidence/evi_missing/raw", headers=HEADERS
        )
        assert missing_evidence.status_code == 404
        missing_attachment = client.get(
            f"/api/cases/{case_id}/attachments/att_missing/raw", headers=HEADERS
        )
        assert missing_attachment.status_code == 404


def test_attachment_record_accepts_path_and_preserves_metadata(tmp_path: Path) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"attach-path-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Path attachment",
            question="q",
            selector="@demo",
            scope="s",
            authorization="a",
        )
        record = service.add_attachment(case.id, "notes.txt", b"hello https://example.com")
        assert isinstance(record, AttachmentRecord)
        assert record.filename == "notes.txt"
        assert record.content_type == "text/plain"
        source_path = tmp_path / "payload.pdf"
        source_path.write_bytes(b"%PDF-1.4\nbody")
        uploaded = service.add_attachment(case.id, "doc.pdf", source_path)
        assert uploaded.content_type == "application/pdf"
        assert uploaded.size_bytes == source_path.stat().st_size
        assert service.get_attachment_raw(case.id, uploaded.id)[0] == source_path.read_bytes()
    finally:
        service.close()
