"""SQLite/SQLCipher-backed local case store with append-only events and blobs.

When a passphrase is supplied (or ``SCOUT_DB_PASSPHRASE`` is set), the case
database is encrypted at rest through SQLCipher while keeping the standard
``sqlite3`` driver for plaintext stores. Evidence blobs remain content-addressed
plaintext files with 0600 permissions; see :mod:`scout.store.encryption` for
the detailed scope note.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import threading
import zipfile
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import JsonValue, TypeAdapter

from ..domain.attachment import AttachmentRecord
from ..domain.base import Actor, new_id, utc_now
from ..domain.case import CaseRecord
from ..domain.events import EventEnvelope, EventType
from ..domain.evidence import EvidenceRecord
from ..domain.research_map import (
    ResearchEdge,
    ResearchMap,
    ResearchNode,
)
from ..security.files import ensure_private_dir
from .blob_store import BlobStore
from .encryption import (
    decrypt_data_dir,
    encrypt_data_dir,
    is_case_encrypted,
    open_database,
    resolve_passphrase,
)
from .models import ApprovalRecord, ApprovalStatus, RunRecord

__all__ = [
    "CaseStore",
    "StoreManager",
    "decrypt_data_dir",
    "encrypt_data_dir",
    "is_case_encrypted",
    "resolve_passphrase",
]

SCHEMA_VERSION = "2"

_MIGRATIONS: tuple[tuple[str, str], ...] = (
    (
        "1",
        """
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS case_info (
            id TEXT PRIMARY KEY,
            data_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events (
            seq INTEGER PRIMARY KEY,
            id TEXT NOT NULL UNIQUE,
            case_id TEXT NOT NULL,
            run_id TEXT,
            branch_id TEXT,
            type TEXT NOT NULL,
            actor TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            prev_hash TEXT,
            event_hash TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id, seq);
        CREATE TABLE IF NOT EXISTS evidence (
            id TEXT PRIMARY KEY,
            data_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS attachments (
            id TEXT PRIMARY KEY,
            data_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS runs (
            id TEXT PRIMARY KEY,
            data_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY,
            data_json TEXT NOT NULL
        );
        """,
    ),
    (
        "2",
        """
        CREATE INDEX IF NOT EXISTS idx_events_case_seq ON events(case_id, seq);
        CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);
        """,
    ),
)

_NODE_ADAPTER: TypeAdapter[ResearchNode] = TypeAdapter(ResearchNode)
_EDGE_ADAPTER: TypeAdapter[ResearchEdge] = TypeAdapter(ResearchEdge)

_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]+$")
MAX_IMPORT_BUNDLE_BYTES = 64_000_000
MAX_IMPORT_ENTRIES = 10_000
MAX_IMPORT_UNCOMPRESSED_BYTES = 128_000_000
MAX_IMPORT_MEMBER_BYTES = 64_000_000
_IMPORT_BLOB_RE = re.compile(r"^blobs/sha256/([0-9a-f]{2})/([0-9a-f]{64})$")
_BLOB_REF_RE = re.compile(r"^sha256/[0-9a-f]{64}$")


class CaseStore:
    """One case database + content-addressed blob directory."""

    def __init__(
        self,
        case_dir: Path,
        passphrase: str | None = None,
        *,
        migrate: bool = True,
    ) -> None:
        self.case_dir = Path(case_dir)
        self.db_path = self.case_dir / "case.sqlite"
        self.passphrase = resolve_passphrase(passphrase)
        self.encrypted = self.passphrase is not None
        self._lock = threading.RLock()
        self._schema_initialized = False
        if migrate:
            ensure_private_dir(self.case_dir)
            self.blobs = BlobStore(self.case_dir, passphrase=self.passphrase)
            self._ensure_db_file()
            self._init_schema()
            self._secure_db_files()
        else:
            # Read-only/listing construction avoids creating directories,
            # opening a write transaction, or running schema migrations.
            self.blobs = BlobStore(self.case_dir, passphrase=self.passphrase, create=False)

    def ensure_schema(self) -> None:
        """Run pending schema migrations once for stores opened lazily."""

        with self._lock:
            if self._schema_initialized:
                return
            ensure_private_dir(self.case_dir)
            self._ensure_db_file()
            self._init_schema()
            self._schema_initialized = True
            self._secure_db_files()

    def _ensure_db_file(self) -> None:
        if self.db_path.exists():
            return
        try:
            fd = os.open(self.db_path, os.O_CREAT | os.O_WRONLY, 0o600)
        except OSError:
            return
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _secure_db_files(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            candidate = self.case_dir / f"case.sqlite{suffix}"
            try:
                if candidate.exists():
                    candidate.chmod(0o600)
            except OSError:
                pass

    def _connect(self) -> Any:
        conn = open_database(self.db_path, self.passphrase)
        self._secure_db_files()
        return conn

    @staticmethod
    def _version_number(value: object) -> int:
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return 0

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version TEXT PRIMARY KEY,
                        applied_at TEXT NOT NULL
                    );
                    """
                )
                applied_versions = {
                    str(row["version"])
                    for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
                }
                meta_row = conn.execute(
                    "SELECT value FROM meta WHERE key = 'schema_version'"
                ).fetchone()
                meta_version = self._version_number(meta_row["value"]) if meta_row else 0
                applied_max = max(
                    (self._version_number(version) for version in applied_versions),
                    default=0,
                )
                current_version = max(meta_version, applied_max)
                now_iso = utc_now().isoformat()
                for version, _ in _MIGRATIONS:
                    version_number = self._version_number(version)
                    if version_number <= meta_version and version not in applied_versions:
                        conn.execute(
                            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) "
                            "VALUES (?, ?)",
                            (version, now_iso),
                        )
                        applied_versions.add(version)
                for version, script in _MIGRATIONS:
                    if self._version_number(version) <= current_version:
                        continue
                    conn.executescript(script)
                    conn.execute(
                        "INSERT OR IGNORE INTO schema_migrations(version, applied_at) "
                        "VALUES (?, ?)",
                        (version, utc_now().isoformat()),
                    )
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (version,),
                    )
                    current_version = self._version_number(version)
                if not meta_row:
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (SCHEMA_VERSION,),
                    )
                conn.commit()
                self._schema_initialized = True
            finally:
                conn.close()

    def schema_info(self) -> dict[str, Any]:
        """Return migration status for diagnostics and migration tests."""

        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT version, applied_at FROM schema_migrations "
                    "ORDER BY CAST(version AS INTEGER) ASC"
                ).fetchall()
                meta_row = conn.execute(
                    "SELECT value FROM meta WHERE key = 'schema_version'"
                ).fetchone()
            finally:
                conn.close()
        applied = [
            {"version": str(row["version"]), "applied_at": str(row["applied_at"])} for row in rows
        ]
        current = str(meta_row["value"]) if meta_row is not None else "0"
        return {
            "current": current,
            "expected": SCHEMA_VERSION,
            "ok": current == SCHEMA_VERSION,
            "applied": applied,
        }

    # ------------------------------------------------------------------ case

    def save_case(self, case: CaseRecord) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO case_info(id, data_json) VALUES (?, ?)",
                    (case.id, case.model_dump_json()),
                )
                conn.commit()
            finally:
                conn.close()

    def get_case(self) -> CaseRecord:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT data_json FROM case_info LIMIT 1").fetchone()
            finally:
                conn.close()
        if row is None:
            raise LookupError("case metadata not found")
        return CaseRecord.model_validate_json(row["data_json"])

    # ----------------------------------------------------------------- events

    @staticmethod
    def _event_hash(envelope: EventEnvelope) -> str:
        payload = {
            "case_id": envelope.case_id,
            "run_id": envelope.run_id,
            "branch_id": envelope.branch_id,
            "seq": envelope.seq,
            "type": envelope.type.value,
            "actor": envelope.actor.value,
            "timestamp": envelope.timestamp.isoformat(),
            "payload": envelope.payload,
            "prev_hash": envelope.prev_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def append_event(
        self,
        event_type: EventType,
        actor: Actor,
        payload: dict[str, JsonValue] | None = None,
        *,
        run_id: str | None = None,
        branch_id: str | None = None,
        timestamp: datetime | None = None,
    ) -> EventEnvelope:
        case = self.get_case()
        ts = timestamp or utc_now()
        body = payload or {}
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                effective_branch = branch_id
                if effective_branch is None and run_id is not None:
                    run_row = conn.execute(
                        "SELECT data_json FROM runs WHERE id = ?", (run_id,)
                    ).fetchone()
                    if run_row is not None:
                        run_record = RunRecord.model_validate_json(run_row["data_json"])
                        effective_branch = run_record.branch_id
                last = conn.execute(
                    "SELECT seq, event_hash FROM events WHERE case_id=? ORDER BY seq DESC LIMIT 1",
                    (case.id,),
                ).fetchone()
                seq = int(last["seq"]) + 1 if last else 1
                prev_hash = str(last["event_hash"]) if last and last["event_hash"] else None
                draft = EventEnvelope(
                    id=new_id("evt"),
                    case_id=case.id,
                    run_id=run_id,
                    branch_id=effective_branch,
                    seq=seq,
                    type=event_type,
                    actor=actor,
                    timestamp=ts,
                    payload=body,
                    prev_hash=prev_hash,
                )
                event = draft.model_copy(update={"event_hash": self._event_hash(draft)})
                self._insert_event(conn, event)
                if event.type is EventType.EVIDENCE_STORED:
                    record_data = event.payload.get("record")
                    if not isinstance(record_data, dict):
                        raise ValueError("evidence_stored event requires record payload")
                    record = EvidenceRecord.model_validate(record_data)
                    conn.execute(
                        "INSERT OR REPLACE INTO evidence(id, data_json) VALUES (?, ?)",
                        (record.id, record.model_dump_json()),
                    )
                conn.commit()
                return event
            finally:
                conn.close()

    @staticmethod
    def _insert_event(conn: sqlite3.Connection, event: EventEnvelope) -> None:
        conn.execute(
            """
            INSERT INTO events(seq, id, case_id, run_id, branch_id, type, actor, timestamp,
                               payload_json, prev_hash, event_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.seq,
                event.id,
                event.case_id,
                event.run_id,
                event.branch_id,
                event.type.value,
                event.actor.value,
                event.timestamp.isoformat(),
                json.dumps(event.payload, sort_keys=True, separators=(",", ":")),
                event.prev_hash,
                event.event_hash,
            ),
        )

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> EventEnvelope:
        return EventEnvelope(
            id=row["id"],
            case_id=row["case_id"],
            run_id=row["run_id"],
            branch_id=row["branch_id"],
            seq=int(row["seq"]),
            type=EventType(row["type"]),
            actor=Actor(row["actor"]),
            timestamp=datetime.fromisoformat(row["timestamp"]),
            payload=json.loads(row["payload_json"]),
            prev_hash=row["prev_hash"],
            event_hash=row["event_hash"],
        )

    def list_events(
        self,
        *,
        after_seq: int = 0,
        run_id: str | None = None,
        limit: int | None = None,
    ) -> list[EventEnvelope]:
        with self._lock:
            conn = self._connect()
            try:
                query = "SELECT * FROM events WHERE seq > ?"
                params: list[Any] = [after_seq]
                if run_id is not None:
                    query += " AND run_id = ?"
                    params.append(run_id)
                query += " ORDER BY seq ASC"
                if limit is not None:
                    query += " LIMIT ?"
                    params.append(limit)
                rows = conn.execute(query, params).fetchall()
            finally:
                conn.close()
        return [self._row_to_event(row) for row in rows]

    def iter_events(
        self,
        *,
        after_seq: int = 0,
        run_id: str | None = None,
        batch_size: int = 500,
    ) -> Iterator[EventEnvelope]:
        """Yield events lazily in bounded batches to avoid loading full histories."""

        batch_limit = max(1, min(batch_size, 5_000))
        current = after_seq
        while True:
            batch = self.list_events(
                after_seq=current,
                run_id=run_id,
                limit=batch_limit,
            )
            if not batch:
                return
            yield from batch
            current = batch[-1].seq
            if len(batch) < batch_limit:
                return

    def latest_seq(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT MAX(seq) AS max_seq FROM events").fetchone()
            finally:
                conn.close()
        return int(row["max_seq"]) if row and row["max_seq"] is not None else 0

    def verify_event_chain(self) -> bool:
        expected_prev: str | None = None
        expected_seq = 1
        for event in self.iter_events():
            if event.seq != expected_seq:
                return False
            if event.prev_hash != expected_prev:
                return False
            if event.event_hash != self._event_hash(event):
                return False
            expected_prev = event.event_hash
            expected_seq += 1
        return True

    def get_map(self, case_id: str | None = None, *, branch_id: str | None = None) -> ResearchMap:
        if case_id is None:
            case_id = self.get_case().id
        all_events = self.list_events()
        nodes: dict[str, ResearchNode] = {}
        edges: dict[str, ResearchEdge] = {}
        if branch_id is None:
            selected = [event for event in all_events if event.branch_id is None]
        else:
            fork_event = next(
                (
                    event
                    for event in reversed(all_events)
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
                for event in all_events
                if event.branch_id == branch_id and event.type is not EventType.BRANCH_FORKED
            ]
        for event in selected:
            if event.type in {EventType.NODE_ADDED, EventType.NODE_UPDATED}:
                raw_node = event.payload.get("node")
                if not isinstance(raw_node, dict):
                    raise ValueError(f"event {event.id} missing node payload")
                node = _NODE_ADAPTER.validate_python(raw_node)
                nodes[node.id] = node
            elif event.type is EventType.NODE_REMOVED:
                raw_node_id = event.payload.get("node_id")
                raw_node = event.payload.get("node")
                if not isinstance(raw_node_id, str) and isinstance(raw_node, dict):
                    candidate_id = raw_node.get("id")
                    if isinstance(candidate_id, str):
                        raw_node_id = candidate_id
                if not isinstance(raw_node_id, str) or not raw_node_id:
                    raise ValueError(f"event {event.id} missing node_id payload")
                nodes.pop(raw_node_id, None)
                # Defensive projection guard: a removed node must never leave
                # dangling incident edges even if an older bundle omitted the
                # explicit edge_removed audit events.
                for edge_id in [
                    edge_id
                    for edge_id, edge in edges.items()
                    if edge.source_id == raw_node_id or edge.target_id == raw_node_id
                ]:
                    edges.pop(edge_id, None)
            elif event.type is EventType.EDGE_ADDED or event.type is EventType.EDGE_UPDATED:
                raw_edge = event.payload.get("edge")
                if not isinstance(raw_edge, dict):
                    raise ValueError(f"event {event.id} missing edge payload")
                edge = _EDGE_ADAPTER.validate_python(raw_edge)
                edges[edge.id] = edge
            elif event.type is EventType.EDGE_REMOVED:
                raw_edge_id = event.payload.get("edge_id")
                raw_edge = event.payload.get("edge")
                if not isinstance(raw_edge_id, str) and isinstance(raw_edge, dict):
                    candidate_edge_id = raw_edge.get("id")
                    if isinstance(candidate_edge_id, str):
                        raw_edge_id = candidate_edge_id
                if not isinstance(raw_edge_id, str) or not raw_edge_id:
                    raise ValueError(f"event {event.id} missing edge_id payload")
                edges.pop(raw_edge_id, None)
        return ResearchMap(case_id=case_id, nodes=list(nodes.values()), edges=list(edges.values()))

    # ---------------------------------------------------------------- evidence

    def list_evidence(self) -> list[EvidenceRecord]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT data_json FROM evidence ORDER BY rowid ASC").fetchall()
            finally:
                conn.close()
        return [EvidenceRecord.model_validate_json(row["data_json"]) for row in rows]

    def list_evidence_page(
        self,
        *,
        after_rowid: int = 0,
        limit: int = 50,
    ) -> tuple[list[tuple[int, EvidenceRecord]], bool]:
        """Return one evidence page ordered by SQLite rowid plus has_more flag."""

        page_limit = max(1, limit)
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT rowid, data_json FROM evidence WHERE rowid > ? "
                    "ORDER BY rowid ASC LIMIT ?",
                    (after_rowid, page_limit + 1),
                ).fetchall()
            finally:
                conn.close()
        has_more = len(rows) > page_limit
        page = rows[:page_limit]
        return [
            (int(row["rowid"]), EvidenceRecord.model_validate_json(row["data_json"]))
            for row in page
        ], has_more

    def get_evidence(self, evidence_id: str) -> EvidenceRecord | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT data_json FROM evidence WHERE id = ?", (evidence_id,)
                ).fetchone()
            finally:
                conn.close()
        if row is None:
            return None
        return EvidenceRecord.model_validate_json(row["data_json"])

    def delete_evidence(self, evidence_id: str) -> EvidenceRecord | None:
        """Remove evidence metadata row (caller appends EVIDENCE_PRUNED audit event)."""

        with self._lock:
            record = self.get_evidence(evidence_id)
            if record is None:
                return None
            conn = self._connect()
            try:
                conn.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))
                conn.commit()
            finally:
                conn.close()
            return record

    # -------------------------------------------------------------- attachments

    def save_attachment(self, record: AttachmentRecord) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO attachments(id, data_json) VALUES (?, ?)",
                    (record.id, record.model_dump_json()),
                )
                conn.commit()
            finally:
                conn.close()

    def get_attachment(self, attachment_id: str) -> AttachmentRecord | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT data_json FROM attachments WHERE id = ?", (attachment_id,)
                ).fetchone()
            finally:
                conn.close()
        if row is None:
            return None
        return AttachmentRecord.model_validate_json(row["data_json"])

    def list_attachments(self) -> list[AttachmentRecord]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT data_json FROM attachments").fetchall()
            finally:
                conn.close()
        attachments = [AttachmentRecord.model_validate_json(row["data_json"]) for row in rows]
        return sorted(attachments, key=lambda a: a.created_at)

    # -------------------------------------------------------------------- runs

    def save_run(self, run: RunRecord) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO runs(id, data_json) VALUES (?, ?)",
                    (run.id, run.model_dump_json()),
                )
                conn.commit()
            finally:
                conn.close()

    def get_run(self, run_id: str) -> RunRecord | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT data_json FROM runs WHERE id = ?", (run_id,)).fetchone()
            finally:
                conn.close()
        if row is None:
            return None
        return RunRecord.model_validate_json(row["data_json"])

    def list_runs(self) -> list[RunRecord]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT data_json FROM runs").fetchall()
            finally:
                conn.close()
        runs = [RunRecord.model_validate_json(row["data_json"]) for row in rows]
        return sorted(runs, key=lambda r: r.created_at, reverse=True)

    # --------------------------------------------------------------- approvals

    def save_approval(self, approval: ApprovalRecord) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO approvals(id, data_json) VALUES (?, ?)",
                    (approval.id, approval.model_dump_json()),
                )
                conn.commit()
            finally:
                conn.close()

    def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT data_json FROM approvals WHERE id = ?", (approval_id,)
                ).fetchone()
            finally:
                conn.close()
        if row is None:
            return None
        return ApprovalRecord.model_validate_json(row["data_json"])

    def list_approvals(self, status: ApprovalStatus | None = None) -> list[ApprovalRecord]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT data_json FROM approvals").fetchall()
            finally:
                conn.close()
        approvals = [ApprovalRecord.model_validate_json(row["data_json"]) for row in rows]
        if status is not None:
            approvals = [item for item in approvals if item.status is status]
        return sorted(approvals, key=lambda a: a.created_at, reverse=True)

    # ------------------------------------------------------------------ replay

    def replay_run(self, run_id: str) -> dict[str, Any]:
        events = self.list_events(run_id=run_id)
        steps: list[dict[str, Any]] = []
        for event in events:
            steps.append(
                {
                    "seq": event.seq,
                    "id": event.id,
                    "type": event.type.value,
                    "actor": event.actor.value,
                    "timestamp": event.timestamp.isoformat(),
                    "run_id": event.run_id,
                    "payload": event.payload,
                    "event_hash": event.event_hash,
                }
            )
        return {
            "run_id": run_id,
            "event_count": len(steps),
            "chain_valid": self.verify_event_chain(),
            "steps": steps,
        }

    # ------------------------------------------------------------------ export

    def export_bundle(self, *, redact_evidence: bool = False) -> bytes:
        case = self.get_case()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("case.json", case.model_dump_json(indent=2))
            events = self.list_events()
            archive.writestr(
                "events.jsonl",
                "\n".join(event.model_dump_json() for event in events) + ("\n" if events else ""),
            )
            evidence = self.list_evidence()
            archive.writestr(
                "evidence.json",
                json.dumps([item.model_dump(mode="json") for item in evidence], indent=2),
            )
            attachments = self.list_attachments()
            archive.writestr(
                "attachments.json",
                json.dumps([item.model_dump(mode="json") for item in attachments], indent=2),
            )
            archive.writestr(
                "runs.json",
                json.dumps(
                    [run.model_dump(mode="json") for run in self.list_runs()],
                    indent=2,
                ),
            )
            archive.writestr(
                "approvals.json",
                json.dumps(
                    [a.model_dump(mode="json") for a in self.list_approvals()],
                    indent=2,
                ),
            )
            archive.writestr(
                "map.json",
                self.get_map(case.id).model_dump_json(indent=2),
            )
            if redact_evidence:
                archive.writestr(
                    "REDACTION_NOTICE.txt",
                    "Raw evidence and attachment blobs were omitted from this bundle by "
                    "export redaction policy. Evidence and attachment metadata, hashes, "
                    "event log, and audit trail remain present.\n",
                )
            else:
                for blob_path in sorted(self.blobs.blobs_dir.rglob("*")):
                    if blob_path.is_symlink():
                        continue
                    if blob_path.is_file():
                        rel = blob_path.relative_to(self.case_dir).as_posix()
                        archive.write(blob_path, rel)
        return buffer.getvalue()


class StoreManager:
    """Manage per-case directories under a local data root."""

    def __init__(self, data_dir: Path, passphrase: str | None = None) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.passphrase = resolve_passphrase(passphrase)
        self.cases_dir = ensure_private_dir(self.data_dir / "cases")
        self._stores: dict[str, CaseStore] = {}
        self._lock = threading.RLock()
        self.last_list_errors: list[dict[str, str]] = []

    def _validate_case_id(self, case_id: str) -> None:
        if not _SAFE_ID.match(case_id):
            raise ValueError("invalid case id")

    def case_dir(self, case_id: str) -> Path:
        self._validate_case_id(case_id)
        return self.cases_dir / case_id

    def create_case(
        self,
        *,
        title: str,
        question: str,
        selector: str,
        scope: str,
        authorization: str,
        retention_ttl_days: int | None = None,
    ) -> CaseRecord:
        with self._lock:
            case_id = new_id("case")
            case = CaseRecord(
                id=case_id,
                title=title,
                question=question,
                selector=selector,
                scope=scope,
                authorization=authorization,
                retention_ttl_days=retention_ttl_days,
            )
            case_dir = self.case_dir(case_id)
            case_dir.mkdir(parents=True, exist_ok=False)
            ensure_private_dir(case_dir)
            store = CaseStore(case_dir, passphrase=self.passphrase)
            store.save_case(case)
            store.append_event(
                EventType.CASE_CREATED,
                Actor.ANALYST,
                {"case": case.model_dump(mode="json")},
            )
            from ..domain.research_map import QuestionNode

            question_node = QuestionNode(
                id=new_id("q"),
                case_id=case.id,
                created_by=Actor.ANALYST,
                kind="question",
                question=case.question,
            )
            store.append_event(
                EventType.NODE_ADDED,
                Actor.ANALYST,
                {"node": question_node.model_dump(mode="json")},
            )
            self._stores[case_id] = store
            return case

    def get_store(self, case_id: str) -> CaseStore:
        self._validate_case_id(case_id)
        with self._lock:
            cached = self._stores.get(case_id)
            if cached is not None:
                cached.ensure_schema()
                return cached
            case_dir = self.case_dir(case_id)
            if not (case_dir / "case.sqlite").exists():
                raise KeyError(f"case not found: {case_id}")
            store = CaseStore(case_dir, passphrase=self.passphrase, migrate=False)
            store.ensure_schema()
            self._stores[case_id] = store
            return store

    def _case_db_entries(self) -> list[Path]:
        if not self.cases_dir.exists():
            return []
        return [
            path
            for path in sorted(self.cases_dir.iterdir())
            if path.is_dir() and (path / "case.sqlite").exists()
        ]

    def case_count(self) -> int:
        """Cheap case directory count without opening SQLite databases."""

        with self._lock:
            return len(self._case_db_entries())

    def list_cases_with_errors(self) -> tuple[list[CaseRecord], list[dict[str, str]]]:
        """List readable cases, returning per-case errors for corrupt stores."""

        cases: list[CaseRecord] = []
        errors: list[dict[str, str]] = []
        with self._lock:
            for path in self._case_db_entries():
                case_id = path.name
                try:
                    cached = self._stores.get(case_id)
                    if cached is None:
                        # Listing must stay read-only: open without running
                        # migrations; get_store() migrates lazily when needed.
                        store = CaseStore(path, passphrase=self.passphrase, migrate=False)
                        case = store.get_case()
                        self._stores[case_id] = store
                    else:
                        case = cached.get_case()
                    cases.append(case)
                except Exception as exc:
                    errors.append(
                        {
                            "case_id": case_id,
                            "path": str(path),
                            "error": str(exc),
                        }
                    )
            if not cases and errors and self.passphrase is not None:
                auth_errors = [
                    item["error"]
                    for item in errors
                    if "wrong passphrase" in item["error"].lower()
                ]
                if auth_errors:
                    raise RuntimeError(auth_errors[0])
        cases.sort(key=lambda c: c.created_at, reverse=True)
        return cases, errors

    def list_cases(self) -> list[CaseRecord]:
        cases, errors = self.list_cases_with_errors()
        self.last_list_errors = errors
        return cases

    def export_case(self, case_id: str, *, redact_evidence: bool = False) -> bytes:
        return self.get_store(case_id).export_bundle(redact_evidence=redact_evidence)

    @staticmethod
    def _read_import_member(archive: zipfile.ZipFile, name: str) -> bytes:
        max_bytes = min(MAX_IMPORT_MEMBER_BYTES, MAX_IMPORT_UNCOMPRESSED_BYTES)
        with archive.open(name) as handle:
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"case bundle member exceeds size limit: {name}")
        return data

    @staticmethod
    def _validate_import_record_refs(
        *,
        kind: str,
        case_id: str,
        record_id: str,
        record_case_id: str,
        sha256: str,
        size_bytes: int,
        blob_ref: str,
    ) -> None:
        if record_case_id != case_id:
            raise ValueError(f"case bundle {kind} record case mismatch")
        if not _BLOB_REF_RE.fullmatch(blob_ref):
            raise ValueError(f"case bundle {kind} record has invalid blob_ref")
        if blob_ref != f"sha256/{sha256}":
            raise ValueError(f"case bundle {kind} record blob_ref does not match sha256")
        if size_bytes > MAX_IMPORT_MEMBER_BYTES:
            raise ValueError(f"case bundle {kind} record exceeds size limit: {record_id}")

    def import_case(self, bundle: bytes) -> CaseRecord:
        if len(bundle) > MAX_IMPORT_BUNDLE_BYTES:
            raise ValueError(f"case bundle exceeds {MAX_IMPORT_BUNDLE_BYTES} bytes")
        created_dir = False
        case_dir: Path | None = None
        try:
            with zipfile.ZipFile(io.BytesIO(bundle), "r") as archive:
                infos = archive.infolist()
                if len(infos) > MAX_IMPORT_ENTRIES:
                    raise ValueError("case bundle contains too many entries")
                declared_total = sum(max(0, info.file_size) for info in infos)
                if declared_total > MAX_IMPORT_UNCOMPRESSED_BYTES:
                    raise ValueError("case bundle exceeds uncompressed size limit")
                for info in infos:
                    raw_name = info.filename
                    if raw_name.startswith("/") or "\\" in raw_name:
                        raise ValueError(f"unsafe path in case bundle: {raw_name}")
                    parts = Path(raw_name).parts
                    if ".." in parts:
                        raise ValueError(f"unsafe path in case bundle: {raw_name}")
                names = {info.filename for info in infos}
                if "case.json" not in names or "events.jsonl" not in names:
                    raise ValueError("invalid case bundle: missing case.json or events.jsonl")
                case = CaseRecord.model_validate_json(
                    self._read_import_member(archive, "case.json").decode("utf-8")
                )
                self._validate_case_id(case.id)
                case_dir = self.case_dir(case.id)
                if case_dir.exists():
                    raise ValueError(f"case already exists: {case.id}")
                case_dir.mkdir(parents=True, exist_ok=False)
                created_dir = True
                ensure_private_dir(case_dir)
                store = CaseStore(case_dir, passphrase=self.passphrase)
                store.save_case(case)
                events_text = (
                    self._read_import_member(archive, "events.jsonl").decode("utf-8").strip()
                )
                events = [
                    EventEnvelope.model_validate_json(line)
                    for line in events_text.splitlines()
                    if line.strip()
                ]
                expected_seq = 1
                expected_prev: str | None = None
                for event in events:
                    if event.case_id != case.id:
                        raise ValueError("case bundle event belongs to a different case")
                    if event.seq != expected_seq or event.prev_hash != expected_prev:
                        raise ValueError("case bundle event chain is invalid")
                    if event.event_hash != CaseStore._event_hash(event):
                        raise ValueError("case bundle event hash is invalid")
                    expected_prev = event.event_hash
                    expected_seq += 1
                evidence_records: list[EvidenceRecord] = []
                attachments: dict[str, AttachmentRecord] = {}
                for event in events:
                    if event.type is EventType.EVIDENCE_STORED:
                        raw_record = event.payload.get("record")
                        if not isinstance(raw_record, dict):
                            raise ValueError("case bundle evidence_stored event missing record")
                        evidence_record = EvidenceRecord.model_validate(raw_record)
                        self._validate_import_record_refs(
                            kind="evidence",
                            case_id=case.id,
                            record_id=evidence_record.id,
                            record_case_id=evidence_record.case_id,
                            sha256=evidence_record.sha256,
                            size_bytes=evidence_record.size_bytes,
                            blob_ref=evidence_record.blob_ref,
                        )
                        evidence_records.append(evidence_record)
                    elif event.type is EventType.ATTACHMENT_STORED:
                        raw_attachment = event.payload.get("attachment")
                        if raw_attachment is None:
                            raw_attachment = event.payload.get("record")
                        if not isinstance(raw_attachment, dict):
                            raise ValueError(
                                "case bundle attachment_stored event missing attachment"
                            )
                        attachment = AttachmentRecord.model_validate(raw_attachment)
                        self._validate_import_record_refs(
                            kind="attachment",
                            case_id=case.id,
                            record_id=attachment.id,
                            record_case_id=attachment.case_id,
                            sha256=attachment.sha256,
                            size_bytes=attachment.size_bytes,
                            blob_ref=attachment.blob_ref,
                        )
                        previous = attachments.get(attachment.id)
                        if previous is not None and previous != attachment:
                            raise ValueError("case bundle has conflicting attachment records")
                        attachments[attachment.id] = attachment
                if "attachments.json" in names:
                    raw_attachments = json.loads(
                        self._read_import_member(archive, "attachments.json").decode("utf-8")
                    )
                    if not isinstance(raw_attachments, list):
                        raise ValueError("case bundle attachments.json must be a list")
                    seen_attachment_ids: set[str] = set()
                    for item in raw_attachments:
                        attachment = AttachmentRecord.model_validate(item)
                        self._validate_import_record_refs(
                            kind="attachment",
                            case_id=case.id,
                            record_id=attachment.id,
                            record_case_id=attachment.case_id,
                            sha256=attachment.sha256,
                            size_bytes=attachment.size_bytes,
                            blob_ref=attachment.blob_ref,
                        )
                        if attachment.id in seen_attachment_ids:
                            raise ValueError(
                                f"case bundle attachments.json has duplicate id: "
                                f"{attachment.id}"
                            )
                        seen_attachment_ids.add(attachment.id)
                        previous = attachments.get(attachment.id)
                        if previous is not None and previous != attachment:
                            raise ValueError(
                                "case bundle attachment metadata does not match event log"
                            )
                        attachments[attachment.id] = attachment
                conn = store._connect()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    for event in events:
                        store._insert_event(conn, event)
                    for evidence_record in evidence_records:
                        conn.execute(
                            "INSERT OR REPLACE INTO evidence(id, data_json) VALUES (?, ?)",
                            (evidence_record.id, evidence_record.model_dump_json()),
                        )
                    conn.commit()
                finally:
                    conn.close()
                if "runs.json" in names:
                    raw_runs = json.loads(
                        self._read_import_member(archive, "runs.json").decode("utf-8")
                    )
                    if not isinstance(raw_runs, list):
                        raise ValueError("case bundle runs.json must be a list")
                    for item in raw_runs:
                        run_record = RunRecord.model_validate(item)
                        if run_record.case_id != case.id:
                            raise ValueError("case bundle run belongs to a different case")
                        store.save_run(run_record)
                if "approvals.json" in names:
                    raw_approvals = json.loads(
                        self._read_import_member(archive, "approvals.json").decode("utf-8")
                    )
                    if not isinstance(raw_approvals, list):
                        raise ValueError("case bundle approvals.json must be a list")
                    for item in raw_approvals:
                        approval_record = ApprovalRecord.model_validate(item)
                        if approval_record.case_id != case.id:
                            raise ValueError("case bundle approval belongs to a different case")
                        store.save_approval(approval_record)
                imported_blob_sizes: dict[str, int] = {}
                for name in sorted(names):
                    if not name.startswith("blobs/"):
                        continue
                    match = _IMPORT_BLOB_RE.fullmatch(name)
                    if match is None:
                        raise ValueError(f"unsafe blob path in case bundle: {name}")
                    digest = match.group(2)
                    if not name.startswith(f"blobs/sha256/{digest[:2]}/"):
                        raise ValueError(f"invalid blob path in case bundle: {name}")
                    data = self._read_import_member(archive, name)
                    if hashlib.sha256(data).hexdigest() != digest:
                        raise ValueError(f"blob digest mismatch in case bundle: {name}")
                    store.blobs.put(data)
                    imported_blob_sizes[digest] = len(data)
                redacted = "REDACTION_NOTICE.txt" in names
                for kind, records in (
                    ("evidence", evidence_records),
                    ("attachment", list(attachments.values())),
                ):
                    for record in records:
                        imported_size = imported_blob_sizes.get(record.sha256)
                        if imported_size is not None:
                            if imported_size != record.size_bytes:
                                raise ValueError(
                                    f"case bundle {kind} record size mismatch: {record.id}"
                                )
                        elif not redacted:
                            raise ValueError(
                                f"case bundle {kind} record references missing blob: "
                                f"{record.blob_ref}"
                            )
                for attachment in attachments.values():
                    store.save_attachment(attachment)
                with self._lock:
                    self._stores[case.id] = store
                return case
        except BaseException:
            if created_dir and case_dir is not None:
                shutil.rmtree(case_dir, ignore_errors=True)
            raise
