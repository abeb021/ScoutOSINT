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
import weakref
import zipfile
from collections import OrderedDict, deque
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, cast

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
from ..runtime.redaction import Redactor, is_sensitive_argument_key
from ..security.files import ensure_private_dir
from .blob_store import BlobStore
from .encryption import (
    decrypt_data_dir,
    encrypt_data_dir,
    is_case_encrypted,
    open_database,
    register_store_invalidator,
    resolve_passphrase,
)
from .models import ApprovalRecord, ApprovalStatus, RunRecord, RunStatus

__all__ = [
    "CaseStore",
    "StoreManager",
    "decrypt_data_dir",
    "encrypt_data_dir",
    "is_case_encrypted",
    "resolve_passphrase",
]

SCHEMA_VERSION = "2"
_EVIDENCE_FINGERPRINT_CACHE_LIMIT = 2048
_VERIFIED_EVIDENCE_TEXT_CACHE_LIMIT = 64
_MAP_CACHE_LIMIT = 16
_STORE_CACHE_LIMIT = 16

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
        CREATE INDEX IF NOT EXISTS idx_events_run_type_seq ON events(run_id, type, seq);
        CREATE INDEX IF NOT EXISTS idx_events_branch_seq ON events(branch_id, seq);
        CREATE INDEX IF NOT EXISTS idx_events_branch_type_seq ON events(branch_id, type, seq);
        """,
    ),
)

_CURRENT_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_case_seq ON events(case_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);
CREATE INDEX IF NOT EXISTS idx_events_run_type_seq ON events(run_id, type, seq);
CREATE INDEX IF NOT EXISTS idx_events_branch_seq ON events(branch_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_branch_type_seq ON events(branch_id, type, seq);
"""

_NODE_ADAPTER: TypeAdapter[ResearchNode] = TypeAdapter(ResearchNode)
_EDGE_ADAPTER: TypeAdapter[ResearchEdge] = TypeAdapter(ResearchEdge)
_LIVE_STORES: weakref.WeakSet[Any] = weakref.WeakSet()
_LIVE_MANAGERS: weakref.WeakSet[Any] = weakref.WeakSet()
_OPENING_LOCAL = threading.local()


def _opening_store_ids() -> set[int]:
    ids = getattr(_OPENING_LOCAL, "ids", None)
    if ids is None:
        ids = set()
        _OPENING_LOCAL.ids = ids
    return ids


class _MapProjection:
    """Incrementally maintained research-map projection with edge adjacency."""

    __slots__ = ("cached_map", "edges", "incident_edges", "last_seq", "nodes")

    def __init__(self, last_seq: int = 0) -> None:
        self.last_seq = last_seq
        self.nodes: dict[str, ResearchNode] = {}
        self.edges: dict[str, ResearchEdge] = {}
        self.incident_edges: dict[str, set[str]] = {}
        self.cached_map: ResearchMap | None = None

    def _link_edge(self, edge: ResearchEdge) -> None:
        self.incident_edges.setdefault(edge.source_id, set()).add(edge.id)
        self.incident_edges.setdefault(edge.target_id, set()).add(edge.id)

    def _unlink_edge(self, edge: ResearchEdge) -> None:
        for endpoint in {edge.source_id, edge.target_id}:
            bucket = self.incident_edges.get(endpoint)
            if bucket is None:
                continue
            bucket.discard(edge.id)
            if not bucket:
                self.incident_edges.pop(endpoint, None)

    def put_edge(self, edge: ResearchEdge) -> None:
        existing = self.edges.get(edge.id)
        if existing is not None:
            self._unlink_edge(existing)
        self.edges[edge.id] = edge
        self._link_edge(edge)
        self.cached_map = None

    def remove_edge(self, edge_id: str) -> None:
        existing = self.edges.pop(edge_id, None)
        if existing is not None:
            self._unlink_edge(existing)
        self.cached_map = None

    def remove_node(self, node_id: str) -> None:
        self.nodes.pop(node_id, None)
        incident = self.incident_edges.pop(node_id, None)
        if incident:
            for edge_id in list(incident):
                existing = self.edges.pop(edge_id, None)
                if existing is not None:
                    self._unlink_edge(existing)
        self.cached_map = None

    def apply_event(self, event: EventEnvelope) -> None:
        if event.type in {EventType.NODE_ADDED, EventType.NODE_UPDATED}:
            raw_node = event.payload.get("node")
            if not isinstance(raw_node, dict):
                raise ValueError(f"event {event.id} missing node payload")
            node = _NODE_ADAPTER.validate_python(raw_node)
            self.nodes[node.id] = node
            self.cached_map = None
        elif event.type is EventType.NODE_REMOVED:
            raw_node_id = event.payload.get("node_id")
            raw_node = event.payload.get("node")
            if not isinstance(raw_node_id, str) and isinstance(raw_node, dict):
                candidate_id = raw_node.get("id")
                if isinstance(candidate_id, str):
                    raw_node_id = candidate_id
            if not isinstance(raw_node_id, str) or not raw_node_id:
                raise ValueError(f"event {event.id} missing node_id payload")
            self.remove_node(raw_node_id)
        elif event.type is EventType.EDGE_ADDED or event.type is EventType.EDGE_UPDATED:
            raw_edge = event.payload.get("edge")
            if not isinstance(raw_edge, dict):
                raise ValueError(f"event {event.id} missing edge payload")
            edge = _EDGE_ADAPTER.validate_python(raw_edge)
            self.put_edge(edge)
        elif event.type is EventType.EDGE_REMOVED:
            raw_edge_id = event.payload.get("edge_id")
            raw_edge = event.payload.get("edge")
            if not isinstance(raw_edge_id, str) and isinstance(raw_edge, dict):
                candidate_edge_id = raw_edge.get("id")
                if isinstance(candidate_edge_id, str):
                    raw_edge_id = candidate_edge_id
            if not isinstance(raw_edge_id, str) or not raw_edge_id:
                raise ValueError(f"event {event.id} missing edge_id payload")
            self.remove_edge(raw_edge_id)

    def copy_map(self, case_id: str) -> ResearchMap:
        if self.cached_map is None or self.cached_map.case_id != case_id:
            self.cached_map = ResearchMap(
                case_id=case_id,
                nodes=list(self.nodes.values()),
                edges=list(self.edges.values()),
            )
        return self.cached_map.model_copy(deep=True)


_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]+$")
_EXPORT_ID_KEYS = frozenset(
    {
        "id",
        "case_id",
        "run_id",
        "branch_id",
        "parent_run_id",
        "source_run_id",
        "watchlist_id",
        "evidence_id",
        "evidence_ids",
        "node_id",
        "tool_call_id",
        "tool_call_ids",
        "approval_id",
        "edge_id",
        "finding_id",
        "finding_ids",
        "gap_id",
        "report_id",
        "source_id",
        "target_id",
    }
)
_EXPORT_HASH_KEYS = frozenset({"sha256", "blob_ref", "prev_hash", "event_hash"})
_EXPORT_TIMESTAMP_KEYS = frozenset(
    {
        "timestamp",
        "retrieved_at",
        "expires_at",
        "created_at",
        "updated_at",
        "started_at",
        "ended_at",
        "resolved_at",
    }
)
_EXPORT_ENUM_KEYS = frozenset(
    {
        "type",
        "actor",
        "kind",
        "status",
        "decision",
        "mode",
        "edge_kind",
        "entity_type",
        "created_by",
    }
)
_EXPORT_NUMERIC_KEYS = frozenset({"seq", "confidence"})
# Only strictly structural/enum/numeric/hash fields bypass textual redaction.
# Free-form operator fields (for example resolved_by) are intentionally absent.
_EXPORT_PROTECTED_KEYS = (
    _EXPORT_ID_KEYS
    | _EXPORT_HASH_KEYS
    | _EXPORT_TIMESTAMP_KEYS
    | _EXPORT_ENUM_KEYS
    | _EXPORT_NUMERIC_KEYS
)
_SAFE_EXPORT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}$")
_SAFE_EXPORT_HASH_RE = re.compile(r"^(?:[0-9a-f]{64}|sha256/[0-9a-f]{64})$")
_SAFE_EXPORT_ENUM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")

MAX_IMPORT_BUNDLE_BYTES = 64_000_000
MAX_IMPORT_ENTRIES = 10_000
MAX_IMPORT_UNCOMPRESSED_BYTES = 128_000_000
MAX_IMPORT_MEMBER_BYTES = 64_000_000
_IMPORT_BLOB_RE = re.compile(r"^blobs/sha256/([0-9a-f]{2})/([0-9a-f]{64})$")
_BLOB_REF_RE = re.compile(r"^sha256/[0-9a-f]{64}$")


def _export_iso_timestamp(value: str) -> bool:
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _export_protected_copy_allowed(key: str, value: Any) -> bool:
    if value is None:
        return True
    if key in _EXPORT_ID_KEYS:
        if isinstance(value, str):
            return _SAFE_EXPORT_ID_RE.fullmatch(value) is not None
        if isinstance(value, list):
            return all(
                isinstance(item, str) and _SAFE_EXPORT_ID_RE.fullmatch(item) is not None
                for item in value
            )
        return False
    if key in _EXPORT_HASH_KEYS:
        return isinstance(value, str) and _SAFE_EXPORT_HASH_RE.fullmatch(value) is not None
    if key in _EXPORT_TIMESTAMP_KEYS:
        return isinstance(value, str) and _export_iso_timestamp(value)
    if key in _EXPORT_ENUM_KEYS:
        return isinstance(value, str) and _SAFE_EXPORT_ENUM_RE.fullmatch(value) is not None
    if key in _EXPORT_NUMERIC_KEYS:
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return False


def _unique_export_key(cleaned: dict[str, JsonValue], key: str) -> str:
    if key not in cleaned:
        return key
    suffix = 2
    while f"{key}__{suffix}" in cleaned:
        suffix += 1
    return f"{key}__{suffix}"


def _redact_export_value(
    redactor: Redactor,
    value: Any,
    matched: set[str],
) -> Any:
    """Recursively redact textual export metadata keys and values.

    Structural fields (IDs, hashes, timestamps, enums, numbers) are preserved
    only when their value has the expected shape; anything else is recursively
    redacted. Map keys are redacted too, with deterministic suffixes on
    collisions so no entries are overwritten.
    """

    if isinstance(value, dict):
        cleaned: dict[str, JsonValue] = {}
        pending: list[tuple[str, Any]] = []
        for raw_key, nested in value.items():
            key = str(raw_key)
            redacted_key, key_names = redactor.redact(key)
            matched.update(key_names)
            unique_key = _unique_export_key(cleaned, redacted_key)
            if is_sensitive_argument_key(key) and nested not in (None, ""):
                cleaned[unique_key] = "[REDACTED:sensitive_argument]"
                matched.add("sensitive_argument")
                continue
            if key in _EXPORT_PROTECTED_KEYS and _export_protected_copy_allowed(key, nested):
                cleaned[unique_key] = list(nested) if isinstance(nested, list) else nested
                continue
            # Reserve the key before recursing so collision suffixes stay stable.
            cleaned[unique_key] = None
            pending.append((unique_key, nested))
        for unique_key, nested in pending:
            cleaned[unique_key] = _redact_export_value(redactor, nested, matched)
        return cleaned
    if isinstance(value, list):
        return [_redact_export_value(redactor, item, matched) for item in value]
    if isinstance(value, tuple):
        return [_redact_export_value(redactor, item, matched) for item in value]
    if isinstance(value, str):
        redacted, names = redactor.redact(value)
        matched.update(names)
        return redacted
    if value is None or isinstance(value, (bool, int, float)):
        return value
    redacted_text, names = redactor.redact(str(value))
    matched.update(names)
    return redacted_text


def _redaction_notice(rule_names: list[str], matched_rules: list[str]) -> str:
    configured = ", ".join(rule_names) if rule_names else "(none)"
    matched = ", ".join(matched_rules) if matched_rules else "(none)"
    return (
        "REDACTION NOTICE\n"
        "\n"
        "This bundle was exported with metadata redaction enabled.\n"
        "\n"
        "Omitted:\n"
        "- Raw evidence and attachment blobs under blobs/ were omitted entirely and\n"
        "  cannot be recovered from this archive.\n"
        "\n"
        "Redacted:\n"
        f"- Configured redaction rules applied: {configured}.\n"
        f"- Rules that matched content in this bundle: {matched}.\n"
        "- Textual metadata keys and values in case.json, events.jsonl, evidence.json,\n"
        "  attachments.json, runs.json, approvals.json, and map.json were rewritten\n"
        "  in place, including claims, notes, source URLs, attribute/input keys, run\n"
        "  checkpoints, and model-turn response excerpts.\n"
        "- Values under sensitive argument keys (for example api_key, token, password,\n"
        "  secret) were replaced with [REDACTED:sensitive_argument].\n"
        "\n"
        "Retained unchanged:\n"
        "- Archive structure, case/run/evidence/approval IDs, enums, timestamps,\n"
        "  sizes, SHA-256 hashes, blob_ref values, and event sequence/actor/type\n"
        "  metadata.\n"
        "- The event hash chain was recomputed over the redacted event payloads so this\n"
        "  archive imports and verifies as a self-consistent redacted copy (hashes are\n"
        "  unchanged where no event payload field matched a rule, but they do not\n"
        "  authenticate the original unredacted case database).\n"
        "- Evidence and attachment records still reference omitted blobs by design;\n"
        "  import accepts this redacted metadata-only bundle.\n"
        "\n"
        "Limitations:\n"
        "- Only matches for the configured rules and sensitive argument keys above were\n"
        "  removed; unconfigured PII or secrets may remain. Treat this bundle as\n"
        "  sensitive.\n"
    )


class CaseStore:
    """One case database + content-addressed blob directory."""

    def __init__(
        self,
        case_dir: Path,
        passphrase: str | None = None,
        *,
        migrate: bool = True,
        verify_only: bool = False,
        data_lock: Any | None = None,
    ) -> None:
        self.case_dir = Path(case_dir)
        self.db_path = self.case_dir / "case.sqlite"
        self.passphrase = resolve_passphrase(passphrase)
        self.encrypted = self.passphrase is not None
        self._lock = threading.RLock()
        self._schema_initialized = False
        self._conn: Any | None = None
        self._closed = False
        self._closing = False
        self._pin_count = 0
        self._db_files_secured = False
        self._verify_only = verify_only
        self._data_lock = data_lock
        self._map_cache: OrderedDict[tuple[str, str | None], _MapProjection] = OrderedDict()
        self._evidence_fingerprint_cache: OrderedDict[
            str, tuple[str, str, int, tuple[int, int, int] | None, str]
        ] = OrderedDict()
        self._verified_evidence_text_cache: OrderedDict[str, tuple[tuple[int, int, int], str]] = (
            OrderedDict()
        )
        self._event_condition = threading.Condition()
        self._event_version = 0
        self._event_subscribers: set[Callable[[int], None]] = set()
        self._event_notifications: deque[tuple[int, tuple[Callable[[int], None], ...]]] = deque()
        self._notification_dispatch_lock = threading.RLock()
        _LIVE_STORES.add(self)
        if migrate:
            try:
                ensure_private_dir(self.case_dir)
                self.blobs = BlobStore(self.case_dir, passphrase=self.passphrase)
                self._ensure_db_file()
                self._init_schema()
            except BaseException:
                self.close()
                raise
        else:
            # Read-only/listing construction avoids creating directories,
            # opening a write transaction, or running schema migrations.
            self.blobs = BlobStore(self.case_dir, passphrase=self.passphrase, create=False)

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def closing(self) -> bool:
        return self._closing

    @property
    def pin_count(self) -> int:
        with self._lock:
            return self._pin_count

    def __enter__(self) -> CaseStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _clear_pending_arguments(self) -> None:
        """Drop any raw pending approval arguments retained for this store."""

        try:
            from ..runtime.engine import clear_pending_argument_cache
        except ImportError:  # pragma: no cover - engine import boundary
            return
        try:
            clear_pending_argument_cache(self)
        except Exception:
            pass

    def acquire_pin(self) -> None:
        """Pin this store so eviction/invalidation defers closing it."""

        with self._lock:
            if self._closed or self._closing:
                raise RuntimeError("case store is closed")
            self._pin_count += 1

    def release_pin(self) -> None:
        """Release a pin, finalizing a deferred close when the last pin drops."""

        finalize = False
        with self._lock:
            if self._pin_count <= 0:
                return
            self._pin_count -= 1
            if self._pin_count == 0 and self._closing and not self._closed:
                finalize = True
        if finalize:
            self._finalize_close()

    @contextmanager
    def pin(self) -> Iterator[CaseStore]:
        """Context manager holding a pin for the duration of the block."""

        self.acquire_pin()
        try:
            yield self
        finally:
            self.release_pin()

    lease = pin

    def _finalize_close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._closing = True
            conn = self._conn
            self._conn = None
            self._map_cache.clear()
            self._evidence_fingerprint_cache.clear()
            self._verified_evidence_text_cache.clear()
            if conn is not None:
                try:
                    if getattr(conn, "in_transaction", False):
                        conn.rollback()
                except Exception:
                    pass
                try:
                    conn.close()
                except Exception:
                    pass
            if not self._verify_only:
                self._secure_db_files()
        self._clear_pending_arguments()

    def close(self, *, force: bool = False) -> None:
        """Close the cached connection, deferring while pins are held.

        A close request always clears in-memory pending approval arguments
        immediately. When pins exist, the underlying connection stays open for
        those holders until the last pin is released (unless ``force`` is set by
        a restore/encryption invalidation that must close files before swap).
        """

        should_finalize = False
        with self._lock:
            if self._closed:
                return
            self._closing = True
            should_finalize = force or self._pin_count == 0
        if should_finalize:
            self._finalize_close()
        else:
            self._clear_pending_arguments()

    def invalidate_map_cache(self, *, branch_id: str | None = None) -> None:
        with self._lock:
            if branch_id is None:
                self._map_cache.clear()
                return
            for key in [key for key in self._map_cache if key[1] == branch_id]:
                self._map_cache.pop(key, None)

    def ensure_schema(self) -> None:
        """Run pending schema migrations once for stores opened lazily."""

        with self._lock:
            if self._schema_initialized:
                return
            ensure_private_dir(self.case_dir)
            self._ensure_db_file()
            self._init_schema()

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

    def _secure_db_files_once(self) -> None:
        if not self._db_files_secured:
            self._secure_db_files()
            self._db_files_secured = True

    def _connect(self) -> Any:
        """Open a fresh database connection owned by the caller."""

        opening = _opening_store_ids()
        store_id = id(self)
        opening.add(store_id)
        try:
            if self._verify_only:
                return open_database(
                    self.db_path,
                    self.passphrase,
                    check_same_thread=False,
                    allow_legacy_migration=False,
                    configure=False,
                )
            data_lock = self._data_lock
            if data_lock is not None and getattr(data_lock, "held", False):
                with data_lock.maintenance():
                    return open_database(self.db_path, self.passphrase, check_same_thread=False)
            return open_database(self.db_path, self.passphrase, check_same_thread=False)
        finally:
            opening.discard(store_id)

    def _connection(self) -> Any:
        if self._closed:
            raise RuntimeError("case store is closed")
        if self._conn is None:
            self._conn = self._connect()
            if not self._verify_only:
                self._secure_db_files()
        return self._conn

    def _discard_connection(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    @contextmanager
    def _transaction(self, *, immediate: bool = False) -> Iterator[Any]:
        with self._lock:
            conn = self._connection()
            try:
                if immediate:
                    conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.commit()
            except BaseException:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
            self._secure_db_files_once()

    @staticmethod
    def _version_number(value: object) -> int:
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return 0

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connection()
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
                # Keep index upgrades idempotent for existing stores already at
                # the current schema version.
                conn.executescript(_CURRENT_INDEX_SQL)
                conn.commit()
                self._schema_initialized = True
                self._secure_db_files_once()
            except BaseException:
                try:
                    conn.rollback()
                except Exception:
                    pass
                self._discard_connection()
                raise

    def schema_info(self) -> dict[str, Any]:
        """Return migration status for diagnostics and migration tests."""

        with self._lock:
            conn = self._connection()
            rows = conn.execute(
                "SELECT version, applied_at FROM schema_migrations "
                "ORDER BY CAST(version AS INTEGER) ASC"
            ).fetchall()
            meta_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'schema_version'"
            ).fetchone()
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
        with self._transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO case_info(id, data_json) VALUES (?, ?)",
                (case.id, case.model_dump_json()),
            )

    def get_case(self) -> CaseRecord:
        with self._lock:
            conn = self._connection()
            row = conn.execute("SELECT data_json FROM case_info LIMIT 1").fetchone()
        if row is None:
            raise LookupError("case metadata not found")
        return CaseRecord.model_validate_json(row["data_json"])

    # ----------------------------------------------------------------- events

    @staticmethod
    def _serialize_payload(payload: dict[str, Any]) -> str:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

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

    @classmethod
    def _event_hash_from_payload_json(cls, envelope: EventEnvelope, payload_json: str) -> str:
        """Compute the canonical event hash reusing pre-serialized payload JSON."""

        canonical = (
            '{"actor":'
            + json.dumps(envelope.actor.value, ensure_ascii=False)
            + ',"branch_id":'
            + json.dumps(envelope.branch_id, ensure_ascii=False)
            + ',"case_id":'
            + json.dumps(envelope.case_id, ensure_ascii=False)
            + ',"payload":'
            + payload_json
            + ',"prev_hash":'
            + json.dumps(envelope.prev_hash, ensure_ascii=False)
            + ',"run_id":'
            + json.dumps(envelope.run_id, ensure_ascii=False)
            + ',"seq":'
            + str(envelope.seq)
            + ',"timestamp":'
            + json.dumps(envelope.timestamp.isoformat(), ensure_ascii=False)
            + ',"type":'
            + json.dumps(envelope.type.value, ensure_ascii=False)
            + "}"
        )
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
        body = payload or {}
        with self._lock:
            conn = self._connection()
            case_row = conn.execute("SELECT data_json FROM case_info LIMIT 1").fetchone()
            if case_row is None:
                raise LookupError("case metadata not found")
            case = CaseRecord.model_validate_json(case_row["data_json"])
            ts = timestamp or utc_now()
            event: EventEnvelope | None = None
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
                payload_json = self._serialize_payload(draft.payload)
                event_hash = self._event_hash_from_payload_json(draft, payload_json)
                event = draft.model_copy(update={"event_hash": event_hash})
                self._insert_event(conn, event, payload_json=payload_json)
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
            except BaseException:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
            self._secure_db_files_once()
            assert event is not None
            self._update_map_cache_for_event(event)
            self._publish_event_locked()
        self._dispatch_event_notifications()
        return event

    def _publish_event_locked(self) -> None:
        """Advance the event version and enqueue notifications while store lock is held."""

        with self._event_condition:
            self._event_version += 1
            version = self._event_version
            subscribers = tuple(self._event_subscribers)
            self._event_notifications.append((version, subscribers))
            self._event_condition.notify_all()

    def _notify_event_appended(self) -> None:
        """Advance the in-process event version and wake local SSE waiters."""

        with self._lock:
            self._publish_event_locked()
        self._dispatch_event_notifications()

    def _dispatch_event_notifications(self) -> None:
        """Run subscribers outside the store lock while preserving notification order."""

        with self._notification_dispatch_lock:
            while True:
                with self._event_condition:
                    if not self._event_notifications:
                        return
                    version, subscribers = self._event_notifications.popleft()
                for subscriber in subscribers:
                    try:
                        subscriber(version)
                    except Exception:
                        continue

    def event_version(self) -> int:
        """Return a monotonically increasing in-process event version."""

        with self._event_condition:
            return self._event_version

    def wait_for_event_change(self, version: int, timeout: float) -> int:
        """Wait until the event version changes or *timeout* expires (thread-safe)."""

        if timeout <= 0:
            return self.event_version()
        with self._event_condition:
            if self._event_version == version:
                self._event_condition.wait(timeout)
            return self._event_version

    def subscribe_events(self, callback: Callable[[int], None]) -> Callable[[], None]:
        """Register a thread-safe callback invoked after each appended event."""

        with self._event_condition:
            self._event_subscribers.add(callback)

        def unsubscribe() -> None:
            with self._event_condition:
                self._event_subscribers.discard(callback)

        return unsubscribe

    @classmethod
    def _insert_event(
        cls,
        conn: sqlite3.Connection,
        event: EventEnvelope,
        *,
        payload_json: str | None = None,
    ) -> None:
        serialized_payload = (
            payload_json if payload_json is not None else cls._serialize_payload(event.payload)
        )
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
                serialized_payload,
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
            conn = self._connection()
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
            conn = self._connection()
            return self._latest_seq_for_conn(conn)

    @staticmethod
    def _latest_seq_for_conn(conn: Any) -> int:
        row = conn.execute("SELECT MAX(seq) AS max_seq FROM events").fetchone()
        return int(row["max_seq"]) if row and row["max_seq"] is not None else 0

    def has_run_event(self, run_id: str, event_type: EventType) -> bool:
        """Return whether a run already has an event of ``event_type``."""

        with self._lock:
            conn = self._connection()
            row = conn.execute(
                "SELECT 1 FROM events WHERE run_id = ? AND type = ? LIMIT 1",
                (run_id, event_type.value),
            ).fetchone()
        return row is not None

    def has_terminal_event_for_run(
        self,
        run_id: str,
        event_types: Collection[EventType],
    ) -> bool:
        """Cheaply check whether a run's terminal event exists.

        Uses the ``(run_id, type, seq)`` index for normal events and falls back to
        the ``type`` index for legacy terminal events whose ``run_id`` column is
        null but whose payload carries ``run_id``.
        """

        types = tuple(event_types)
        if not types:
            return False
        type_values = tuple(event_type.value for event_type in types)
        placeholders = ",".join("?" for _ in type_values)
        with self._lock:
            conn = self._connection()
            row = conn.execute(
                f"SELECT 1 FROM events WHERE run_id = ? AND type IN ({placeholders}) LIMIT 1",
                (run_id, *type_values),
            ).fetchone()
            if row is not None:
                return True
            try:
                row = conn.execute(
                    f"SELECT 1 FROM events WHERE run_id IS NULL AND type IN ({placeholders}) "
                    "AND json_extract(payload_json, '$.run_id') = ? LIMIT 1",
                    (*type_values, run_id),
                ).fetchone()
                if row is not None:
                    return True
            except Exception:
                rows = conn.execute(
                    f"SELECT payload_json FROM events WHERE run_id IS NULL "
                    f"AND type IN ({placeholders}) ORDER BY seq DESC LIMIT 500",
                    type_values,
                ).fetchall()
                for legacy_row in rows:
                    try:
                        payload = json.loads(legacy_row["payload_json"])
                    except (TypeError, ValueError):
                        continue
                    if isinstance(payload, dict) and payload.get("run_id") == run_id:
                        return True
        return False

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

    @staticmethod
    def _projection_relevant(branch_id: str | None, event: EventEnvelope) -> bool:
        if branch_id is None:
            return event.branch_id is None
        return event.branch_id == branch_id and event.type is not EventType.BRANCH_FORKED

    def _latest_branch_fork_event(self, conn: Any, branch_id: str) -> EventEnvelope | None:
        row = conn.execute(
            "SELECT * FROM events WHERE branch_id = ? AND type = ? ORDER BY seq DESC LIMIT 1",
            (branch_id, EventType.BRANCH_FORKED.value),
        ).fetchone()
        return self._row_to_event(row) if row is not None else None

    def _build_projection(
        self,
        conn: Any,
        branch_id: str | None,
        *,
        latest_seq: int,
    ) -> _MapProjection:
        state = _MapProjection(last_seq=0)
        if branch_id is not None:
            fork_event = self._latest_branch_fork_event(conn, branch_id)
            if fork_event is not None:
                raw_map = fork_event.payload.get("map")
                if isinstance(raw_map, dict):
                    snapshot = ResearchMap.model_validate(raw_map)
                    for node in snapshot.nodes:
                        state.nodes[node.id] = node
                    for edge in snapshot.edges:
                        existing = state.edges.get(edge.id)
                        if existing is not None:
                            state._unlink_edge(existing)
                        state.edges[edge.id] = edge
                        state._link_edge(edge)
        for event in self.iter_events(batch_size=500):
            if self._projection_relevant(branch_id, event):
                state.apply_event(event)
        state.last_seq = latest_seq
        return state

    def _cache_map_projection_locked(
        self,
        key: tuple[str, str | None],
        state: _MapProjection,
    ) -> None:
        """Store one map projection and evict the least-recently-used branch."""

        self._map_cache[key] = state
        self._map_cache.move_to_end(key)
        while len(self._map_cache) > _MAP_CACHE_LIMIT:
            self._map_cache.popitem(last=False)

    def _update_map_cache_for_event(self, event: EventEnvelope) -> None:
        for key in list(self._map_cache):
            case_id, branch_id = key
            if case_id != event.case_id:
                continue
            state = self._map_cache[key]
            if state.last_seq != event.seq - 1:
                continue
            if (
                branch_id is not None
                and event.type is EventType.BRANCH_FORKED
                and event.branch_id == branch_id
            ):
                self._map_cache.pop(key, None)
                continue
            if self._projection_relevant(branch_id, event):
                try:
                    state.apply_event(event)
                except Exception:
                    self._map_cache.pop(key, None)
                    continue
            state.last_seq = event.seq

    def get_map(self, case_id: str | None = None, *, branch_id: str | None = None) -> ResearchMap:
        if case_id is None:
            case_id = self.get_case().id
        key = (case_id, branch_id)
        with self._lock:
            conn = self._connection()
            latest = self._latest_seq_for_conn(conn)
            state = self._map_cache.get(key)
            if state is not None:
                self._map_cache.move_to_end(key)
            if state is None or latest < state.last_seq:
                state = self._build_projection(conn, branch_id, latest_seq=latest)
                self._cache_map_projection_locked(key, state)
            elif latest > state.last_seq:
                try:
                    rebuild = False
                    for event in self.iter_events(after_seq=state.last_seq, batch_size=500):
                        if (
                            branch_id is not None
                            and event.type is EventType.BRANCH_FORKED
                            and event.branch_id == branch_id
                        ):
                            rebuild = True
                            break
                        if self._projection_relevant(branch_id, event):
                            state.apply_event(event)
                        state.last_seq = event.seq
                    if rebuild:
                        state = self._build_projection(conn, branch_id, latest_seq=latest)
                        self._cache_map_projection_locked(key, state)
                    elif state.last_seq < latest:
                        state.last_seq = latest
                except BaseException:
                    self._map_cache.pop(key, None)
                    raise
            return state.copy_map(case_id)

    # ---------------------------------------------------------------- evidence

    def list_evidence(self) -> list[EvidenceRecord]:
        with self._lock:
            conn = self._connection()
            rows = conn.execute("SELECT data_json FROM evidence ORDER BY rowid ASC").fetchall()
        return [EvidenceRecord.model_validate_json(row["data_json"]) for row in rows]

    def list_recent_evidence(self, limit: int = 20) -> list[EvidenceRecord]:
        """Return the most recent ``limit`` evidence rows in ascending rowid order."""

        if limit <= 0:
            return []
        with self._lock:
            conn = self._connection()
            rows = conn.execute(
                "SELECT data_json FROM evidence ORDER BY rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [EvidenceRecord.model_validate_json(row["data_json"]) for row in reversed(rows)]

    def get_cached_evidence_fingerprint(
        self,
        record: EvidenceRecord,
        *,
        file_signature: tuple[int, int, int] | None = None,
    ) -> str | None:
        """Return a cached content fingerprint for an unchanged evidence record/blob."""

        with self._lock:
            entry = self._evidence_fingerprint_cache.get(record.id)
            if entry is None:
                return None
            blob_ref, sha256, size_bytes, signature, fingerprint = entry
            if (
                blob_ref != record.blob_ref
                or sha256 != record.sha256
                or size_bytes != record.size_bytes
                or (file_signature is not None and signature != file_signature)
            ):
                self._evidence_fingerprint_cache.pop(record.id, None)
                return None
            self._evidence_fingerprint_cache.move_to_end(record.id)
            return fingerprint

    def cache_evidence_fingerprint(
        self,
        record: EvidenceRecord,
        fingerprint: str,
        *,
        file_signature: tuple[int, int, int] | None = None,
    ) -> None:
        """Persist a bounded in-memory content fingerprint cache on this store."""

        with self._lock:
            self._evidence_fingerprint_cache[record.id] = (
                record.blob_ref,
                record.sha256,
                record.size_bytes,
                file_signature,
                fingerprint,
            )
            self._evidence_fingerprint_cache.move_to_end(record.id)
            while len(self._evidence_fingerprint_cache) > _EVIDENCE_FINGERPRINT_CACHE_LIMIT:
                self._evidence_fingerprint_cache.popitem(last=False)

    def read_verified_evidence_text(self, blob_ref: str) -> str | None:
        """Read and integrity-verify an evidence blob with a bounded LRU cache.

        The cache key includes the file's mtime/size/inode signature, so a
        tampered or replaced blob forces a fresh integrity-checked read and is
        rejected by ``BlobStore.get`` when its digest no longer matches.
        """

        try:
            path = self.blobs.path(blob_ref)
            stat = path.stat()
        except (OSError, ValueError):
            with self._lock:
                self._verified_evidence_text_cache.pop(blob_ref, None)
            return None
        signature = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
        with self._lock:
            cached = self._verified_evidence_text_cache.get(blob_ref)
            if cached is not None:
                cached_signature, cached_text = cached
                if cached_signature == signature:
                    self._verified_evidence_text_cache.move_to_end(blob_ref)
                    return cached_text
                self._verified_evidence_text_cache.pop(blob_ref, None)
        try:
            raw = self.blobs.get(blob_ref)
        except (OSError, ValueError):
            with self._lock:
                self._verified_evidence_text_cache.pop(blob_ref, None)
            return None
        text = raw.decode("utf-8", errors="replace")
        try:
            after_stat = path.stat()
        except OSError:
            return text
        after_signature = (after_stat.st_mtime_ns, after_stat.st_size, after_stat.st_ino)
        if after_signature == signature:
            with self._lock:
                self._verified_evidence_text_cache[blob_ref] = (signature, text)
                self._verified_evidence_text_cache.move_to_end(blob_ref)
                while len(self._verified_evidence_text_cache) > _VERIFIED_EVIDENCE_TEXT_CACHE_LIMIT:
                    self._verified_evidence_text_cache.popitem(last=False)
        return text

    def list_evidence_page(
        self,
        *,
        after_rowid: int = 0,
        limit: int = 50,
    ) -> tuple[list[tuple[int, EvidenceRecord]], bool]:
        """Return one evidence page ordered by SQLite rowid plus has_more flag."""

        page_limit = max(1, limit)
        with self._lock:
            conn = self._connection()
            rows = conn.execute(
                "SELECT rowid, data_json FROM evidence WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
                (after_rowid, page_limit + 1),
            ).fetchall()
        has_more = len(rows) > page_limit
        page = rows[:page_limit]
        return [
            (int(row["rowid"]), EvidenceRecord.model_validate_json(row["data_json"]))
            for row in page
        ], has_more

    def get_evidence(self, evidence_id: str) -> EvidenceRecord | None:
        with self._lock:
            conn = self._connection()
            row = conn.execute(
                "SELECT data_json FROM evidence WHERE id = ?", (evidence_id,)
            ).fetchone()
        if row is None:
            return None
        return EvidenceRecord.model_validate_json(row["data_json"])

    def delete_evidence(self, evidence_id: str) -> EvidenceRecord | None:
        """Remove evidence metadata row (caller appends EVIDENCE_PRUNED audit event)."""

        with self._lock:
            conn = self._connection()
            row = conn.execute(
                "SELECT data_json FROM evidence WHERE id = ?", (evidence_id,)
            ).fetchone()
            if row is None:
                return None
            record = EvidenceRecord.model_validate_json(row["data_json"])
            try:
                conn.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))
                conn.commit()
            except BaseException:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
            self._secure_db_files_once()
            self._map_cache.clear()
            with self._lock:
                self._evidence_fingerprint_cache.pop(evidence_id, None)
                self._verified_evidence_text_cache.pop(record.blob_ref, None)
            return record

    # -------------------------------------------------------------- attachments

    def save_attachment(self, record: AttachmentRecord) -> None:
        with self._transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO attachments(id, data_json) VALUES (?, ?)",
                (record.id, record.model_dump_json()),
            )

    def get_attachment(self, attachment_id: str) -> AttachmentRecord | None:
        with self._lock:
            conn = self._connection()
            row = conn.execute(
                "SELECT data_json FROM attachments WHERE id = ?", (attachment_id,)
            ).fetchone()
        if row is None:
            return None
        return AttachmentRecord.model_validate_json(row["data_json"])

    def list_attachments(self) -> list[AttachmentRecord]:
        with self._lock:
            conn = self._connection()
            rows = conn.execute("SELECT data_json FROM attachments").fetchall()
        attachments = [AttachmentRecord.model_validate_json(row["data_json"]) for row in rows]
        return sorted(attachments, key=lambda a: a.created_at)

    # -------------------------------------------------------------------- runs

    def save_run(self, run: RunRecord) -> None:
        with self._transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO runs(id, data_json) VALUES (?, ?)",
                (run.id, run.model_dump_json()),
            )

    def get_run(self, run_id: str) -> RunRecord | None:
        with self._lock:
            conn = self._connection()
            row = conn.execute("SELECT data_json FROM runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            return None
        return RunRecord.model_validate_json(row["data_json"])

    def update_run(
        self,
        run_id: str,
        updater: Callable[[RunRecord], bool],
    ) -> tuple[RunRecord | None, bool]:
        """Atomically read-modify-write a run under the store lock.

        ``updater`` mutates the freshly loaded record and returns whether it
        should be persisted.  Concurrent cancel/approval transitions therefore
        cannot be overwritten by a stale engine save.
        """

        with self._lock:
            with self._transaction(immediate=True) as conn:
                row = conn.execute("SELECT data_json FROM runs WHERE id = ?", (run_id,)).fetchone()
                if row is None:
                    return None, False
                current = RunRecord.model_validate_json(row["data_json"])
                changed = bool(updater(current))
                if changed:
                    conn.execute(
                        "INSERT OR REPLACE INTO runs(id, data_json) VALUES (?, ?)",
                        (current.id, current.model_dump_json()),
                    )
                return current, changed

    def save_run_if_status(
        self,
        run: RunRecord,
        allowed_statuses: set[RunStatus],
    ) -> bool:
        """Save ``run`` only when the stored run is still in an allowed status."""

        with self._lock:
            with self._transaction(immediate=True) as conn:
                row = conn.execute("SELECT data_json FROM runs WHERE id = ?", (run.id,)).fetchone()
                if row is None:
                    return False
                current = RunRecord.model_validate_json(row["data_json"])
                if current.status not in allowed_statuses:
                    return False
                conn.execute(
                    "INSERT OR REPLACE INTO runs(id, data_json) VALUES (?, ?)",
                    (run.id, run.model_dump_json()),
                )
                return True

    def save_approval_if_status(
        self,
        approval: ApprovalRecord,
        allowed_statuses: set[ApprovalStatus],
    ) -> bool:
        """Save an approval decision only if it is still in an allowed status."""

        with self._lock:
            with self._transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT data_json FROM approvals WHERE id = ?", (approval.id,)
                ).fetchone()
                if row is None:
                    return False
                current = ApprovalRecord.model_validate_json(row["data_json"])
                if current.status not in allowed_statuses:
                    return False
                conn.execute(
                    "INSERT OR REPLACE INTO approvals(id, data_json) VALUES (?, ?)",
                    (approval.id, approval.model_dump_json()),
                )
                return True

    def save_approval_and_pause_run(
        self,
        approval: ApprovalRecord,
        run_id: str,
        checkpoint: dict[str, Any],
        *,
        allowed_run_statuses: set[RunStatus],
    ) -> tuple[bool, RunRecord | None]:
        """Atomically persist a pending approval and pause the owning run.

        Resolution can only observe the approval after the run is already in
        ``AWAITING_APPROVAL``, closing the resolve-before-pause race that could
        leave a run stuck awaiting approval.
        """

        with self._lock:
            with self._transaction(immediate=True) as conn:
                row = conn.execute("SELECT data_json FROM runs WHERE id = ?", (run_id,)).fetchone()
                if row is None:
                    return False, None
                current = RunRecord.model_validate_json(row["data_json"])
                if current.status not in allowed_run_statuses:
                    return False, current
                conn.execute(
                    "INSERT OR REPLACE INTO approvals(id, data_json) VALUES (?, ?)",
                    (approval.id, approval.model_dump_json()),
                )
                current.checkpoint = checkpoint
                current.status = RunStatus.AWAITING_APPROVAL
                current.error = None
                current.ended_at = None
                conn.execute(
                    "INSERT OR REPLACE INTO runs(id, data_json) VALUES (?, ?)",
                    (current.id, current.model_dump_json()),
                )
                return True, current

    def list_runs(self, *, include_checkpoint: bool = True) -> list[RunRecord]:
        with self._lock:
            conn = self._connection()
            if include_checkpoint:
                rows = conn.execute("SELECT data_json FROM runs").fetchall()
            else:
                rows = conn.execute(
                    "SELECT json_remove(data_json, '$.checkpoint') AS data_json FROM runs"
                ).fetchall()
        runs = [RunRecord.model_validate_json(row["data_json"]) for row in rows]
        return sorted(runs, key=lambda r: r.created_at, reverse=True)

    # --------------------------------------------------------------- approvals

    def save_approval(self, approval: ApprovalRecord) -> None:
        with self._transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO approvals(id, data_json) VALUES (?, ?)",
                (approval.id, approval.model_dump_json()),
            )

    def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        with self._lock:
            conn = self._connection()
            row = conn.execute(
                "SELECT data_json FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        if row is None:
            return None
        return ApprovalRecord.model_validate_json(row["data_json"])

    def list_approvals(self, status: ApprovalStatus | None = None) -> list[ApprovalRecord]:
        with self._lock:
            conn = self._connection()
            rows = conn.execute("SELECT data_json FROM approvals").fetchall()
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

    def _write_bundle_archive(
        self,
        archive: zipfile.ZipFile,
        *,
        redact_evidence: bool,
        redactor: Redactor | None,
    ) -> None:
        case = self.get_case()
        events = self.list_events()
        evidence = self.list_evidence()
        attachments = self.list_attachments()
        runs = self.list_runs()
        approvals = self.list_approvals()
        research_map = self.get_map(case.id)
        export_redactor = (redactor or Redactor.from_env()) if redact_evidence else None
        matched_rules: set[str] = set()
        if export_redactor is not None:
            redacted_case = _redact_export_value(
                export_redactor, case.model_dump(mode="json"), matched_rules
            )
            case_json = json.dumps(redacted_case, indent=2)
        else:
            case_json = case.model_dump_json(indent=2)
        archive.writestr("case.json", case_json)
        with archive.open("events.jsonl", "w") as events_handle:
            previous_hash: str | None = None
            for event in events:
                if export_redactor is not None:
                    redacted_payload = _redact_export_value(
                        export_redactor, event.payload, matched_rules
                    )
                    if not isinstance(redacted_payload, dict):
                        redacted_payload = {}
                    draft = event.model_copy(
                        update={
                            "payload": cast(dict[str, JsonValue], redacted_payload),
                            "prev_hash": previous_hash,
                        }
                    )
                    event_hash = self._event_hash(draft)
                    line_event = draft.model_copy(update={"event_hash": event_hash})
                    previous_hash = event_hash
                else:
                    line_event = event
                events_handle.write((line_event.model_dump_json() + "\n").encode("utf-8"))
        if export_redactor is not None:
            redacted_evidence = _redact_export_value(
                export_redactor,
                [item.model_dump(mode="json") for item in evidence],
                matched_rules,
            )
            evidence_json = json.dumps(redacted_evidence, indent=2)
            redacted_attachments = _redact_export_value(
                export_redactor,
                [item.model_dump(mode="json") for item in attachments],
                matched_rules,
            )
            attachments_json = json.dumps(redacted_attachments, indent=2)
            redacted_runs = _redact_export_value(
                export_redactor,
                [run.model_dump(mode="json") for run in runs],
                matched_rules,
            )
            runs_json = json.dumps(redacted_runs, indent=2)
            redacted_approvals = _redact_export_value(
                export_redactor,
                [approval.model_dump(mode="json") for approval in approvals],
                matched_rules,
            )
            approvals_json = json.dumps(redacted_approvals, indent=2)
            redacted_map = _redact_export_value(
                export_redactor, research_map.model_dump(mode="json"), matched_rules
            )
            map_json = json.dumps(redacted_map, indent=2)
            notice = _redaction_notice(list(export_redactor.rule_names), sorted(matched_rules))
        else:
            evidence_json = json.dumps(
                [item.model_dump(mode="json") for item in evidence], indent=2
            )
            attachments_json = json.dumps(
                [item.model_dump(mode="json") for item in attachments], indent=2
            )
            runs_json = json.dumps([run.model_dump(mode="json") for run in runs], indent=2)
            approvals_json = json.dumps(
                [approval.model_dump(mode="json") for approval in approvals], indent=2
            )
            map_json = research_map.model_dump_json(indent=2)
        archive.writestr("evidence.json", evidence_json)
        archive.writestr("attachments.json", attachments_json)
        archive.writestr("runs.json", runs_json)
        archive.writestr("approvals.json", approvals_json)
        archive.writestr("map.json", map_json)
        if export_redactor is not None:
            archive.writestr("REDACTION_NOTICE.txt", notice)
        else:
            for blob_path in sorted(self.blobs.blobs_dir.rglob("*")):
                if blob_path.is_symlink():
                    continue
                if blob_path.is_file():
                    rel = blob_path.relative_to(self.case_dir).as_posix()
                    with blob_path.open("rb") as source, archive.open(rel, "w") as target:
                        while True:
                            chunk = source.read(1024 * 1024)
                            if not chunk:
                                break
                            target.write(chunk)

    def export_bundle(
        self,
        *,
        redact_evidence: bool = False,
        redactor: Redactor | None = None,
    ) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            self._write_bundle_archive(archive, redact_evidence=redact_evidence, redactor=redactor)
        return buffer.getvalue()

    def export_bundle_to_file(
        self,
        output_path: Path,
        *,
        redact_evidence: bool = False,
        redactor: Redactor | None = None,
    ) -> Path:
        """Stream a bundle zip directly to a private (0600) temporary file."""

        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "wb") as handle:
                with zipfile.ZipFile(handle, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                    self._write_bundle_archive(
                        archive, redact_evidence=redact_evidence, redactor=redactor
                    )
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            try:
                target.unlink()
            except OSError:
                pass
            raise
        return target


class StoreManager:
    """Manage per-case directories under a local data root."""

    def __init__(
        self,
        data_dir: Path,
        passphrase: str | None = None,
        *,
        create: bool = True,
        verify_only: bool = False,
        data_lock: Any | None = None,
    ) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.passphrase = resolve_passphrase(passphrase)
        self.cases_dir = (
            ensure_private_dir(self.data_dir / "cases") if create else self.data_dir / "cases"
        )
        self._stores: OrderedDict[str, CaseStore] = OrderedDict()
        self._lock = threading.RLock()
        self._opens_cond = threading.Condition(self._lock)
        self._closing = False
        self._active_opens = 0
        self._active_open_threads: dict[int, int] = {}
        self._generation = 0
        self._case_generations: dict[str, int] = {}
        self.last_list_errors: list[dict[str, str]] = []
        self._verify_only = verify_only
        self._data_lock = data_lock
        _LIVE_MANAGERS.add(self)

    def __enter__(self) -> StoreManager:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self, *, force: bool | None = None) -> None:
        """Close and clear every cached case store.

        Pinned stores defer their connection close until the last pin releases.
        A manager bound to a currently held data-directory lock (service
        shutdown/restore) forces connection closure so files can be swapped and
        the lock released safely; callers can also pass ``force`` explicitly.
        """

        if force is None:
            data_lock = self._data_lock
            force = bool(data_lock is not None and getattr(data_lock, "held", False))
        with self._opens_cond:
            while self._closing:
                self._opens_cond.wait()
            self._closing = True
            try:
                own_opens = self._active_open_threads.get(threading.get_ident(), 0)
                while self._active_opens > own_opens:
                    self._opens_cond.wait()
                self._generation += 1
                self._case_generations.clear()
                stores = list(self._stores.values())
                self._stores.clear()
                for store in stores:
                    store.close(force=force)
            finally:
                self._closing = False
                self._opens_cond.notify_all()

    def invalidate(self, case_id: str | None = None, *, force: bool = False) -> None:
        """Close cached store(s) so the next access reopens from disk.

        Pinned stores stay usable until their pins release; they are removed
        from the cache immediately so new callers open a fresh store.
        """

        with self._lock:
            if case_id is None:
                self._generation += 1
                self._case_generations.clear()
                stores = list(self._stores.values())
                self._stores.clear()
            else:
                self._case_generations[case_id] = self._case_generations.get(case_id, 0) + 1
                store = self._stores.pop(case_id, None)
                stores = [store] if store is not None else []
        for store in stores:
            store.close(force=force)

    def _insert_store_locked(self, case_id: str, store: CaseStore) -> list[CaseStore]:
        """Insert a store into the bounded LRU cache and return evicted stores.

        The caller holds ``self._lock`` and closes the returned stores after
        releasing the manager lock so eviction I/O cannot stall unrelated work.
        """

        evicted: list[CaseStore] = []
        existing = self._stores.get(case_id)
        if existing is not None and existing is not store:
            self._stores.pop(case_id, None)
            evicted.append(existing)
        self._stores[case_id] = store
        self._stores.move_to_end(case_id)
        while len(self._stores) > _STORE_CACHE_LIMIT:
            _, old = self._stores.popitem(last=False)
            if old is not store:
                evicted.append(old)
        return evicted

    def _leave_open_locked(self) -> None:
        self._active_opens -= 1
        thread_id = threading.get_ident()
        remaining = self._active_open_threads.get(thread_id, 1) - 1
        if remaining:
            self._active_open_threads[thread_id] = remaining
        else:
            self._active_open_threads.pop(thread_id, None)
        self._opens_cond.notify_all()

    def event_version(self, case_id: str) -> int:
        """Return the in-process event version for a case store."""

        return self.get_store(case_id).event_version()

    def wait_for_case_event(self, case_id: str, version: int, timeout: float) -> int:
        """Wait for a case store event version change (thread-safe)."""

        return self.get_store(case_id).wait_for_event_change(version, timeout)

    def subscribe_case_events(
        self,
        case_id: str,
        callback: Callable[[int], None],
    ) -> Callable[[], None]:
        """Register an append_event callback for a case; returns unsubscribe."""

        return self.get_store(case_id).subscribe_events(callback)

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
            evicted = self._insert_store_locked(case_id, store)
        for old in evicted:
            old.close()
        return case

    def acquire_store(self, case_id: str) -> CaseStore:
        """Return a pinned case store; caller must call ``release_pin()``."""

        return self._get_store(case_id, pin=True)

    @contextmanager
    def lease_store(self, case_id: str) -> Iterator[CaseStore]:
        """Lease a pinned case store for the duration of the context."""

        store = self.acquire_store(case_id)
        try:
            yield store
        finally:
            store.release_pin()

    def get_store(self, case_id: str) -> CaseStore:
        return self._get_store(case_id, pin=False)

    def _get_store(self, case_id: str, *, pin: bool) -> CaseStore:
        self._validate_case_id(case_id)
        while True:
            cached: CaseStore | None = None
            cached_pinned = False
            generation = 0
            case_generation = 0
            with self._opens_cond:
                while self._closing:
                    self._opens_cond.wait()
                cached = self._stores.get(case_id)
                if cached is not None:
                    if cached.closed or cached.closing:
                        self._stores.pop(case_id, None)
                        cached = None
                    else:
                        self._stores.move_to_end(case_id)
                        if pin:
                            try:
                                cached.acquire_pin()
                                cached_pinned = True
                            except RuntimeError:
                                self._stores.pop(case_id, None)
                                cached = None
                generation = self._generation
                case_generation = self._case_generations.get(case_id, 0)
                if cached is None:
                    case_dir = self.case_dir(case_id)
                    if not (case_dir / "case.sqlite").exists():
                        raise KeyError(f"case not found: {case_id}")
                    self._active_opens += 1
                    thread_id = threading.get_ident()
                    self._active_open_threads[thread_id] = (
                        self._active_open_threads.get(thread_id, 0) + 1
                    )
            if cached is not None:
                if not self._verify_only:
                    try:
                        cached.ensure_schema()
                    except RuntimeError:
                        with self._lock:
                            if self._stores.get(case_id) is cached:
                                self._stores.pop(case_id, None)
                        cached.close()
                        if cached_pinned:
                            cached.release_pin()
                        continue
                with self._lock:
                    if (
                        self._stores.get(case_id) is cached
                        and not cached.closed
                        and not cached.closing
                        and self._generation == generation
                        and self._case_generations.get(case_id, 0) == case_generation
                    ):
                        self._stores.move_to_end(case_id)
                        return cached
                    if self._stores.get(case_id) is cached and (cached.closed or cached.closing):
                        self._stores.pop(case_id, None)
                if cached_pinned:
                    cached.release_pin()
                continue

            store: CaseStore | None = None
            released = False
            try:
                case_dir = self.case_dir(case_id)
                store = CaseStore(
                    case_dir,
                    passphrase=self.passphrase,
                    migrate=False,
                    verify_only=self._verify_only,
                    data_lock=self._data_lock,
                )
                if not self._verify_only:
                    store.ensure_schema()
                evicted: list[CaseStore] = []
                stale = False
                winner: CaseStore | None = None
                pinned = False
                with self._opens_cond:
                    self._leave_open_locked()
                    released = True
                    if (
                        self._generation != generation
                        or self._case_generations.get(case_id, 0) != case_generation
                    ):
                        stale = True
                    else:
                        existing = self._stores.get(case_id)
                        if existing is not None and not existing.closed and not existing.closing:
                            self._stores.move_to_end(case_id)
                            winner = existing
                        else:
                            if existing is not None:
                                self._stores.pop(case_id, None)
                                evicted.append(existing)
                            evicted.extend(self._insert_store_locked(case_id, store))
                    if not stale and pin:
                        target = winner if winner is not None else store
                        try:
                            target.acquire_pin()
                            pinned = True
                        except RuntimeError:
                            if winner is not None:
                                if self._stores.get(case_id) is winner:
                                    self._stores.pop(case_id, None)
                            stale = True
                if stale:
                    if store is not None and store is not winner:
                        store.close()
                    store = None
                    continue
                if winner is not None:
                    store.close()
                    store = None
                    if pin and pinned:
                        return winner
                    continue
                assert store is not None
                if pin and not pinned:  # pragma: no cover - defensive
                    store.close()
                    continue
                for old in evicted:
                    old.close()
                return store
            except BaseException:
                if store is not None:
                    store.close()
                raise
            finally:
                if not released:
                    with self._opens_cond:
                        self._leave_open_locked()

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

    def _cached_store_for_listing(self, case_id: str) -> CaseStore | None:
        with self._lock:
            cached = self._stores.get(case_id)
            if cached is None:
                return None
            if cached.closed:
                self._stores.pop(case_id, None)
                return None
            self._stores.move_to_end(case_id)
            return cached

    def _read_case_for_listing(
        self,
        path: Path,
    ) -> tuple[CaseRecord | None, str | None]:
        case_id = path.name
        for _attempt in range(2):
            cached = self._cached_store_for_listing(case_id)
            if cached is not None:
                try:
                    return cached.get_case(), None
                except Exception as exc:
                    if cached.closed:
                        # Concurrent invalidation closed the cached store; retry.
                        continue
                    with self._lock:
                        if self._stores.get(case_id) is cached:
                            self._stores.pop(case_id, None)
                    cached.close()
                    return None, str(exc)
            transient: CaseStore | None = None
            try:
                # Listing must stay read-only: open without running migrations;
                # get_store() migrates lazily when needed. Transient stores are
                # closed immediately so listing many cases never retains
                # connections.
                transient = CaseStore(path, passphrase=self.passphrase, migrate=False)
                return transient.get_case(), None
            except Exception as exc:
                return None, str(exc)
            finally:
                if transient is not None:
                    transient.close()
        return None, "case store was invalidated while listing"

    def list_cases_with_errors(self) -> tuple[list[CaseRecord], list[dict[str, str]]]:
        """List readable cases, returning per-case errors for corrupt stores."""

        cases: list[CaseRecord] = []
        errors: list[dict[str, str]] = []
        for path in self._case_db_entries():
            case, error = self._read_case_for_listing(path)
            if case is not None:
                cases.append(case)
            else:
                errors.append(
                    {
                        "case_id": path.name,
                        "path": str(path),
                        "error": error or "unknown case listing error",
                    }
                )
        if not cases and errors and self.passphrase is not None:
            auth_errors = [
                item["error"] for item in errors if "wrong passphrase" in item["error"].lower()
            ]
            if auth_errors:
                raise RuntimeError(auth_errors[0])
        cases.sort(key=lambda c: c.created_at, reverse=True)
        return cases, errors

    def list_cases(self) -> list[CaseRecord]:
        cases, errors = self.list_cases_with_errors()
        self.last_list_errors = errors
        return cases

    def export_case(
        self,
        case_id: str,
        *,
        redact_evidence: bool = False,
        redactor: Redactor | None = None,
    ) -> bytes:
        return self.get_store(case_id).export_bundle(
            redact_evidence=redact_evidence, redactor=redactor
        )

    def export_case_to_file(
        self,
        case_id: str,
        output_path: Path,
        *,
        redact_evidence: bool = False,
        redactor: Redactor | None = None,
    ) -> Path:
        return self.get_store(case_id).export_bundle_to_file(
            output_path, redact_evidence=redact_evidence, redactor=redactor
        )

    @staticmethod
    def _read_import_member(archive: zipfile.ZipFile, name: str) -> bytes:
        max_bytes = min(MAX_IMPORT_MEMBER_BYTES, MAX_IMPORT_UNCOMPRESSED_BYTES)
        with archive.open(name) as handle:
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"case bundle member exceeds size limit: {name}")
        return data

    @staticmethod
    def _iter_import_member_lines(archive: zipfile.ZipFile, name: str) -> Iterator[str]:
        max_bytes = min(MAX_IMPORT_MEMBER_BYTES, MAX_IMPORT_UNCOMPRESSED_BYTES)
        total = 0
        with archive.open(name) as handle:
            for raw_line in handle:
                total += len(raw_line)
                if total > max_bytes:
                    raise ValueError(f"case bundle member exceeds size limit: {name}")
                line = raw_line.decode("utf-8").strip()
                if line:
                    yield line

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

    def import_case(self, bundle: bytes | Path | str) -> CaseRecord:
        if isinstance(bundle, (Path, str)):
            bundle_path = Path(bundle)
            bundle_size = bundle_path.stat().st_size
            archive_source: Any = bundle_path
        else:
            bundle_size = len(bundle)
            archive_source = io.BytesIO(bundle)
        if bundle_size > MAX_IMPORT_BUNDLE_BYTES:
            raise ValueError(f"case bundle exceeds {MAX_IMPORT_BUNDLE_BYTES} bytes")
        created_dir = False
        case_dir: Path | None = None
        store: CaseStore | None = None
        try:
            with zipfile.ZipFile(archive_source, "r") as archive:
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
                events: list[EventEnvelope] = []
                expected_seq = 1
                expected_prev: str | None = None
                for line in self._iter_import_member_lines(archive, "events.jsonl"):
                    event = EventEnvelope.model_validate_json(line)
                    if event.case_id != case.id:
                        raise ValueError("case bundle event belongs to a different case")
                    if event.seq != expected_seq or event.prev_hash != expected_prev:
                        raise ValueError("case bundle event chain is invalid")
                    if event.event_hash != CaseStore._event_hash(event):
                        raise ValueError("case bundle event hash is invalid")
                    expected_prev = event.event_hash
                    expected_seq += 1
                    events.append(event)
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
                                f"case bundle attachments.json has duplicate id: {attachment.id}"
                            )
                        seen_attachment_ids.add(attachment.id)
                        previous = attachments.get(attachment.id)
                        if previous is not None and previous != attachment:
                            raise ValueError(
                                "case bundle attachment metadata does not match event log"
                            )
                        attachments[attachment.id] = attachment
                with store._lock:
                    conn = store._connection()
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
                    except BaseException:
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                        raise
                    store._secure_db_files_once()
                store.invalidate_map_cache()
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
                imported_blob_bytes = 0
                for name in sorted(names):
                    if not name.startswith("blobs/"):
                        continue
                    match = _IMPORT_BLOB_RE.fullmatch(name)
                    if match is None:
                        raise ValueError(f"unsafe blob path in case bundle: {name}")
                    digest = match.group(2)
                    if not name.startswith(f"blobs/sha256/{digest[:2]}/"):
                        raise ValueError(f"invalid blob path in case bundle: {name}")
                    remaining_uncompressed = MAX_IMPORT_UNCOMPRESSED_BYTES - imported_blob_bytes
                    if remaining_uncompressed <= 0:
                        raise ValueError("case bundle exceeds uncompressed size limit")
                    max_member_bytes = min(
                        MAX_IMPORT_MEMBER_BYTES,
                        MAX_IMPORT_UNCOMPRESSED_BYTES,
                        remaining_uncompressed,
                    )
                    with archive.open(name) as source:
                        try:
                            _, size_bytes, _ = store.blobs.put_stream(
                                source,
                                chunk_size=1024 * 1024,
                                max_bytes=max_member_bytes,
                                expected_sha256=digest,
                            )
                        except ValueError as exc:
                            message = str(exc)
                            if "digest mismatch" in message:
                                raise ValueError(
                                    f"blob digest mismatch in case bundle: {name}"
                                ) from exc
                            if "maximum size" in message:
                                raise ValueError(
                                    f"case bundle member exceeds size limit: {name}"
                                ) from exc
                            raise
                    imported_blob_bytes += size_bytes
                    if imported_blob_bytes > MAX_IMPORT_UNCOMPRESSED_BYTES:
                        raise ValueError("case bundle exceeds uncompressed size limit")
                    imported_blob_sizes[digest] = size_bytes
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
                    evicted = self._insert_store_locked(case.id, store)
                for old in evicted:
                    old.close()
                return case
        except BaseException as exc:
            if store is not None:
                store.close()
            if created_dir and case_dir is not None:
                shutil.rmtree(case_dir, ignore_errors=True)
            if isinstance(exc, zipfile.BadZipFile):
                raise ValueError(f"invalid case bundle: {exc}") from exc
            raise


def _invalidate_live_stores_under(data_dir: Path) -> None:
    target = Path(data_dir).expanduser().resolve()
    opening = _opening_store_ids()
    for manager in list(_LIVE_MANAGERS):
        try:
            manager_dir = manager.data_dir
            if (
                manager_dir == target
                or manager_dir.is_relative_to(target)
                or target.is_relative_to(manager_dir)
            ):
                manager.invalidate(force=True)
        except Exception:
            continue
    for store in list(_LIVE_STORES):
        try:
            if id(store) in opening:
                continue
            db_path = store.db_path.resolve()
            if db_path == target or db_path.is_relative_to(target):
                store.close(force=True)
        except Exception:
            continue


register_store_invalidator(_invalidate_live_stores_under)
