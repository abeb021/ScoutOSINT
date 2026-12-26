"""Bounded local full-text search across cases, maps, evidence, events, and reports."""

from __future__ import annotations

import copy
import heapq
import re
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .domain.case import CaseRecord
from .domain.events import EventType
from .domain.evidence import EvidenceRecord
from .domain.research_map import ResearchEdge, ResearchNode
from .store.case_store import CaseStore, StoreManager

MIN_QUERY_LENGTH = 1
MAX_QUERY_LENGTH = 200
DEFAULT_SEARCH_LIMIT = 30
MAX_SEARCH_LIMIT = 100
MAX_SEARCH_OFFSET = 10_000
MAX_SNIPPET_CHARS = 240
MAX_EVIDENCE_SCAN_BYTES = 64 * 1024
EVENT_SCAN_BATCH_SIZE = 250

# Search caches are process-local, bounded, and validated against per-case
# revisions so repeated queries stay fast without hiding case mutations.
MAX_CACHED_CORPORA = 64
MAX_CACHED_CORPUS_CHARS = 4 * 1024 * 1024
MAX_CACHED_REVISIONS = 256
MAX_CACHED_PREFIX_ENTRIES = 512
MAX_CACHED_PREFIX_CHARS = 4 * 1024 * 1024
MAX_QUERY_CACHE_ENTRIES = 256
MAX_QUERY_CACHE_CHARS = 2 * 1024 * 1024
SEARCH_CACHE_TTL_SECONDS = 60.0

KIND_ORDER = {
    "case": 0,
    "node": 1,
    "edge": 2,
    "evidence": 3,
    "event": 4,
    "report": 5,
}

_SKIP_EVIDENCE_CONTENT_TYPES = (
    "image/",
    "audio/",
    "video/",
    "application/pdf",
    "application/octet-stream",
    "application/zip",
    "application/gzip",
    "font/",
)


class _MaxKey:
    __slots__ = ("key",)

    def __init__(self, key: tuple[Any, ...]) -> None:
        self.key = key

    def __lt__(self, other: _MaxKey) -> bool:
        return bool(self.key > other.key)


class _TopResults:
    """Retain only the top ``keep`` ranked results in bounded memory."""

    def __init__(self, *, keep: int) -> None:
        self.keep = keep
        self.total = 0
        self._counter = 0
        self._heap: list[tuple[_MaxKey, dict[str, Any]]] = []

    def add(self, result: dict[str, Any]) -> None:
        score = int(result.get("score") or 0)
        seq = result.get("seq")
        seq_key = int(seq) if isinstance(seq, int) else -1
        key = (
            -score,
            KIND_ORDER.get(str(result.get("kind")), 99),
            str(result.get("case_id") or ""),
            seq_key,
            str(result.get("id") or ""),
            self._counter,
        )
        self._counter += 1
        self.total += 1
        if len(self._heap) < self.keep:
            heapq.heappush(self._heap, (_MaxKey(key), result))
            return
        if self._heap and key < self._heap[0][0].key:
            heapq.heapreplace(self._heap, (_MaxKey(key), result))

    def page(self, *, offset: int, limit: int) -> list[dict[str, Any]]:
        ordered = sorted(self._heap, key=lambda pair: pair[0].key)
        return [result for _, result in ordered[offset : offset + limit]]


def _flatten_text(value: Any, *, limit: int = 16_384) -> str:
    parts: list[str] = []
    size = 0

    def visit(item: Any) -> None:
        nonlocal size
        if size >= limit:
            return
        if isinstance(item, str):
            cleaned = item.strip()
            if cleaned:
                parts.append(cleaned[: limit - size])
                size += len(cleaned)
        elif isinstance(item, bool) or item is None:
            return
        elif isinstance(item, (int, float)):
            text = str(item)
            parts.append(text)
            size += len(text)
        elif isinstance(item, dict):
            for nested in item.values():
                visit(nested)
        elif isinstance(item, (list, tuple)):
            for nested in item:
                visit(nested)

    visit(value)
    return "\n".join(parts)


def _score_text(title: str, body: str, query_lower: str) -> int:
    title_hits = title.lower().count(query_lower)
    body_hits = body.lower().count(query_lower)
    return min(title_hits, 20) * 5 + min(body_hits, 50)


def _snippet(text: str, query: str) -> str:
    collapsed = " ".join(text.split())
    if not collapsed:
        return ""
    match = re.search(re.escape(query), collapsed, re.IGNORECASE)
    if match is None:
        suffix = "..." if len(collapsed) > MAX_SNIPPET_CHARS else ""
        return collapsed[:MAX_SNIPPET_CHARS] + suffix
    match_len = match.end() - match.start()
    context_before = max(0, (MAX_SNIPPET_CHARS - match_len) // 2)
    start = max(0, match.start() - context_before)
    end = min(len(collapsed), start + MAX_SNIPPET_CHARS)
    if end - start < MAX_SNIPPET_CHARS:
        start = max(0, end - MAX_SNIPPET_CHARS)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(collapsed) else ""
    return prefix + collapsed[start:end] + suffix


def _node_title(node: ResearchNode, data: dict[str, Any]) -> str:
    kind = str(data.get("kind") or getattr(node, "kind", "node"))
    field_by_kind = {
        "question": "question",
        "hypothesis": "statement",
        "lead": "description",
        "entity": "name",
        "evidence": "summary",
        "finding": "claim",
        "contradiction": "description",
        "gap": "question",
        "report": "title",
    }
    field = field_by_kind.get(kind)
    value = data.get(field) if field else None
    if isinstance(value, str) and value.strip():
        return value.strip()
    if kind == "evidence":
        return f"Evidence {data.get('evidence_id') or data.get('id')}"
    return f"{kind} {data.get('id')}"


def _edge_title(edge: ResearchEdge) -> str:
    return f"{edge.kind.value}: {edge.source_id} -> {edge.target_id}"


def _read_evidence_prefix(store: CaseStore, record: EvidenceRecord) -> str:
    content_type = record.content_type.lower()
    if any(marker in content_type for marker in _SKIP_EVIDENCE_CONTENT_TYPES):
        return ""
    try:
        path: Path = store.blobs.path(record.blob_ref)
        with path.open("rb") as handle:
            raw = handle.read(MAX_EVIDENCE_SCAN_BYTES)
    except (OSError, ValueError):
        return ""
    decoded = raw.decode("utf-8", errors="replace")
    if "\x00" in decoded[:1024]:
        return ""
    return decoded


def _path_signature(path: Path) -> tuple[int, int] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return (int(stat.st_size), int(stat.st_mtime_ns))


def _cached_evidence_prefix(
    cache: _SearchCache,
    store: CaseStore,
    record: EvidenceRecord,
) -> str:
    content_type = record.content_type.lower()
    if any(marker in content_type for marker in _SKIP_EVIDENCE_CONTENT_TYPES):
        return ""
    try:
        path = store.blobs.path(record.blob_ref)
    except ValueError:
        return ""
    signature = _path_signature(path)
    if signature is None:
        return _read_evidence_prefix(store, record)
    key = (str(path), record.blob_ref, signature[0], signature[1])
    cached = cache.get_prefix(key)
    if cached is not None:
        return cached
    text = _read_evidence_prefix(store, record)
    cache.put_prefix(key, text)
    return text


@dataclass(slots=True)
class _SearchDoc:
    kind: str
    identifier: str
    title: str
    ref: str
    score_title_lower: str
    score_body_lower: str
    match_lower: str
    snippet_fallback: str
    snippet_candidates: tuple[tuple[str, str], ...]
    seq: int | None = None


@dataclass(slots=True)
class _CaseCorpus:
    docs: tuple[_SearchDoc, ...]
    chars: int


@dataclass(slots=True)
class _CorpusEntry:
    revision: tuple[Any, ...]
    store_ref: weakref.ReferenceType[CaseStore]
    corpus: _CaseCorpus


@dataclass(slots=True)
class _RevisionEntry:
    store_ref: weakref.ReferenceType[CaseStore]
    fingerprint: tuple[Any, ...]
    revision: tuple[Any, ...]


@dataclass(slots=True)
class _QueryEntry:
    expires_at: float
    response: dict[str, Any]
    chars: int


def _doc_chars(doc: _SearchDoc) -> int:
    total = (
        len(doc.kind)
        + len(doc.identifier)
        + len(doc.title)
        + len(doc.ref)
        + len(doc.score_title_lower)
        + len(doc.score_body_lower)
        + len(doc.match_lower)
        + len(doc.snippet_fallback)
    )
    for lower, text in doc.snippet_candidates:
        total += len(lower) + len(text)
    return total


def _approx_chars(value: Any) -> int:
    if isinstance(value, str):
        return len(value)
    if isinstance(value, dict):
        return sum(len(str(key)) + _approx_chars(item) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return sum(_approx_chars(item) for item in value)
    return 8


class _SearchCache:
    """Bounded, thread-safe caches scoped to one ``StoreManager``."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.max_corpora = MAX_CACHED_CORPORA
        self.max_corpus_chars = MAX_CACHED_CORPUS_CHARS
        self.max_prefix_entries = MAX_CACHED_PREFIX_ENTRIES
        self.max_prefix_chars = MAX_CACHED_PREFIX_CHARS
        self.max_query_entries = MAX_QUERY_CACHE_ENTRIES
        self.max_query_chars = MAX_QUERY_CACHE_CHARS
        self.max_revisions = MAX_CACHED_REVISIONS
        self.ttl_seconds = SEARCH_CACHE_TTL_SECONDS
        self.corpora: OrderedDict[str, _CorpusEntry] = OrderedDict()
        self.corpus_chars = 0
        self.revisions: OrderedDict[str, _RevisionEntry] = OrderedDict()
        self._revision_counter = 0
        self.prefixes: OrderedDict[tuple[str, str, int, int], str] = OrderedDict()
        self.prefix_chars = 0
        self.queries: OrderedDict[tuple[Any, ...], _QueryEntry] = OrderedDict()
        self.query_chars = 0

    def get_prefix(self, key: tuple[str, str, int, int]) -> str | None:
        with self.lock:
            value = self.prefixes.get(key)
            if value is None:
                return None
            self.prefixes.move_to_end(key)
            return value

    def put_prefix(self, key: tuple[str, str, int, int], value: str) -> None:
        if len(value) > self.max_prefix_chars:
            return
        with self.lock:
            previous = self.prefixes.pop(key, None)
            if previous is not None:
                self.prefix_chars -= len(previous)
            while self.prefixes and (
                len(self.prefixes) >= self.max_prefix_entries
                or self.prefix_chars + len(value) > self.max_prefix_chars
            ):
                _, evicted = self.prefixes.popitem(last=False)
                self.prefix_chars -= len(evicted)
            self.prefixes[key] = value
            self.prefix_chars += len(value)

    def resolve_revision(
        self,
        case_id: str,
        store: CaseStore,
        fingerprint: tuple[Any, ...],
    ) -> tuple[Any, ...]:
        with self.lock:
            entry = self.revisions.get(case_id)
            if (
                entry is not None
                and entry.store_ref() is store
                and entry.fingerprint == fingerprint
            ):
                self.revisions.move_to_end(case_id)
                return entry.revision
            self._revision_counter += 1
            revision = (*fingerprint, self._revision_counter)
            self.revisions.pop(case_id, None)
            self.revisions[case_id] = _RevisionEntry(
                store_ref=weakref.ref(store),
                fingerprint=fingerprint,
                revision=revision,
            )
            while len(self.revisions) > self.max_revisions:
                self.revisions.popitem(last=False)
            return revision

    def get_corpus(
        self,
        case_id: str,
        store: CaseStore,
        revision: tuple[Any, ...],
    ) -> _CaseCorpus | None:
        with self.lock:
            entry = self.corpora.get(case_id)
            if entry is None:
                return None
            if entry.revision != revision or entry.store_ref() is not store:
                self.corpora.pop(case_id, None)
                self.corpus_chars -= entry.corpus.chars
                return None
            self.corpora.move_to_end(case_id)
            return entry.corpus

    def put_corpus(
        self,
        case_id: str,
        store: CaseStore,
        revision: tuple[Any, ...],
        corpus: _CaseCorpus,
    ) -> None:
        if corpus.chars > self.max_corpus_chars:
            return
        with self.lock:
            previous = self.corpora.pop(case_id, None)
            if previous is not None:
                self.corpus_chars -= previous.corpus.chars
            while self.corpora and (
                len(self.corpora) >= self.max_corpora
                or self.corpus_chars + corpus.chars > self.max_corpus_chars
            ):
                _, evicted = self.corpora.popitem(last=False)
                self.corpus_chars -= evicted.corpus.chars
            self.corpora[case_id] = _CorpusEntry(
                revision=revision,
                store_ref=weakref.ref(store),
                corpus=corpus,
            )
            self.corpus_chars += corpus.chars

    def get_query(self, key: tuple[Any, ...]) -> dict[str, Any] | None:
        with self.lock:
            entry = self.queries.get(key)
            if entry is None:
                return None
            if entry.expires_at <= time.monotonic():
                self.queries.pop(key, None)
                self.query_chars -= entry.chars
                return None
            self.queries.move_to_end(key)
            return copy.deepcopy(entry.response)

    def put_query(self, key: tuple[Any, ...], response: dict[str, Any]) -> None:
        stored = copy.deepcopy(response)
        chars = _approx_chars(stored)
        if chars > self.max_query_chars:
            return
        now = time.monotonic()
        with self.lock:
            previous = self.queries.pop(key, None)
            if previous is not None:
                self.query_chars -= previous.chars
            while self.queries and (
                len(self.queries) >= self.max_query_entries
                or self.query_chars + chars > self.max_query_chars
            ):
                _, evicted = self.queries.popitem(last=False)
                self.query_chars -= evicted.chars
            self.queries[key] = _QueryEntry(
                expires_at=now + self.ttl_seconds,
                response=stored,
                chars=chars,
            )
            self.query_chars += chars


_MANAGER_CACHES: weakref.WeakKeyDictionary[StoreManager, _SearchCache] = weakref.WeakKeyDictionary()
_MANAGER_CACHES_LOCK = threading.Lock()


def _cache_for(manager: StoreManager) -> _SearchCache:
    with _MANAGER_CACHES_LOCK:
        cache = _MANAGER_CACHES.get(manager)
        if cache is None:
            cache = _SearchCache()
            _MANAGER_CACHES[manager] = cache
        return cache


def clear_search_cache(manager: StoreManager) -> None:
    """Drop all cached search corpora/results for a store manager."""

    with _MANAGER_CACHES_LOCK:
        cache = _MANAGER_CACHES.pop(manager, None)
    if cache is not None:
        with cache.lock:
            cache.corpora.clear()
            cache.corpus_chars = 0
            cache.revisions.clear()
            cache.prefixes.clear()
            cache.prefix_chars = 0
            cache.queries.clear()
            cache.query_chars = 0


def _db_file_signature(path: Path) -> tuple[int, int, int] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return (int(stat.st_size), int(stat.st_mtime_ns), int(stat.st_ino))


def _case_revision(
    store: CaseStore,
    case: CaseRecord,
    cache: _SearchCache | None = None,
) -> tuple[Any, ...]:
    """Return a cheap incremental fingerprint covering every input search reads.

    Instead of scanning evidence/attachment rows (and their JSON lengths), this
    combines the in-process event version, the indexed event sequence, SQLite's
    connection-local ``data_version`` change counter, and database/WAL file
    signatures. Mutations from this connection, another connection, or a direct
    SQL edit all change at least one of these cheap signals.
    """

    db_path = store.db_path
    wal_path = Path(f"{db_path}-wal")
    with store._lock:
        latest_seq = store.latest_seq()
        event_version = store.event_version()
        conn = store._connection()
        row = conn.execute("PRAGMA data_version").fetchone()
        data_version = int(row[0]) if row is not None else 0
        total_changes = int(getattr(conn, "total_changes", 0))
    fingerprint = (
        case.id,
        case.title,
        case.question,
        case.selector,
        event_version,
        latest_seq,
        data_version,
        total_changes,
        _db_file_signature(db_path),
        _db_file_signature(wal_path),
    )
    if cache is None:
        return fingerprint
    return cache.resolve_revision(case.id, store, fingerprint)


def _iter_docs(
    case: CaseRecord,
    store: CaseStore,
    cache: _SearchCache,
) -> Iterator[_SearchDoc]:
    case_text = "\n".join([case.title, case.question, case.selector])
    case_text_lower = case_text.lower()
    title_lower = case.title.lower()
    question_lower = case.question.lower()
    yield _SearchDoc(
        kind="case",
        identifier=case.id,
        title=case.title,
        ref=f"/api/cases/{case.id}",
        score_title_lower=title_lower,
        score_body_lower=case_text_lower,
        match_lower=case_text_lower,
        snippet_fallback=case.selector,
        snippet_candidates=(
            (title_lower, case.title),
            (question_lower, case.question),
        ),
    )

    research_map = store.get_map(case.id)
    for node in research_map.nodes:
        node_data = node.model_dump(mode="json")
        node_text = _flatten_text(node_data)
        node_text_lower = node_text.lower()
        title = _node_title(node, node_data)
        yield _SearchDoc(
            kind="node",
            identifier=node.id,
            title=title,
            ref=str(node_data.get("kind") or "node"),
            score_title_lower=title.lower(),
            score_body_lower=node_text_lower,
            match_lower=node_text_lower,
            snippet_fallback=node_text,
            snippet_candidates=(),
        )

    for edge in research_map.edges:
        edge_data = edge.model_dump(mode="json")
        edge_text = _flatten_text(edge_data)
        edge_text_lower = edge_text.lower()
        title = _edge_title(edge)
        yield _SearchDoc(
            kind="edge",
            identifier=edge.id,
            title=title,
            ref=edge.kind.value,
            score_title_lower=title.lower(),
            score_body_lower=edge_text_lower,
            match_lower=edge_text_lower,
            snippet_fallback=edge_text,
            snippet_candidates=(),
        )

    for record in store.list_evidence():
        metadata_text = _flatten_text(record.model_dump(mode="json"))
        raw_text = _cached_evidence_prefix(cache, store, record)
        raw_lower = raw_text.lower() if raw_text else ""
        combined = f"{metadata_text}\n{raw_text}" if raw_text else metadata_text
        combined_lower = combined.lower()
        candidates = ((raw_lower, raw_text),) if raw_text else ()
        yield _SearchDoc(
            kind="evidence",
            identifier=record.id,
            title=record.source_url,
            ref=record.source_url,
            score_title_lower=record.source_url.lower(),
            score_body_lower=combined_lower,
            match_lower=combined_lower,
            snippet_fallback=metadata_text,
            snippet_candidates=candidates,
        )

    for event in store.iter_events(batch_size=EVENT_SCAN_BATCH_SIZE):
        payload_text = _flatten_text(event.payload)
        payload_lower = payload_text.lower()
        if event.type is EventType.REPORT_GENERATED:
            raw_report_id = event.payload.get("report_id")
            report_id = str(raw_report_id) if raw_report_id else event.id
            title = f"Report {report_id}"
            body_text = f"{event.type.value}\n{payload_text}"
            yield _SearchDoc(
                kind="report",
                identifier=report_id,
                title=title,
                ref=event.type.value,
                score_title_lower=title.lower(),
                score_body_lower=body_text.lower(),
                match_lower=f"{title}\n{body_text}".lower(),
                snippet_fallback=title,
                snippet_candidates=((payload_lower, payload_text),),
                seq=event.seq,
            )
            continue
        body_text = f"{event.type.value}\n{payload_text}"
        body_lower = body_text.lower()
        yield _SearchDoc(
            kind="event",
            identifier=event.id,
            title=event.type.value,
            ref=event.type.value,
            score_title_lower=event.type.value.lower(),
            score_body_lower=body_lower,
            match_lower=body_lower,
            snippet_fallback=event.type.value,
            snippet_candidates=((payload_lower, payload_text),),
            seq=event.seq,
        )


def _build_corpus(
    case: CaseRecord,
    store: CaseStore,
    cache: _SearchCache,
    *,
    max_chars: int,
) -> _CaseCorpus | None:
    docs: list[_SearchDoc] = []
    chars = 0
    for doc in _iter_docs(case, store, cache):
        chars += _doc_chars(doc)
        if chars > max_chars:
            return None
        docs.append(doc)
    return _CaseCorpus(docs=tuple(docs), chars=chars)


def _corpus_for_case(
    cache: _SearchCache,
    case: CaseRecord,
    store: CaseStore,
    expected_revision: tuple[Any, ...],
) -> tuple[_CaseCorpus | None, tuple[Any, ...]]:
    cached = cache.get_corpus(case.id, store, expected_revision)
    if cached is not None:
        return cached, expected_revision
    revision = expected_revision
    for attempt in range(2):
        corpus = _build_corpus(
            case,
            store,
            cache,
            max_chars=cache.max_corpus_chars,
        )
        after = _case_revision(store, case, cache)
        if after == revision:
            if corpus is not None:
                cache.put_corpus(case.id, store, revision, corpus)
            return corpus, revision
        revision = after
        if attempt == 1:
            return corpus, revision
    raise AssertionError("unreachable")


def _search_doc(
    doc: _SearchDoc,
    case_id: str,
    *,
    query: str,
    query_lower: str,
    top: _TopResults,
) -> None:
    if query_lower not in doc.match_lower:
        return
    snippet_source = doc.snippet_fallback
    for candidate_lower, candidate_text in doc.snippet_candidates:
        if query_lower in candidate_lower:
            snippet_source = candidate_text
            break
    score = min(doc.score_title_lower.count(query_lower), 20) * 5 + min(
        doc.score_body_lower.count(query_lower), 50
    )
    top.add(
        _base_result(
            kind=doc.kind,
            identifier=doc.identifier,
            case_id=case_id,
            title=doc.title,
            snippet=_snippet(snippet_source, query),
            score=score,
            seq=doc.seq,
            ref=doc.ref,
        )
    )


def _search_corpus(
    corpus: _CaseCorpus,
    case_id: str,
    *,
    query: str,
    query_lower: str,
    top: _TopResults,
) -> None:
    for doc in corpus.docs:
        _search_doc(doc, case_id, query=query, query_lower=query_lower, top=top)


def _search_case_streaming(
    case: CaseRecord,
    store: CaseStore,
    cache: _SearchCache,
    *,
    query: str,
    query_lower: str,
    top: _TopResults,
) -> None:
    for doc in _iter_docs(case, store, cache):
        _search_doc(doc, case.id, query=query, query_lower=query_lower, top=top)


def _base_result(
    *,
    kind: str,
    identifier: str,
    case_id: str,
    title: str,
    snippet: str,
    score: int,
    seq: int | None = None,
    ref: str | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "kind": kind,
        "id": identifier,
        "case_id": case_id,
        "title": title,
        "snippet": snippet,
        "score": score,
    }
    if seq is not None:
        result["seq"] = seq
    if ref is not None:
        result["ref"] = ref
    return result


def search_cases(
    manager: StoreManager,
    *,
    query: str,
    case_id: str | None = None,
    limit: int = DEFAULT_SEARCH_LIMIT,
    offset: int = 0,
) -> dict[str, Any]:
    """Search local case data with validated bounds and deterministic ranking."""

    if not isinstance(query, str):
        raise ValueError("query must be a string")
    cleaned = query.strip()
    if len(cleaned) < MIN_QUERY_LENGTH:
        raise ValueError("query must not be empty")
    if len(cleaned) > MAX_QUERY_LENGTH:
        raise ValueError(f"query must be at most {MAX_QUERY_LENGTH} characters")
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit < 1
        or limit > MAX_SEARCH_LIMIT
    ):
        raise ValueError(f"limit must be between 1 and {MAX_SEARCH_LIMIT}")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be >= 0")
    if offset > MAX_SEARCH_OFFSET:
        raise ValueError(f"offset must be <= {MAX_SEARCH_OFFSET}")

    query_lower = cleaned.lower()

    cache = _cache_for(manager)
    scope_revisions: list[tuple[str, tuple[Any, ...]]] = []
    cases: list[CaseRecord] = []
    if case_id is not None:
        with manager.lease_store(case_id) as store:
            case = store.get_case()
            revision = _case_revision(store, case, cache)
        cases.append(case)
        scope_revisions.append((case.id, revision))
    else:
        for case in manager.list_cases():
            try:
                with manager.lease_store(case.id) as store:
                    revision = _case_revision(store, case, cache)
            except KeyError:
                continue
            cases.append(case)
            scope_revisions.append((case.id, revision))

    cache_key = (
        tuple(scope_revisions),
        case_id,
        cleaned,
        limit,
        offset,
    )
    cached_response = cache.get_query(cache_key)
    if cached_response is not None:
        return cached_response

    top = _TopResults(keep=offset + limit)
    cacheable = True
    revisions_by_case = dict(scope_revisions)
    for case in cases:
        try:
            with manager.lease_store(case.id) as store:
                revision = revisions_by_case[case.id]
                corpus, actual_revision = _corpus_for_case(cache, case, store, revision)
                if actual_revision != revision:
                    cacheable = False
                if corpus is None:
                    _search_case_streaming(
                        case,
                        store,
                        cache,
                        query=cleaned,
                        query_lower=query_lower,
                        top=top,
                    )
                    continue
                _search_corpus(
                    corpus,
                    case.id,
                    query=cleaned,
                    query_lower=query_lower,
                    top=top,
                )
        except KeyError:
            continue

    response = {
        "query": cleaned,
        "case_id": case_id,
        "total": top.total,
        "results": top.page(offset=offset, limit=limit),
    }
    if cacheable:
        cache.put_query(cache_key, response)
    return response
