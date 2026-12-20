"""Bounded local full-text search across cases, maps, evidence, events, and reports."""

from __future__ import annotations

import heapq
import re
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


def _search_case(
    case: CaseRecord,
    store: CaseStore,
    *,
    query: str,
    query_lower: str,
    top: _TopResults,
) -> None:
    case_text = "\n".join([case.title, case.question, case.selector])
    if query_lower in case_text.lower():
        if query_lower in case.title.lower():
            snippet_source = case.title
        elif query_lower in case.question.lower():
            snippet_source = case.question
        else:
            snippet_source = case.selector
        top.add(
            _base_result(
                kind="case",
                identifier=case.id,
                case_id=case.id,
                title=case.title,
                snippet=_snippet(snippet_source, query),
                score=_score_text(case.title, case_text, query_lower),
                ref=f"/api/cases/{case.id}",
            )
        )

    research_map = store.get_map(case.id)
    for node in research_map.nodes:
        node_data = node.model_dump(mode="json")
        node_text = _flatten_text(node_data)
        if query_lower not in node_text.lower():
            continue
        title = _node_title(node, node_data)
        top.add(
            _base_result(
                kind="node",
                identifier=node.id,
                case_id=case.id,
                title=title,
                snippet=_snippet(node_text, query),
                score=_score_text(title, node_text, query_lower),
                ref=str(node_data.get("kind") or "node"),
            )
        )

    for edge in research_map.edges:
        edge_data = edge.model_dump(mode="json")
        edge_text = _flatten_text(edge_data)
        if query_lower not in edge_text.lower():
            continue
        title = _edge_title(edge)
        top.add(
            _base_result(
                kind="edge",
                identifier=edge.id,
                case_id=case.id,
                title=title,
                snippet=_snippet(edge_text, query),
                score=_score_text(title, edge_text, query_lower),
                ref=edge.kind.value,
            )
        )

    for record in store.list_evidence():
        metadata_text = _flatten_text(record.model_dump(mode="json"))
        raw_text = _read_evidence_prefix(store, record)
        combined = f"{metadata_text}\n{raw_text}" if raw_text else metadata_text
        if query_lower not in combined.lower():
            continue
        snippet_source = raw_text if raw_text and query_lower in raw_text.lower() else metadata_text
        top.add(
            _base_result(
                kind="evidence",
                identifier=record.id,
                case_id=case.id,
                title=record.source_url,
                snippet=_snippet(snippet_source, query),
                score=_score_text(record.source_url, combined, query_lower),
                ref=record.source_url,
            )
        )

    for event in store.iter_events(batch_size=EVENT_SCAN_BATCH_SIZE):
        payload_text = _flatten_text(event.payload)
        if event.type is EventType.REPORT_GENERATED:
            raw_report_id = event.payload.get("report_id")
            report_id = str(raw_report_id) if raw_report_id else event.id
            title = f"Report {report_id}"
            body_text = f"{event.type.value}\n{payload_text}"
            if query_lower not in f"{title}\n{body_text}".lower():
                continue
            snippet_source = payload_text if query_lower in payload_text.lower() else title
            top.add(
                _base_result(
                    kind="report",
                    identifier=report_id,
                    case_id=case.id,
                    title=title,
                    snippet=_snippet(snippet_source, query),
                    score=_score_text(title, body_text, query_lower),
                    seq=event.seq,
                    ref=EventType.REPORT_GENERATED.value,
                )
            )
            continue
        body_text = f"{event.type.value}\n{payload_text}"
        if query_lower not in body_text.lower():
            continue
        snippet_source = (
            payload_text if query_lower in payload_text.lower() else event.type.value
        )
        top.add(
            _base_result(
                kind="event",
                identifier=event.id,
                case_id=case.id,
                title=event.type.value,
                snippet=_snippet(snippet_source, query),
                score=_score_text(event.type.value, body_text, query_lower),
                seq=event.seq,
                ref=event.type.value,
            )
        )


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
    top = _TopResults(keep=offset + limit)

    if case_id is not None:
        store = manager.get_store(case_id)
        pairs: list[tuple[CaseRecord, CaseStore]] = [(store.get_case(), store)]
    else:
        pairs = []
        for case in manager.list_cases():
            try:
                store = manager.get_store(case.id)
            except KeyError:
                continue
            pairs.append((case, store))

    for case, store in pairs:
        _search_case(case, store, query=cleaned, query_lower=query_lower, top=top)

    return {
        "query": cleaned,
        "case_id": case_id,
        "total": top.total,
        "results": top.page(offset=offset, limit=limit),
    }
