"""Watchlist validation, deterministic fingerprinting, and change diffing."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any, cast

from pydantic import JsonValue

from ..domain.events import EventEnvelope, EventType
from ..domain.research_map import EntityNode, FindingNode
from ..security.url_safety import assess_url
from ..store.case_store import CaseStore

_HTTP_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_URL_SCHEME_RE = re.compile(
    r"^(?:https?|javascript|data|file|ftp|mailto|vbscript|blob):", re.IGNORECASE
)

# Keys that describe check-time metadata or transient provider conditions rather than
# the durable content of a snapshot entry. They must never make a watchlist look changed.
GLOBAL_VOLATILE_FIELDS: frozenset[str] = frozenset(
    {
        "checked_at",
        "fetched_at",
        "retrieved_at",
        "last_checked_at",
        "last_fetched_at",
        "last_updated_at",
        "created_at",
        "updated_at",
        "timestamp",
        "observed_at",
        "seen_at",
        "response_time_ms",
        "latency",
        "latency_ms",
        "duration_ms",
        "elapsed_ms",
        "time_ms",
        "reachable",
        "archive_count",
        "row_count",
        "page_count",
        "result_count",
        "record_count",
        "retry_count",
        "retries",
        "cached",
        "cache_hit",
        "etag",
        "last_modified",
        "request_id",
        "tool_call_id",
        "run_id",
        "http_status",
        "status_code",
    }
)

# Additional volatile keys scoped to a snapshot entry kind. Finding/entity/evidence
# records may gain provider "data" fields later; these check-time values stay excluded.
FINDING_VOLATILE_FIELDS: dict[str, frozenset[str]] = {
    "finding": frozenset(
        {
            "analyst_note_updated_at",
            "confidence_updated_at",
            "last_evaluated_at",
            "reviewed_at",
            "source_checked_at",
            "model_run_id",
            "score",
            "rank",
        }
    ),
    "entity": frozenset(
        {
            "first_seen_at",
            "last_seen_at",
            "last_active_at",
            "profile_checked_at",
            "platforms_checked_at",
            "followers_count",
            "following_count",
            "post_count",
        }
    ),
    "evidence": frozenset(
        {
            "response_headers",
            "cache_age_seconds",
            "content_length_reported",
        }
    ),
}

# Backwards/forwards-friendly aliases for callers that want a descriptive constant.
VOLATILE_WATCHLIST_FIELDS = GLOBAL_VOLATILE_FIELDS
KIND_VOLATILE_FIELDS = FINDING_VOLATILE_FIELDS

_MAX_UNAVAILABLE_SOURCES = 32
_MAX_SOURCE_IDENTIFIER_CHARS = 200
_MAX_SUPPRESSED_IDS = 100


def validate_watchlist_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned:
        raise ValueError("watchlist name must not be empty")
    if len(cleaned) > 200:
        raise ValueError("watchlist name must be at most 200 characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise ValueError("watchlist name must not contain control characters")
    return cleaned


def validate_watchlist_selector(selector: str) -> str:
    cleaned = selector.strip()
    if not cleaned:
        raise ValueError("watchlist selector must not be empty")
    if len(cleaned) > 512:
        raise ValueError("watchlist selector must be at most 512 characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise ValueError("watchlist selector must not contain control characters")
    if "://" in cleaned or _URL_SCHEME_RE.match(cleaned):
        if not _HTTP_URL_RE.match(cleaned):
            raise ValueError("watchlist selector URL must use http or https")
        assessment = assess_url(cleaned)
        if assessment.risk_level == "blocked":
            reasons = "; ".join(assessment.reasons) or "unsafe URL"
            raise ValueError(f"unsafe watchlist selector URL: {reasons}")
    return cleaned


def validate_watchlist_question(question: str) -> str:
    cleaned = question.strip()
    if not cleaned:
        raise ValueError("watchlist question must not be empty")
    if len(cleaned) > 4000:
        raise ValueError("watchlist question must be at most 4000 characters")
    if "\x00" in cleaned:
        raise ValueError("watchlist question must not contain NUL characters")
    return cleaned


def strip_volatile_fields(value: Any, *, kind: str | None = None) -> Any:
    """Recursively remove volatile check-time keys from a snapshot value."""

    kind_fields = FINDING_VOLATILE_FIELDS.get(kind or "", frozenset())
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for raw_key, raw_value in value.items():
            key = str(raw_key)
            if key in GLOBAL_VOLATILE_FIELDS or key in kind_fields:
                continue
            cleaned[key] = strip_volatile_fields(raw_value, kind=kind)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [strip_volatile_fields(item, kind=kind) for item in value]
    return value


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def canonicalize_snapshot_value(value: Any, *, kind: str | None = None) -> Any:
    """Return a canonical, order-independent copy with volatile fields removed."""

    cleaned = strip_volatile_fields(value, kind=kind)
    if isinstance(cleaned, dict):
        return {
            key: canonicalize_snapshot_value(cleaned[key], kind=kind) for key in sorted(cleaned)
        }
    if isinstance(cleaned, list):
        items = [canonicalize_snapshot_value(item, kind=kind) for item in cleaned]
        if all(isinstance(item, str) for item in items):
            return sorted(items)
        return sorted(items, key=_canonical_json)
    return cleaned


def _canonicalize_snapshot(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    section_kinds = {
        "evidence": "evidence",
        "findings": "finding",
        "entities": "entity",
    }
    canonical: dict[str, Any] = {}
    for raw_key, value in snapshot.items():
        key = str(raw_key)
        if key in GLOBAL_VOLATILE_FIELDS:
            continue
        kind = section_kinds.get(key)
        if kind is not None and isinstance(value, list):
            canonical[key] = canonicalize_snapshot_value(value, kind=kind)
        else:
            canonical[key] = canonicalize_snapshot_value(value)
    return canonical


def build_watchlist_snapshot(store: CaseStore, case_id: str) -> tuple[dict[str, JsonValue], str]:
    """Build a deterministic snapshot and SHA-256 fingerprint for a case state."""

    case = store.get_case()
    evidence = sorted(store.list_evidence(), key=lambda item: item.id)
    research_map = store.get_map(case_id)
    findings = sorted(
        (node for node in research_map.nodes if isinstance(node, FindingNode)),
        key=lambda node: node.id,
    )
    entities = sorted(
        (node for node in research_map.nodes if isinstance(node, EntityNode)),
        key=lambda node: node.id,
    )
    evidence_entries: list[dict[str, JsonValue]] = [
        cast(
            dict[str, JsonValue],
            canonicalize_snapshot_value(
                {
                    "id": record.id,
                    "sha256": record.sha256,
                    "size_bytes": record.size_bytes,
                    "source_url": record.source_url,
                    "content_type": record.content_type,
                },
                kind="evidence",
            ),
        )
        for record in evidence
    ]
    finding_entries: list[dict[str, JsonValue]] = [
        cast(
            dict[str, JsonValue],
            canonicalize_snapshot_value(
                {
                    "id": node.id,
                    "status": node.status.value,
                    "claim": node.claim,
                    "evidence_ids": sorted(node.evidence_ids),
                    "confidence": node.confidence.value if node.confidence is not None else None,
                },
                kind="finding",
            ),
        )
        for node in findings
    ]
    entity_entries: list[dict[str, JsonValue]] = [
        cast(
            dict[str, JsonValue],
            canonicalize_snapshot_value(
                {
                    "id": node.id,
                    "name": node.name,
                    "entity_type": node.entity_type.value,
                    "status": node.status.value if node.status is not None else None,
                    "identifiers": sorted(node.identifiers),
                    "platforms": sorted(node.platforms),
                    "evidence_ids": sorted(node.evidence_ids),
                },
                kind="entity",
            ),
        )
        for node in entities
    ]
    evidence_entries = sorted(evidence_entries, key=lambda item: str(item.get("id", "")))
    finding_entries = sorted(finding_entries, key=lambda item: str(item.get("id", "")))
    entity_entries = sorted(entity_entries, key=lambda item: str(item.get("id", "")))
    node_counts = Counter(node.kind for node in research_map.nodes)
    finding_status = Counter(node.status.value for node in findings)
    entity_status = Counter(
        node.status.value if node.status is not None else "unset" for node in entities
    )
    counts: dict[str, JsonValue] = {
        "evidence": len(evidence),
        "findings": len(findings),
        "entities": len(entities),
        "edges": len(research_map.edges),
        "nodes": dict(sorted(node_counts.items())),
        "finding_status": dict(sorted(finding_status.items())),
        "entity_status": dict(sorted(entity_status.items())),
    }
    snapshot: dict[str, JsonValue] = {
        "case_id": case_id,
        "case_status": case.status.value,
        "evidence": cast(JsonValue, evidence_entries),
        "findings": cast(JsonValue, finding_entries),
        "entities": cast(JsonValue, entity_entries),
        "counts": cast(JsonValue, counts),
    }
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return snapshot, fingerprint


def _bounded_sources(sources: Iterable[str]) -> list[str]:
    cleaned: set[str] = set()
    for raw in sources:
        if not isinstance(raw, str):
            continue
        text = " ".join(raw.strip().split())
        if not text:
            continue
        if len(text) > _MAX_SOURCE_IDENTIFIER_CHARS:
            text = text[: _MAX_SOURCE_IDENTIFIER_CHARS - 1] + "…"
        cleaned.add(text)
    return sorted(cleaned)[:_MAX_UNAVAILABLE_SOURCES]


def _source_identifier_from_payload(payload: Mapping[str, Any]) -> str | None:
    tool_id = str(payload.get("tool_id") or "").strip()
    tool_name = str(payload.get("tool_name") or "").strip()
    if tool_id:
        server_id = ""
        name = ""
        if tool_name and tool_id.endswith(f".{tool_name}"):
            server_id = tool_id[: -(len(tool_name) + 1)]
            name = tool_name
        elif "." in tool_id:
            server_id, name = tool_id.split(".", 1)
        if server_id and name:
            return f"mcp://{server_id}/{name}"
        return tool_id
    return tool_name or None


def derive_unavailable_sources(events: Iterable[EventEnvelope]) -> list[str]:
    """Derive bounded source identifiers that failed or were denied in a run."""

    sources: set[str] = set()
    for event in events:
        identifier: str | None = None
        if event.type is EventType.TOOL_CALL_DENIED:
            identifier = _source_identifier_from_payload(event.payload)
        elif event.type is EventType.TOOL_CALL_EXECUTED:
            status = str(event.payload.get("status") or "").strip().lower()
            if status not in {"ok", "cached"}:
                identifier = _source_identifier_from_payload(event.payload)
        if identifier:
            sources.add(identifier)
    return _bounded_sources(sources)


# Explicit alias for readability at call sites.
unavailable_sources_from_events = derive_unavailable_sources


def _expand_unavailable_keys(sources: Iterable[str]) -> frozenset[str]:
    keys: set[str] = set()
    for raw in sources:
        text = str(raw).strip()
        if not text:
            continue
        keys.add(text)
        keys.add(text.lower())
        if text.startswith("mcp://"):
            rest = text[len("mcp://") :]
            if "/" in rest:
                server_id, tool_name = rest.split("/", 1)
                if server_id and tool_name:
                    keys.add(f"{server_id}.{tool_name}")
                    keys.add(f"{server_id}.{tool_name}".lower())
        elif "://" not in text and "/" not in text and "." in text:
            server_id, tool_name = text.split(".", 1)
            if server_id and tool_name:
                url = f"mcp://{server_id}/{tool_name}"
                keys.add(url)
                keys.add(url.lower())
    return frozenset(keys)


def _source_unavailable(source_url: JsonValue, keys: frozenset[str]) -> bool:
    if not isinstance(source_url, str):
        return False
    cleaned = source_url.strip()
    if not cleaned:
        return False
    return cleaned in keys or cleaned.lower() in keys


def _entry_evidence_ids(entry: Mapping[str, Any]) -> list[str]:
    raw = entry.get("evidence_ids")
    if not isinstance(raw, list):
        return []
    ids: list[str] = []
    for item in raw:
        if isinstance(item, str) and item:
            ids.append(item)
    return ids


def _suppressed_ids(entries: list[dict[str, JsonValue]]) -> list[str]:
    ids = sorted(
        {
            str(entry.get("id"))
            for entry in entries
            if isinstance(entry.get("id"), str) and entry.get("id")
        }
    )
    return ids[:_MAX_SUPPRESSED_IDS]


def _snapshot_entries(snapshot: dict[str, Any], key: str) -> dict[str, dict[str, JsonValue]]:
    raw = snapshot.get(key)
    if not isinstance(raw, list):
        return {}
    indexed: dict[str, dict[str, JsonValue]] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        item_id = item.get("id")
        if isinstance(item_id, str) and item_id:
            indexed[item_id] = cast(dict[str, JsonValue], item)
    return indexed


def _diff_entries(
    previous: dict[str, dict[str, JsonValue]],
    current: dict[str, dict[str, JsonValue]],
) -> tuple[list[dict[str, JsonValue]], list[dict[str, JsonValue]], list[dict[str, JsonValue]]]:
    added: list[dict[str, JsonValue]] = []
    removed: list[dict[str, JsonValue]] = []
    changed: list[dict[str, JsonValue]] = []
    for item_id in sorted(set(current) - set(previous)):
        added.append(current[item_id])
    for item_id in sorted(set(previous) - set(current)):
        removed.append(previous[item_id])
    for item_id in sorted(set(previous) & set(current)):
        if previous[item_id] != current[item_id]:
            changed.append(
                {
                    "id": item_id,
                    "before": cast(JsonValue, previous[item_id]),
                    "after": cast(JsonValue, current[item_id]),
                }
            )
    return added, changed, removed


def diff_watchlist_snapshots(
    previous_snapshot: dict[str, Any] | None,
    current_snapshot: dict[str, JsonValue],
    *,
    baseline: bool,
    unavailable_sources: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Return structured delta fields between two watchlist snapshots.

    Removals whose provenance belongs to a source that failed or was denied in the
    current run are treated as unknown rather than real changes. Added and changed
    items are never suppressed. Removed findings/entities whose cited evidence was
    itself suppressed as unknown are likewise reported only as unknown metadata.
    """

    current_any = cast(dict[str, Any], current_snapshot)
    normalized_unavailable = _bounded_sources(unavailable_sources or ())
    base_metadata: dict[str, Any] = {
        "unknown_suppressed": 0,
        "unavailable_sources": normalized_unavailable,
        "suppressed_unknown_evidence": [],
        "suppressed_unknown_findings": [],
        "suppressed_unknown_entities": [],
    }
    if baseline or previous_snapshot is None or not previous_snapshot:
        canonical_current = _canonicalize_snapshot(current_any)
        counts = canonical_current.get("counts")
        counts_dict = counts if isinstance(counts, dict) else {}
        summary = (
            "Baseline established: "
            f"{int(counts_dict.get('evidence', 0))} evidence, "
            f"{int(counts_dict.get('findings', 0))} finding(s), "
            f"{int(counts_dict.get('entities', 0))} entity(ies)."
        )
        return {
            "baseline": True,
            "changed": False,
            "added_evidence": [],
            "changed_evidence": [],
            "removed_evidence": [],
            "added_findings": [],
            "changed_findings": [],
            "removed_findings": [],
            "added_entities": [],
            "changed_entities": [],
            "removed_entities": [],
            "summary": summary,
            **base_metadata,
        }

    canonical_previous = _canonicalize_snapshot(previous_snapshot)
    canonical_current = _canonicalize_snapshot(current_any)
    unavailable_keys = _expand_unavailable_keys(normalized_unavailable)

    added_evidence, changed_evidence, raw_removed_evidence = _diff_entries(
        _snapshot_entries(canonical_previous, "evidence"),
        _snapshot_entries(canonical_current, "evidence"),
    )
    added_findings, changed_findings, raw_removed_findings = _diff_entries(
        _snapshot_entries(canonical_previous, "findings"),
        _snapshot_entries(canonical_current, "findings"),
    )
    added_entities, changed_entities, raw_removed_entities = _diff_entries(
        _snapshot_entries(canonical_previous, "entities"),
        _snapshot_entries(canonical_current, "entities"),
    )

    removed_evidence: list[dict[str, JsonValue]] = []
    suppressed_evidence: list[dict[str, JsonValue]] = []
    for entry in raw_removed_evidence:
        if unavailable_keys and _source_unavailable(entry.get("source_url"), unavailable_keys):
            suppressed_evidence.append(entry)
        else:
            removed_evidence.append(entry)
    suppressed_evidence_ids = {
        str(entry.get("id")) for entry in suppressed_evidence if entry.get("id")
    }

    removed_findings: list[dict[str, JsonValue]] = []
    suppressed_findings: list[dict[str, JsonValue]] = []
    for entry in raw_removed_findings:
        cited = _entry_evidence_ids(entry)
        if cited and all(evidence_id in suppressed_evidence_ids for evidence_id in cited):
            suppressed_findings.append(entry)
        else:
            removed_findings.append(entry)

    removed_entities: list[dict[str, JsonValue]] = []
    suppressed_entities: list[dict[str, JsonValue]] = []
    for entry in raw_removed_entities:
        cited = _entry_evidence_ids(entry)
        if cited and all(evidence_id in suppressed_evidence_ids for evidence_id in cited):
            suppressed_entities.append(entry)
        else:
            removed_entities.append(entry)

    unknown_suppressed = (
        len(suppressed_evidence) + len(suppressed_findings) + len(suppressed_entities)
    )

    groups = [
        ("new evidence", added_evidence),
        ("changed evidence", changed_evidence),
        ("removed evidence", removed_evidence),
        ("new finding", added_findings),
        ("changed finding", changed_findings),
        ("removed finding", removed_findings),
        ("new entity", added_entities),
        ("changed entity", changed_entities),
        ("removed entity", removed_entities),
    ]
    parts = [f"{len(items)} {label}" for label, items in groups if items]
    changed = bool(parts)
    summary = ", ".join(parts) if parts else "No changes detected."
    if unknown_suppressed:
        note = f"{unknown_suppressed} removal(s) ignored while source unavailable"
        summary = f"{summary}, {note}" if parts else f"{summary} ({note})."
    return {
        "baseline": False,
        "changed": changed,
        "added_evidence": added_evidence,
        "changed_evidence": changed_evidence,
        "removed_evidence": removed_evidence,
        "added_findings": added_findings,
        "changed_findings": changed_findings,
        "removed_findings": removed_findings,
        "added_entities": added_entities,
        "changed_entities": changed_entities,
        "removed_entities": removed_entities,
        "summary": summary,
        "unknown_suppressed": unknown_suppressed,
        "unavailable_sources": normalized_unavailable,
        "suppressed_unknown_evidence": _suppressed_ids(suppressed_evidence),
        "suppressed_unknown_findings": _suppressed_ids(suppressed_findings),
        "suppressed_unknown_entities": _suppressed_ids(suppressed_entities),
    }


_CHANGE_ENTRY_FIELDS = (
    "added_evidence",
    "changed_evidence",
    "removed_evidence",
    "added_findings",
    "changed_findings",
    "removed_findings",
    "added_entities",
    "changed_entities",
    "removed_entities",
)


def _scrub_nested_values(value: Any) -> list[Any]:
    if isinstance(value, dict):
        nested = [value]
        for key in ("before", "after", "from", "to"):
            child = value.get(key)
            if isinstance(child, dict):
                nested.extend(_scrub_nested_values(child))
        return nested
    if isinstance(value, list):
        nested_items: list[Any] = []
        for item in value:
            if isinstance(item, dict):
                nested_items.extend(_scrub_nested_values(item))
        return nested_items
    return []


def _scrub_entry_matches(
    entry: Any,
    *,
    kind: str,
    evidence_ids: set[str],
    evidence_urls: set[str],
    finding_ids: set[str],
    entity_ids: set[str],
) -> bool:
    if not isinstance(entry, dict):
        return False
    candidates = _scrub_nested_values(entry)
    target_ids = (
        evidence_ids if kind == "evidence" else finding_ids if kind == "finding" else entity_ids
    )
    for candidate in candidates:
        entry_id = candidate.get("id")
        if isinstance(entry_id, str) and (entry_id in target_ids or entry_id in evidence_ids):
            return True
        if kind == "evidence":
            source_url = candidate.get("source_url")
            if isinstance(source_url, str) and source_url in evidence_urls:
                return True
        cited = candidate.get("evidence_ids")
        if isinstance(cited, list) and any(
            isinstance(item, str) and item in evidence_ids for item in cited
        ):
            return True
    return False


def scrub_watchlist_snapshot(
    snapshot: Mapping[str, Any] | dict[str, Any],
    *,
    evidence_ids: Iterable[str] = (),
    evidence_urls: Iterable[str] = (),
    finding_ids: Iterable[str] = (),
    entity_ids: Iterable[str] = (),
) -> tuple[dict[str, Any], bool]:
    """Remove expired evidence and derived findings/entities from a snapshot."""

    evidence_set = {str(item) for item in evidence_ids if item}
    url_set = {str(item) for item in evidence_urls if item}
    finding_set = {str(item) for item in finding_ids if item}
    entity_set = {str(item) for item in entity_ids if item}
    if not (evidence_set or url_set or finding_set or entity_set) or not snapshot:
        return dict(snapshot), False
    cleaned: dict[str, Any] = copy.deepcopy(dict(snapshot))
    changed = False
    for section, kind, target_set in (
        ("evidence", "evidence", evidence_set),
        ("findings", "finding", finding_set),
        ("entities", "entity", entity_set),
    ):
        raw = cleaned.get(section)
        if not isinstance(raw, list):
            continue
        kept = [
            item
            for item in raw
            if not _scrub_entry_matches(
                item,
                kind=kind,
                evidence_ids=evidence_set,
                evidence_urls=url_set,
                finding_ids=finding_set,
                entity_ids=entity_set,
            )
            and not (
                isinstance(item, dict)
                and isinstance(item.get("id"), str)
                and item.get("id") in target_set
            )
        ]
        if len(kept) != len(raw):
            cleaned[section] = kept
            changed = True
    if changed:
        counts = cleaned.get("counts")
        if isinstance(counts, dict):
            updated_counts = dict(counts)
            evidence_items = cleaned.get("evidence")
            finding_items = cleaned.get("findings")
            entity_items = cleaned.get("entities")
            if isinstance(evidence_items, list):
                updated_counts["evidence"] = len(evidence_items)
            if isinstance(finding_items, list):
                updated_counts["findings"] = len(finding_items)
                updated_counts["finding_status"] = dict(
                    sorted(
                        Counter(
                            str(item.get("status"))
                            for item in finding_items
                            if isinstance(item, dict) and item.get("status") is not None
                        ).items()
                    )
                )
            if isinstance(entity_items, list):
                updated_counts["entities"] = len(entity_items)
                updated_counts["entity_status"] = dict(
                    sorted(
                        Counter(
                            (
                                str(item.get("status"))
                                if isinstance(item, dict) and item.get("status") is not None
                                else "unset"
                            )
                            for item in entity_items
                        ).items()
                    )
                )
            cleaned["counts"] = updated_counts
    return cleaned, changed


def scrub_watchlist_change_record(
    record: Any,
    *,
    evidence_ids: Iterable[str] = (),
    evidence_urls: Iterable[str] = (),
    finding_ids: Iterable[str] = (),
    entity_ids: Iterable[str] = (),
) -> tuple[Any, bool]:
    """Remove expired evidence/derived entries from a stored watchlist change."""

    evidence_set = {str(item) for item in evidence_ids if item}
    url_set = {str(item) for item in evidence_urls if item}
    finding_set = {str(item) for item in finding_ids if item}
    entity_set = {str(item) for item in entity_ids if item}
    if not (evidence_set or url_set or finding_set or entity_set):
        return record, False
    updates: dict[str, Any] = {}
    for field in _CHANGE_ENTRY_FIELDS:
        raw = getattr(record, field, None)
        if not isinstance(raw, list):
            continue
        kind = "evidence" if "evidence" in field else "finding" if "finding" in field else "entity"
        kept = [
            item
            for item in raw
            if not _scrub_entry_matches(
                item,
                kind=kind,
                evidence_ids=evidence_set,
                evidence_urls=url_set,
                finding_ids=finding_set,
                entity_ids=entity_set,
            )
        ]
        if len(kept) != len(raw):
            updates[field] = kept
    if not updates:
        return record, False
    return record.model_copy(update=updates), True
