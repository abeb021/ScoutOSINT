"""Watchlist validation, deterministic fingerprinting, and change diffing."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any, cast

from pydantic import JsonValue

from ..domain.research_map import EntityNode, FindingNode
from ..security.url_safety import assess_url
from ..store.case_store import CaseStore

_HTTP_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_URL_SCHEME_RE = re.compile(
    r"^(?:https?|javascript|data|file|ftp|mailto|vbscript|blob):", re.IGNORECASE
)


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
        {
            "id": record.id,
            "sha256": record.sha256,
            "size_bytes": record.size_bytes,
            "source_url": record.source_url,
            "content_type": record.content_type,
        }
        for record in evidence
    ]
    finding_entries: list[dict[str, JsonValue]] = [
        {
            "id": node.id,
            "status": node.status.value,
            "claim": node.claim,
            "evidence_ids": cast(JsonValue, list(node.evidence_ids)),
            "confidence": node.confidence.value if node.confidence is not None else None,
        }
        for node in findings
    ]
    entity_entries: list[dict[str, JsonValue]] = [
        {
            "id": node.id,
            "name": node.name,
            "entity_type": node.entity_type.value,
            "status": node.status.value if node.status is not None else None,
        }
        for node in entities
    ]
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
) -> dict[str, Any]:
    """Return structured delta fields between two watchlist snapshots."""

    current_any = cast(dict[str, Any], current_snapshot)
    if baseline or previous_snapshot is None or not previous_snapshot:
        counts = current_any.get("counts")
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
        }

    added_evidence, changed_evidence, removed_evidence = _diff_entries(
        _snapshot_entries(previous_snapshot, "evidence"),
        _snapshot_entries(current_any, "evidence"),
    )
    added_findings, changed_findings, removed_findings = _diff_entries(
        _snapshot_entries(previous_snapshot, "findings"),
        _snapshot_entries(current_any, "findings"),
    )
    added_entities, changed_entities, removed_entities = _diff_entries(
        _snapshot_entries(previous_snapshot, "entities"),
        _snapshot_entries(current_any, "entities"),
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
    }
