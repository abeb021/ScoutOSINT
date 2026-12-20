"""Pure dossier aggregation from event-sourced case data and raw evidence.

This module intentionally has no store or service dependencies: it transforms
domain records plus optional raw evidence bytes into a JSON-serializable dossier
and a concise Markdown rendering.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from .domain.base import utc_now
from .domain.case import CaseRecord
from .domain.events import EventEnvelope, EventType
from .domain.evidence import EvidenceRecord
from .domain.research_map import (
    ContradictionNode,
    EdgeKind,
    EntityNode,
    EntityType,
    EvidenceNode,
    FindingNode,
    FindingStatus,
    GapNode,
    GapStatus,
    HypothesisNode,
    HypothesisStatus,
    QuestionNode,
    ResearchMap,
    SameAsStatus,
)

_SEARCH_TOOL_NAMES = {
    "web_search",
    "wikipedia_search",
    "wikidata_search",
    "github_user_search",
}
_QUERY_ARGUMENT_KEYS = ("username", "query", "title", "search", "q", "user", "login")
_FINDING_EVENT_TYPES = {
    EventType.FINDING_PROPOSED,
    EventType.FINDING_CONFIRMED,
    EventType.FINDING_REJECTED,
}
_TIMELINE_LIMIT = 200


def _flatten(value: Any, *, limit: int | None = None) -> str:
    """Collapse arbitrary JSON-ish text into single-line whitespace."""

    if value is None:
        return ""
    if isinstance(value, str):
        text = " ".join(value.split())
    elif isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, (int, float)):
        text = str(value)
    elif isinstance(value, list):
        text = " ".join(part for item in value if (part := _flatten(item)))
    elif isinstance(value, dict):
        text = " ".join(part for item in value.values() if (part := _flatten(item)))
    else:
        text = " ".join(str(value).split())
    if limit is not None:
        return text[:limit]
    return text


def _parse_json(raw: bytes) -> tuple[dict[str, Any] | None, str]:
    """Best-effort JSON object parse plus decoded raw text."""

    raw_text = raw.decode("utf-8", errors="replace")
    try:
        parsed: Any = json.loads(raw_text)
    except (ValueError, TypeError):
        return None, raw_text
    if isinstance(parsed, dict):
        return parsed, raw_text
    return None, raw_text


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _first_str(mapping: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _domain_from_url(url: str | None) -> str:
    if not url:
        return ""
    try:
        parsed = urlparse(url)
    except ValueError:
        return ""
    return parsed.netloc.lower()


def _tool_name_from_parser(parser_version: str) -> str:
    before_at = parser_version.split("@", 1)[0]
    if not before_at:
        return ""
    return before_at.split(".")[-1]


def _content_url(content: dict[str, Any]) -> str:
    return _first_str(content, ("final_url", "url", "html_url"))


def _content_title(content: dict[str, Any], fallback_url: str) -> str:
    title = _first_str(content, ("title", "name", "label", "login", "query"))
    return title or fallback_url


def _content_preview(content: dict[str, Any], raw_text: str) -> str:
    for key in ("text", "description", "snippet", "extract", "error", "bio"):
        value = content.get(key)
        if isinstance(value, str) and value.strip():
            return _flatten(value, limit=240)
    results = content.get("results")
    if isinstance(results, list) and results:
        first = _as_dict(results[0])
        for key in ("snippet", "description", "title", "label"):
            value = first.get(key)
            if isinstance(value, str) and value.strip():
                return _flatten(value, limit=240)
    return _flatten(raw_text, limit=240)


def _source_url_for_domain(record: EvidenceRecord, content: dict[str, Any]) -> tuple[str, str]:
    source_url = record.source_url
    content_url = _content_url(content)
    if source_url.startswith("mcp://"):
        domain = _domain_from_url(content_url)
    else:
        domain = _domain_from_url(source_url) or _domain_from_url(content_url)
    return content_url, domain


def _resolve_target(case: CaseRecord, entities: list[EntityNode]) -> EntityNode | None:
    selector = case.selector.strip().lstrip("@").lower()

    def _normalized(value: str) -> str:
        return value.strip().lstrip("@").lower()

    if selector:
        for entity in entities:
            if _normalized(entity.name) == selector:
                return entity
            for identifier in entity.identifiers:
                if selector in _normalized(identifier):
                    return entity
    for entity in entities:
        if entity.entity_type in (EntityType.USERNAME, EntityType.PERSON):
            return entity
    return None


def _is_profile_url(url: str) -> bool:
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    if "github.com" in domain:
        return True
    if "linkedin.com" in domain and path.startswith("/in/"):
        return True
    if "x.com" in domain or "twitter.com" in domain:
        return True
    if "instagram.com" in domain or "facebook.com" in domain:
        return True
    if "wikipedia.org" in domain and "/wiki/" in path:
        return True
    return False


def _profile_status(url: str, title: str, snippet: str, selector: str) -> str:
    if _is_profile_url(url):
        return "profile"
    needle = selector.strip().lstrip("@").lower()
    if needle and (needle in title.lower() or needle in snippet.lower() or needle in url.lower()):
        return "profile"
    return "mention"


def _extract_profiles(
    evidence: list[EvidenceRecord],
    parsed_contents: dict[str, dict[str, Any]],
    case: CaseRecord,
) -> list[dict[str, Any]]:
    profiles: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    fetched_pages: dict[str, dict[str, Any]] = {}

    def _add(
        *,
        url: str,
        title: str,
        snippet: str,
        provider: str,
        evidence_id: str,
    ) -> None:
        if not url:
            return
        existing = profiles.get(url)
        if existing is None:
            profiles[url] = {
                "url": url,
                "domain": _domain_from_url(url),
                "title": title,
                "snippet": snippet,
                "provider": provider,
                "evidence_ids": [evidence_id],
                "fetched": False,
                "status": "unknown",
            }
            order.append(url)
            return
        if evidence_id not in existing["evidence_ids"]:
            existing["evidence_ids"].append(evidence_id)
        if not existing["title"] and title:
            existing["title"] = title
        if not existing["snippet"] and snippet:
            existing["snippet"] = snippet
        if not existing["provider"] and provider:
            existing["provider"] = provider

    for record in evidence:
        content = parsed_contents.get(record.id)
        if content is None:
            continue
        tool_name = _tool_name_from_parser(record.parser_version)
        page_urls = [
            value
            for key in ("url", "final_url")
            if (value := content.get(key)) and isinstance(value, str)
        ]
        if tool_name in {"web_fetch", "fetch_public_page"} or (
            "status_code" in content and "url" in content and "final_url" in content
        ):
            if page_urls:
                page_info = {
                    "title": _first_str(content, ("title",)),
                    "description": _first_str(content, ("description",)),
                    "evidence_id": record.id,
                }
                for page_url in page_urls:
                    fetched_pages[page_url] = page_info

        if tool_name == "web_search":
            raw_results = content.get("results")
            providers = content.get("providers")
            default_provider = (
                providers[0]
                if isinstance(providers, list) and providers and isinstance(providers[0], str)
                else tool_name
            )
            if isinstance(raw_results, list):
                for raw in raw_results:
                    item = _as_dict(raw)
                    url = _first_str(item, ("url",))
                    _add(
                        url=url,
                        title=_first_str(item, ("title",)) or url,
                        snippet=_first_str(item, ("snippet", "description")),
                        provider=_first_str(item, ("provider",)) or default_provider,
                        evidence_id=record.id,
                    )
        elif tool_name == "github_user_search":
            results = content.get("results")
            if isinstance(results, list):
                for raw in results:
                    item = _as_dict(raw)
                    login = _first_str(item, ("login",))
                    url = _first_str(item, ("url",)) or (
                        f"https://github.com/{login}" if login else ""
                    )
                    _add(
                        url=url,
                        title=login or url,
                        snippet=_first_str(item, ("type", "bio")),
                        provider=_first_str(item, ("provider",)) or "github",
                        evidence_id=record.id,
                    )
        elif tool_name == "github_user_profile":
            login = _first_str(content, ("login",))
            url = _first_str(content, ("html_url", "url")) or (
                f"https://github.com/{login}" if login else ""
            )
            _add(
                url=url,
                title=_first_str(content, ("name", "login")) or url,
                snippet=_first_str(content, ("bio", "company")),
                provider=_first_str(content, ("provider",)) or "github",
                evidence_id=record.id,
            )
        elif tool_name == "wikipedia_search":
            results = content.get("results")
            if isinstance(results, list):
                for raw in results:
                    item = _as_dict(raw)
                    url = _first_str(item, ("url",))
                    _add(
                        url=url,
                        title=_first_str(item, ("title",)) or url,
                        snippet=_first_str(item, ("snippet", "description")),
                        provider=_first_str(item, ("provider",)) or "wikipedia",
                        evidence_id=record.id,
                    )
        elif tool_name == "wikipedia_summary":
            url = _first_str(content, ("url",))
            _add(
                url=url,
                title=_first_str(content, ("title",)) or url,
                snippet=_first_str(content, ("extract", "description")),
                provider=_first_str(content, ("provider",)) or "wikipedia",
                evidence_id=record.id,
            )
        elif tool_name == "wikidata_search":
            results = content.get("results")
            if isinstance(results, list):
                for raw in results:
                    item = _as_dict(raw)
                    url = _first_str(item, ("url",))
                    _add(
                        url=url,
                        title=_first_str(item, ("label", "title")) or url,
                        snippet=_first_str(item, ("description", "snippet")),
                        provider=_first_str(item, ("provider",)) or "wikidata",
                        evidence_id=record.id,
                    )
        elif tool_name == "wikidata_entity":
            url = _first_str(content, ("url",))
            _add(
                url=url,
                title=_first_str(content, ("label", "title")) or url,
                snippet=_first_str(content, ("description",)),
                provider=_first_str(content, ("provider",)) or "wikidata",
                evidence_id=record.id,
            )

    for url in order:
        profile = profiles[url]
        # fetched_pages indexes both the original url and final_url, so redirects
        # still enrich the discovered profile.
        page = fetched_pages.get(url)
        if page is not None:
            profile["fetched"] = True
            page_evidence_id = page["evidence_id"]
            if page_evidence_id not in profile["evidence_ids"]:
                profile["evidence_ids"].append(page_evidence_id)
            if page["title"]:
                profile["title"] = page["title"]
            if page["description"]:
                profile["snippet"] = page["description"]
        profile["title"] = profile["title"] or url
        profile["snippet"] = profile["snippet"] or ""
        profile["status"] = _profile_status(
            url, str(profile["title"]), str(profile["snippet"]), case.selector
        )

    result = [profiles[url] for url in order]
    result.sort(key=lambda item: 0 if item["fetched"] else 1)
    return result


def _extract_queries(events: list[EventEnvelope]) -> list[dict[str, Any]]:
    queries: list[dict[str, Any]] = []
    for event in events:
        if event.type is not EventType.TOOL_CALL_REQUESTED:
            continue
        payload = _as_dict(event.payload)
        tool_name = _first_str(payload, ("tool_name", "tool_id"))
        arguments = _as_dict(payload.get("arguments"))
        lower_tool = tool_name.lower()
        tool_matches = any(
            lower_tool == allowed or lower_tool.endswith(f".{allowed}")
            for allowed in _SEARCH_TOOL_NAMES
        )
        lower_arg_keys = {str(key).lower() for key in arguments}
        args_match = bool(lower_arg_keys & {"query", "search", "username"})
        if not (tool_matches or args_match):
            continue
        query = ""
        for key in _QUERY_ARGUMENT_KEYS:
            value = arguments.get(key)
            if isinstance(value, str) and value.strip():
                query = value.strip()
                break
        if not query:
            query = _first_str(payload, ("query",))
        provider = _first_str(payload, ("provider",))
        if not provider:
            provider = tool_name.split(".", 1)[0] if "." in tool_name else tool_name
        tool = _first_str(payload, ("tool_id",)) or tool_name
        queries.append(
            {
                "query": query,
                "provider": provider,
                "tool": tool,
                "tool_name": tool_name,
                "arguments": arguments,
                "at": event.timestamp.isoformat(),
                "run_id": event.run_id,
            }
        )
    return queries


def _build_sources(
    evidence: list[EvidenceRecord],
    parsed_contents: dict[str, dict[str, Any]],
    raw_texts: dict[str, str],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    sources: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    for record in evidence:
        content = parsed_contents.get(record.id) or {}
        raw_text = raw_texts.get(record.id, "")
        content_url, domain = _source_url_for_domain(record, content)
        title = _content_title(content, record.source_url)
        if domain == "" and content_url:
            domain = _domain_from_url(content_url)
        tool_name = _tool_name_from_parser(record.parser_version)
        preview = _content_preview(content, raw_text)
        source = {
            "id": record.id,
            "url": content_url or record.source_url,
            "domain": domain,
            "title": title,
            "source_url": record.source_url,
            "tool_call_id": record.tool_call_id,
            "tool_name": tool_name,
            "retrieved_at": record.retrieved_at.isoformat(),
            "sha256": record.sha256,
            "preview": preview,
            "parser_version": record.parser_version,
            "size_bytes": record.size_bytes,
            "redactions": list(record.redactions),
        }
        sources.append(source)
        by_id[record.id] = {
            **source,
            "_content": content,
        }
    return sources, by_id


def _build_findings(
    research_map: ResearchMap,
    source_index: dict[str, dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    evidence_nodes: dict[str, EvidenceNode] = {
        node.id: node for node in research_map.nodes if isinstance(node, EvidenceNode)
    }
    grouped: dict[str, list[dict[str, Any]]] = {
        "confirmed": [],
        "needs_review": [],
        "rejected": [],
    }
    for node in research_map.nodes:
        if not isinstance(node, FindingNode):
            continue
        if node.status is FindingStatus.CONFIRMED:
            bucket = "confirmed"
        elif node.status is FindingStatus.REJECTED:
            bucket = "rejected"
        else:
            bucket = "needs_review"
        citations: list[dict[str, Any]] = []
        for evidence_id in node.evidence_ids:
            indexed = source_index.get(evidence_id)
            if indexed is not None:
                citations.append(
                    {
                        "id": evidence_id,
                        "source_url": indexed["source_url"],
                        "domain": indexed["domain"],
                        "title": indexed["title"],
                    }
                )
            else:
                evidence_node = evidence_nodes.get(evidence_id)
                fallback_url = (evidence_node.summary or "") if evidence_node is not None else ""
                citations.append(
                    {
                        "id": evidence_id,
                        "source_url": fallback_url,
                        "domain": _domain_from_url(fallback_url),
                        "title": fallback_url or evidence_id,
                    }
                )
        grouped[bucket].append(
            {
                "id": node.id,
                "claim": node.claim,
                "status": node.status.value,
                "confidence": node.confidence.value if node.confidence is not None else None,
                "analyst_note": node.analyst_note,
                "evidence": citations,
            }
        )
    return grouped


def _build_methodology(
    evidence: list[EvidenceRecord],
    sources: list[dict[str, Any]],
    queries: list[dict[str, Any]],
    events: list[EventEnvelope],
) -> dict[str, Any]:
    playbooks: set[str] = set()
    autonomy_modes: set[str] = set()
    tools_used = {str(source.get("tool_name")) for source in sources if source.get("tool_name")}
    requested = executed = succeeded = failed = denied = model_turns = 0
    for event in events:
        if event.type is EventType.RUN_STARTED:
            playbook = str(event.payload.get("playbook") or "").strip()
            if playbook:
                playbooks.add(playbook)
            mode = str(event.payload.get("mode") or "").strip()
            if mode:
                autonomy_modes.add(mode)
        elif event.type is EventType.TOOL_CALL_REQUESTED:
            requested += 1
        elif event.type is EventType.TOOL_CALL_EXECUTED:
            executed += 1
            status = str(event.payload.get("status") or "").strip().lower()
            tool_name = str(event.payload.get("tool_name") or "").strip()
            if status in {"ok", "partial"}:
                succeeded += 1
                if tool_name:
                    tools_used.add(tool_name)
            elif status == "error":
                failed += 1
        elif event.type is EventType.TOOL_CALL_DENIED:
            denied += 1
        elif event.type is EventType.MODEL_TURN:
            model_turns += 1
    return {
        "playbooks": sorted(playbooks),
        "autonomy_modes": sorted(autonomy_modes),
        "tools_used": sorted(tools_used),
        "search_queries": len(queries),
        "evidence_items": len(evidence),
        "model_turns": model_turns,
        "tool_calls": {
            "requested": requested,
            "executed": executed,
            "succeeded": succeeded,
            "failed": failed,
            "denied": denied,
        },
    }


def _build_limitations(
    research_map: ResearchMap,
    events: list[EventEnvelope],
) -> dict[str, Any]:
    open_gaps = [
        {"id": node.id, "question": node.question, "reason": node.reason}
        for node in research_map.nodes
        if isinstance(node, GapNode) and node.status is GapStatus.OPEN
    ]
    open_hypotheses = [
        {"id": node.id, "statement": node.statement}
        for node in research_map.nodes
        if isinstance(node, HypothesisNode) and node.status is HypothesisStatus.OPEN
    ]
    failed_tool_calls: list[dict[str, str]] = []
    partial_tool_calls: list[dict[str, str]] = []
    for event in events:
        if event.type is not EventType.TOOL_CALL_EXECUTED:
            continue
        event_status = str(event.payload.get("status") or "").strip().lower()
        if event_status not in {"error", "partial"}:
            continue
        tool_id = str(event.payload.get("tool_id") or "").strip()
        entry = {
            "tool_call_id": str(event.payload.get("tool_call_id") or "").strip(),
            "tool_id": tool_id,
            "tool_name": str(event.payload.get("tool_name") or tool_id).strip(),
            "error": str(event.payload.get("error") or "").strip(),
        }
        if event_status == "partial":
            partial_tool_calls.append(entry)
        else:
            failed_tool_calls.append(entry)
    pending_identity_candidates = [
        {
            "id": edge.id,
            "source_id": edge.source_id,
            "target_id": edge.target_id,
            "status": edge.same_as_status.value if edge.same_as_status else None,
            "note": edge.note,
        }
        for edge in research_map.edges
        if edge.kind is EdgeKind.SAME_AS and edge.same_as_status in {None, SameAsStatus.CANDIDATE}
    ]
    return {
        "open_gaps": open_gaps,
        "open_hypotheses": open_hypotheses,
        "failed_tool_calls": failed_tool_calls,
        "partial_tool_calls": partial_tool_calls,
        "pending_identity_candidates": pending_identity_candidates,
    }


def _build_timeline(
    evidence: list[EvidenceRecord],
    source_index: dict[str, dict[str, Any]],
    events: list[EventEnvelope],
) -> list[dict[str, Any]]:
    timeline: list[dict[str, Any]] = []
    for record in evidence:
        source = source_index.get(record.id, {})
        timeline.append(
            {
                "timestamp": record.retrieved_at.isoformat(),
                "kind": "evidence",
                "title": str(source.get("title") or source.get("tool_name") or "evidence"),
                "detail": str(source.get("preview") or ""),
                "url": record.source_url,
                "evidence_id": record.id,
            }
        )
    for event in events:
        payload = _as_dict(event.payload)
        timestamp = event.timestamp.isoformat()
        if event.type is EventType.MODEL_TURN:
            action = _first_str(payload, ("action",))
            provider = _first_str(payload, ("provider",))
            model = _first_str(payload, ("model",))
            detail_parts = [part for part in (provider, model, action) if part]
            timeline.append(
                {
                    "timestamp": timestamp,
                    "kind": "model",
                    "title": action or "model turn",
                    "detail": " / ".join(detail_parts),
                    "url": None,
                    "evidence_id": None,
                }
            )
        elif event.type in _FINDING_EVENT_TYPES:
            finding_id = _first_str(payload, ("finding_id", "node_id"))
            claim = _first_str(payload, ("claim",))
            status = _first_str(payload, ("status",))
            rationale = _first_str(payload, ("rationale",))
            note = _first_str(payload, ("note",))
            label = {
                EventType.FINDING_PROPOSED: "Finding proposed",
                EventType.FINDING_CONFIRMED: "Finding confirmed",
                EventType.FINDING_REJECTED: "Finding rejected",
            }[event.type]
            title = f"{label}: {claim}" if claim else label
            detail_pieces = [
                piece
                for piece in (
                    finding_id,
                    status,
                    rationale or note,
                )
                if piece
            ]
            timeline.append(
                {
                    "timestamp": timestamp,
                    "kind": "finding",
                    "title": title,
                    "detail": " — ".join(detail_pieces),
                    "url": None,
                    "evidence_id": None,
                }
            )
        elif event.type is EventType.ANALYST_DECISION:
            decision = _first_str(payload, ("decision",))
            status = _first_str(payload, ("status",))
            note = _first_str(payload, ("note",))
            node_id = _first_str(payload, ("node_id", "edge_id"))
            operator = _first_str(payload, ("operator",))
            detail_pieces = [piece for piece in (node_id, status, operator, note) if piece]
            timeline.append(
                {
                    "timestamp": timestamp,
                    "kind": "decision",
                    "title": decision or "analyst decision",
                    "detail": " — ".join(detail_pieces),
                    "url": None,
                    "evidence_id": None,
                }
            )
    timeline.sort(key=lambda entry: str(entry["timestamp"]))
    if len(timeline) > _TIMELINE_LIMIT:
        timeline = timeline[-_TIMELINE_LIMIT:]
    return timeline


def build_dossier(
    case: CaseRecord,
    research_map: ResearchMap,
    evidence: list[EvidenceRecord],
    events: list[EventEnvelope],
    evidence_content: dict[str, bytes] | None = None,
) -> dict[str, Any]:
    """Aggregate case data, research map, evidence, and events into a dossier."""

    contents = evidence_content or {}
    parsed_contents: dict[str, dict[str, Any]] = {}
    raw_texts: dict[str, str] = {}
    for record in evidence:
        raw = contents.get(record.id)
        if raw is None:
            parsed_contents[record.id] = {}
            raw_texts[record.id] = ""
            continue
        parsed, raw_text = _parse_json(raw)
        parsed_contents[record.id] = parsed or {}
        raw_texts[record.id] = raw_text

    entities_nodes = [node for node in research_map.nodes if isinstance(node, EntityNode)]
    target_node = _resolve_target(case, entities_nodes)

    def _identity_payload(node: EntityNode) -> dict[str, Any]:
        return {
            "name": node.name,
            "entity_type": node.entity_type.value,
            "identifiers": list(node.identifiers),
            "username": node.username,
            "email": node.email,
            "phone": node.phone,
            "organization": node.organization,
            "location": node.location,
            "profile_url": node.profile_url,
            "photo_url": node.photo_url,
            "platforms": list(node.platforms),
            "status": node.status.value if node.status is not None else None,
            "confidence": node.confidence,
            "evidence_ids": list(node.evidence_ids),
            "evidence_count": len(node.evidence_ids),
            "notes": node.notes,
        }

    target = _identity_payload(target_node) if target_node is not None else None
    entities = [
        {
            "id": node.id,
            **_identity_payload(node),
            "attributes": dict(node.attributes),
            "created_at": node.created_at.isoformat(),
            "created_by": node.created_by.value,
        }
        for node in entities_nodes
    ]
    entity_ids = {node.id for node in entities_nodes}
    entity_names = {node.id: node.name for node in entities_nodes}
    relationships = [
        {
            "id": edge.id,
            "source_id": edge.source_id,
            "target_id": edge.target_id,
            "source_name": entity_names.get(edge.source_id, edge.source_id),
            "target_name": entity_names.get(edge.target_id, edge.target_id),
            "kind": edge.kind.value,
            "label": edge.kind.value.replace("_", " "),
            "status": edge.same_as_status.value if edge.same_as_status is not None else None,
            "confidence": edge.confidence,
            "note": edge.note,
            "evidence_ids": list(edge.evidence_ids),
        }
        for edge in research_map.edges
        if edge.kind is EdgeKind.SAME_AS
        or (edge.source_id in entity_ids and edge.target_id in entity_ids)
    ]
    profiles = _extract_profiles(evidence, parsed_contents, case)
    queries = _extract_queries(events)
    sources, source_index = _build_sources(evidence, parsed_contents, raw_texts)
    findings = _build_findings(research_map, source_index)
    timeline = _build_timeline(evidence, source_index, events)
    gaps = [
        {
            "id": node.id,
            "question": node.question,
            "reason": node.reason,
            "status": node.status.value,
        }
        for node in research_map.nodes
        if isinstance(node, GapNode)
    ]
    identities = [
        {
            "id": edge.id,
            "source_id": edge.source_id,
            "target_id": edge.target_id,
            "source_name": entity_names.get(edge.source_id, edge.source_id),
            "target_name": entity_names.get(edge.target_id, edge.target_id),
            "status": edge.same_as_status.value if edge.same_as_status is not None else None,
            "note": edge.note,
        }
        for edge in research_map.edges
        if edge.kind is EdgeKind.SAME_AS
    ]
    navigation = {
        "open_questions": [
            {"id": node.id, "question": node.question, "status": node.status.value}
            for node in research_map.nodes
            if isinstance(node, QuestionNode)
        ],
        "hypotheses": [
            {"id": node.id, "statement": node.statement, "status": node.status.value}
            for node in research_map.nodes
            if isinstance(node, HypothesisNode)
        ],
        "contradictions": [
            {"id": node.id, "description": node.description}
            for node in research_map.nodes
            if isinstance(node, ContradictionNode)
        ],
    }
    domains = {str(profile["domain"]) for profile in profiles if profile["domain"]} | {
        str(source["domain"]) for source in sources if source["domain"]
    }
    summary = {
        "entities": len(entities),
        "findings": sum(len(items) for items in findings.values()),
        "confirmed_findings": len(findings["confirmed"]),
        "needs_review_findings": len(findings["needs_review"]),
        "rejected_findings": len(findings["rejected"]),
        "evidence": len(evidence),
        "sources": len(sources),
        "domains": len(domains),
        "queries": len(queries),
        "gaps": len(gaps),
        "identities": len(identities),
    }
    methodology = _build_methodology(evidence, sources, queries, events)
    limitations = _build_limitations(research_map, events)
    return {
        "case_id": case.id,
        "case": case.model_dump(mode="json"),
        "generated_at": utc_now().isoformat(),
        "target": target,
        "summary": summary,
        "methodology": methodology,
        "limitations": limitations,
        "entities": entities,
        "profiles": profiles,
        "queries": queries,
        "findings": findings,
        "timeline": timeline,
        "sources": sources,
        "gaps": gaps,
        "identities": identities,
        "relationships": relationships,
        "navigation": navigation,
    }


def format_dossier_markdown(dossier: dict[str, Any]) -> str:
    """Render a concise, human-friendly Markdown dossier report."""

    case = _as_dict(dossier.get("case"))
    target = dossier.get("target")
    target_name = str(target.get("name")) if isinstance(target, dict) and target.get("name") else ""
    subject = target_name or str(case.get("title") or dossier.get("case_id") or "Subject")
    lines: list[str] = [f"# Dossier — {subject}", ""]

    question = case.get("question")
    selector = case.get("selector")
    lines.append(f"- **Case:** {case.get('title', '')} (`{dossier.get('case_id', '')}`)")
    if question:
        lines.append(f"- **Question:** {question}")
    if selector:
        lines.append(f"- **Selector:** `{selector}`")
    lines.append(f"- **Generated:** {dossier.get('generated_at', '')}")
    if isinstance(target, dict):
        lines.append(f"- **Target:** {target.get('name', '')} ({target.get('entity_type', '')})")
        identifiers = target.get("identifiers")
        if isinstance(identifiers, list) and identifiers:
            lines.append("- **Identifiers:** " + ", ".join(f"`{item}`" for item in identifiers))
        target_bits: list[str] = []
        for key in ("username", "email", "phone", "organization", "location"):
            value = target.get(key)
            if isinstance(value, str) and value.strip():
                target_bits.append(f"**{key.title()}:** `{value.strip()}`")
        target_platforms = [
            str(item) for item in target.get("platforms") or [] if str(item).strip()
        ]
        if target_platforms:
            target_bits.append(
                "**Platforms:** " + ", ".join(f"`{item}`" for item in target_platforms)
            )
        if isinstance(target.get("profile_url"), str) and target["profile_url"]:
            target_bits.append(f"**Profile:** {target['profile_url']}")
        if isinstance(target.get("photo_url"), str) and target["photo_url"]:
            target_bits.append(f"**Photo:** {target['photo_url']}")
        if target.get("status"):
            target_bits.append(f"**Status:** `{target['status']}`")
        if target.get("confidence") is not None:
            target_bits.append(f"**Confidence:** {target['confidence']}")
        target_evidence = [
            str(item) for item in target.get("evidence_ids") or [] if str(item).strip()
        ]
        if target_evidence:
            target_bits.append(
                "**Evidence:** " + ", ".join(f"`{item}`" for item in target_evidence)
            )
        if target_bits:
            lines.append("- " + " · ".join(target_bits))
        if target.get("notes"):
            lines.append(f"- **Notes:** {target.get('notes')}")
    lines.append("")

    summary = _as_dict(dossier.get("summary"))
    if summary:
        lines += ["## Summary", ""]
        for key, value in summary.items():
            lines.append(f"- **{str(key).replace('_', ' ')}:** {value}")
        lines.append("")

    entities = [item for item in (dossier.get("entities") or []) if isinstance(item, dict)]
    if entities:
        lines += ["## Entities", ""]
        for entity in entities:
            line = (
                f"- **{entity.get('name', '')}** — `{entity.get('entity_type', 'other')}` "
                f"— id `{entity.get('id', '')}`"
            )
            identifiers = [
                str(item) for item in entity.get("identifiers") or [] if str(item).strip()
            ]
            if identifiers:
                line += " — identifiers: " + ", ".join(f"`{item}`" for item in identifiers)
            identity_bits: list[str] = []
            for key in ("username", "email", "phone", "organization", "location"):
                value = entity.get(key)
                if isinstance(value, str) and value.strip():
                    identity_bits.append(f"{key}: `{value.strip()}`")
            platforms = [str(item) for item in entity.get("platforms") or [] if str(item).strip()]
            if platforms:
                identity_bits.append("platforms: " + ", ".join(f"`{item}`" for item in platforms))
            profile_url = entity.get("profile_url")
            if isinstance(profile_url, str) and profile_url:
                identity_bits.append(f"profile: {profile_url}")
            photo_url = entity.get("photo_url")
            if isinstance(photo_url, str) and photo_url:
                identity_bits.append(f"photo: {photo_url}")
            if entity.get("status"):
                identity_bits.append(f"status: `{entity['status']}`")
            if entity.get("confidence") is not None:
                identity_bits.append(f"confidence: {entity['confidence']}")
            evidence_ids = [
                str(item) for item in entity.get("evidence_ids") or [] if str(item).strip()
            ]
            if evidence_ids:
                identity_bits.append("evidence: " + ", ".join(f"`{item}`" for item in evidence_ids))
            if identity_bits:
                line += " — " + "; ".join(identity_bits)
            if entity.get("notes"):
                line += f" — notes: {entity['notes']}"
            lines.append(line)
        lines.append("")

    methodology = _as_dict(dossier.get("methodology"))
    if methodology:
        lines += ["## Methodology", ""]
        playbooks = [str(item) for item in (methodology.get("playbooks") or []) if str(item)]
        modes = [str(item) for item in (methodology.get("autonomy_modes") or []) if str(item)]
        if playbooks:
            lines.append("- Playbooks: " + ", ".join(playbooks))
        if modes:
            lines.append("- Autonomy modes: " + ", ".join(modes))
        tools_used = [str(item) for item in (methodology.get("tools_used") or []) if str(item)]
        lines.append(
            "- Tools used: "
            + (", ".join(f"`{tool}`" for tool in tools_used) if tools_used else "_none recorded_")
        )
        tool_calls = _as_dict(methodology.get("tool_calls"))
        lines.append(
            f"- Tool calls: {tool_calls.get('executed', 0)} executed "
            f"({tool_calls.get('succeeded', 0)} succeeded, "
            f"{tool_calls.get('failed', 0)} failed, "
            f"{tool_calls.get('denied', 0)} denied), "
            f"{methodology.get('search_queries', 0)} search quer(ies)"
        )
        lines.append(f"- Retained evidence items: {methodology.get('evidence_items', 0)}")
        lines.append("")

    relationships = [
        item for item in (dossier.get("relationships") or []) if isinstance(item, dict)
    ]
    if relationships:
        lines += ["## Relationships", ""]
        for edge in relationships:
            line = (
                f"- **{edge.get('source_name', edge.get('source_id', ''))}** → "
                f"**{edge.get('target_name', edge.get('target_id', ''))}** — "
                f"`{edge.get('kind', 'related')}`"
            )
            if edge.get("status"):
                line += f" ({edge['status']})"
            if edge.get("note"):
                line += f" — {edge['note']}"
            if edge.get("evidence_ids"):
                line += " — evidence: " + ", ".join(f"`{item}`" for item in edge["evidence_ids"])
            lines.append(line)
        lines.append("")

    profiles = dossier.get("profiles") or []
    lines += ["## Linked accounts and profiles", ""]
    if not profiles:
        lines.append("_No profiles discovered._")
    for profile in profiles:
        if not isinstance(profile, dict):
            continue
        marker = "fetched" if profile.get("fetched") else str(profile.get("status", "unknown"))
        title = profile.get("title") or profile.get("url", "")
        snippet = profile.get("snippet") or ""
        line = f"- [{title}]({profile.get('url', '')}) — {marker}"
        if snippet:
            line += f" — {snippet}"
        lines.append(line)
    lines.append("")

    findings = _as_dict(dossier.get("findings"))
    lines += ["## Findings", ""]
    any_findings = False
    for bucket, heading in (
        ("confirmed", "Confirmed"),
        ("needs_review", "Needs review"),
        ("rejected", "Rejected"),
    ):
        items = findings.get(bucket) or []
        if not items:
            continue
        any_findings = True
        lines += [f"### {heading}", ""]
        for finding in items:
            if not isinstance(finding, dict):
                continue
            claim_line = f"- **{finding.get('claim', '')}** (`{finding.get('id', '')}`)"
            if finding.get("confidence"):
                claim_line += f" — confidence: {finding.get('confidence')}"
            lines.append(claim_line)
            if finding.get("analyst_note"):
                lines.append(f"  - Analyst note: {finding.get('analyst_note')}")
            for citation in finding.get("evidence") or []:
                if isinstance(citation, dict):
                    lines.append(
                        f"  - Evidence `{citation.get('id', '')}`: "
                        f"{citation.get('source_url', '')} "
                        f"({citation.get('title', '')})"
                    )
        lines.append("")
    if not any_findings:
        lines += ["_No findings recorded._", ""]

    gaps = dossier.get("gaps") or []
    if gaps:
        lines += ["## Gaps", ""]
        for gap in gaps:
            if isinstance(gap, dict):
                lines.append(
                    f"- {gap.get('question', '')} — {gap.get('reason', '')} "
                    f"({gap.get('status', '')})"
                )
        lines.append("")

    identities = dossier.get("identities") or []
    if identities:
        lines += ["## Identities", ""]
        for edge in identities:
            if isinstance(edge, dict):
                lines.append(
                    f"- {edge.get('source_name', edge.get('source_id', ''))} ↔ "
                    f"{edge.get('target_name', edge.get('target_id', ''))} "
                    f"({edge.get('status') or 'unknown'})"
                )
        lines.append("")

    queries = dossier.get("queries") or []
    if queries:
        lines += ["## Queries", ""]
        for query in queries:
            if isinstance(query, dict):
                lines.append(
                    f"- `{query.get('query', '')}` via {query.get('provider', '')} "
                    f"({query.get('tool_name', '')}) at {query.get('at', '')}"
                )
        lines.append("")

    limitations = _as_dict(dossier.get("limitations"))
    lines += ["## Limitations and open questions", ""]
    limitation_lines: list[str] = []
    open_gaps_limitations = limitations.get("open_gaps") or []
    for gap in open_gaps_limitations[:10]:
        if isinstance(gap, dict):
            limitation_lines.append(
                f"- Open gap: {gap.get('question', '')} — {gap.get('reason', '')}"
            )
    open_hypotheses = limitations.get("open_hypotheses") or []
    for hypothesis in open_hypotheses[:10]:
        if isinstance(hypothesis, dict):
            limitation_lines.append(f"- Open hypothesis: {hypothesis.get('statement', '')}")
    failed_calls = limitations.get("failed_tool_calls") or []
    for failed in failed_calls[:10]:
        if isinstance(failed, dict):
            tool = failed.get("tool_name") or failed.get("tool_id") or "tool"
            call_id = failed.get("tool_call_id") or ""
            error = failed.get("error") or "unknown error"
            suffix = f" (`{call_id}`)" if call_id else ""
            limitation_lines.append(
                f"- Tool call failed (not an empty result): `{tool}`{suffix} — {error}"
            )
    partial_calls = limitations.get("partial_tool_calls") or []
    for partial in partial_calls[:10]:
        if isinstance(partial, dict):
            tool = partial.get("tool_name") or partial.get("tool_id") or "tool"
            call_id = partial.get("tool_call_id") or ""
            error = partial.get("error") or "provider error"
            suffix = f" (`{call_id}`)" if call_id else ""
            limitation_lines.append(
                f"- Tool call returned partial results: `{tool}`{suffix} — {error}"
            )
    pending_identities = limitations.get("pending_identity_candidates") or []
    for candidate in pending_identities[:10]:
        if isinstance(candidate, dict):
            limitation_lines.append(
                f"- Pending identity match: `{candidate.get('source_id', '')}` ↔ "
                f"`{candidate.get('target_id', '')}` "
                f"({candidate.get('status') or 'candidate'})"
                + (f" — {candidate['note']}" if candidate.get("note") else "")
            )
    if limitation_lines:
        lines += limitation_lines
    else:
        lines.append("_No open limitations recorded._")
    lines.append("")

    sources = dossier.get("sources") or []
    lines += ["## Sources", ""]
    if not sources:
        lines.append("_No retained evidence._")
    for source in sources:
        if not isinstance(source, dict):
            continue
        lines.append(
            f"- `{source.get('id', '')}` — {source.get('title', '')} — "
            f"{source.get('source_url', '')} — tool `{source.get('tool_name', '')}` — "
            f"{source.get('retrieved_at', '')}"
        )
        if source.get("preview"):
            lines.append(f"  - Preview: {source.get('preview')}")
    lines.append("")
    return "\n".join(lines)
