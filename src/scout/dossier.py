"""Pure dossier aggregation from event-sourced case data and raw evidence.

This module intentionally has no store or service dependencies: it transforms
domain records plus optional raw evidence bytes into a JSON-serializable dossier
and a concise Markdown rendering.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse, urlunparse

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
MAX_DOSSIER_CONTENT_BYTES = 512 * 1024
_RAW_TEXT_PREVIEW_CHARS = 4096
_MIRROR_DOMAIN_HINTS = (
    "nitter",
    "tg-archive",
    "telegram-archive",
    "tgstat",
    "twstalker",
    "xcancel",
)
_NUMBER_WORDS = {
    "zero": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
    "ten": "10",
    "eleven": "11",
    "twelve": "12",
    "thirteen": "13",
    "fourteen": "14",
    "fifteen": "15",
    "sixteen": "16",
    "seventeen": "17",
    "eighteen": "18",
    "nineteen": "19",
    "twenty": "20",
    "thirty": "30",
    "forty": "40",
    "fifty": "50",
    "hundred": "100",
}
_CONFIDENCE_VALUES = ("confirmed", "probable", "unverified", "inferred", "speculative")
CONFIDENCE_VS_STATUS_NOTE = (
    "Findings are grouped and counted by review status "
    "(confirmed / needs_review / rejected); analytic confidence "
    "(confirmed / probable / unverified / inferred / speculative) is tracked "
    "separately and does not by itself mean a finding was confirmed in review. "
    "A needs_review finding can carry analytic confidence 'confirmed'."
)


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


def _looks_binary(raw: bytes) -> bool:
    if not raw:
        return False
    if b"\x00" in raw:
        return True
    sample = raw[:1024]
    control = sum(1 for byte in sample if byte < 32 and byte not in (9, 10, 13))
    return control / len(sample) > 0.30


def _decode_dossier_content(
    raw: bytes | None,
    *,
    max_content_bytes: int = MAX_DOSSIER_CONTENT_BYTES,
) -> tuple[dict[str, Any], str]:
    """Decode bounded content and return (parsed JSON object, preview text)."""

    if raw is None:
        return {}, ""
    truncated = len(raw) > max_content_bytes
    sample = raw[:max_content_bytes]
    if not sample or _looks_binary(sample):
        return {}, ""
    if truncated:
        return {}, sample.decode("utf-8", errors="replace")[:_RAW_TEXT_PREVIEW_CHARS]
    parsed, raw_text = _parse_json(sample)
    return parsed or {}, raw_text[:_RAW_TEXT_PREVIEW_CHARS]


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


def _is_mirror_url(url: str) -> bool:
    parsed = urlparse(url)
    target = f"{parsed.netloc.lower()} {parsed.path.lower()}"
    return any(hint in target for hint in _MIRROR_DOMAIN_HINTS)


def _normalize_profile_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
    except ValueError:
        return raw.rstrip("/")
    if not parsed.scheme or not parsed.netloc:
        return raw.rstrip("/")
    return urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            parsed.path.rstrip("/"),
            parsed.params,
            parsed.query,
            "",
        )
    )


def _target_needles(case: CaseRecord) -> list[str]:
    raw = case.selector.strip().lower()
    if not raw:
        return []
    needles: set[str] = set()

    def _add(value: str) -> None:
        cleaned = value.strip().lstrip("@").strip()
        if len(cleaned) < 2:
            return
        needles.add(cleaned)
        if " " in cleaned:
            needles.add(cleaned.replace(" ", "-"))
            needles.add(cleaned.replace(" ", "_"))
            needles.add(cleaned.replace(" ", ""))

    _add(raw)
    if "@" in raw and not raw.startswith("@"):
        local, _, domain = raw.partition("@")
        _add(local)
        _add(domain)
    for token in raw.split():
        if len(token) >= 3:
            _add(token)
    if raw.startswith("http://") or raw.startswith("https://"):
        host = urlparse(raw).netloc.lower()
        if host:
            _add(host)
    return sorted(needles)


def _matches_target(text: str, needles: list[str]) -> bool:
    haystack = text.lower()
    for needle in needles:
        if needle in haystack:
            return True
        if "-" in needle or "_" in needle:
            spaced = needle.replace("-", " ").replace("_", " ")
            if spaced and spaced in haystack:
                return True
    return False


def _search_result_relevant(
    *,
    url: str,
    title: str,
    snippet: str,
    needles: list[str],
) -> bool:
    combined = f"{title}\n{snippet}\n{url}"
    if _matches_target(combined, needles):
        return True
    if not needles:
        return _is_profile_url(url)
    return False


def _profile_status(url: str, title: str, snippet: str, selector: str) -> str:
    if _is_profile_url(url):
        return "profile"
    needle = selector.strip().lstrip("@").lower()
    if needle and (needle in title.lower() or needle in snippet.lower() or needle in url.lower()):
        return "profile"
    return "mention"


def _normalize_compare_text(value: str) -> str:
    return " ".join(value.lower().split()).strip(" .,;:!?\"'()[]{}")


def _extract_count_tokens(value: str) -> set[str]:
    text = value.lower()
    tokens: set[str] = set()
    for match in re.finditer(r"\b\d[\d,]*\b", text):
        raw = match.group(0).replace(",", "")
        try:
            tokens.add(str(int(raw)))
        except ValueError:
            tokens.add(raw)
    for word in re.findall(r"[a-z]+", text):
        mapped = _NUMBER_WORDS.get(word)
        if mapped is not None:
            tokens.add(mapped)
    return tokens


def _token_overlap(left: str, right: str) -> float:
    left_tokens = {token for token in re.findall(r"[a-z0-9]+", left.lower()) if len(token) > 2}
    right_tokens = {token for token in re.findall(r"[a-z0-9]+", right.lower()) if len(token) > 2}
    if not left_tokens or not right_tokens:
        return 1.0
    return len(left_tokens & right_tokens) / max(1, min(len(left_tokens), len(right_tokens)))


def _snippet_possibly_stale(
    search_title: str,
    search_snippet: str,
    live_title: str,
    live_description: str,
) -> bool:
    search_title_norm = _normalize_compare_text(search_title)
    live_title_norm = _normalize_compare_text(live_title)
    if (
        search_title_norm
        and live_title_norm
        and search_title_norm != live_title_norm
        and search_title_norm not in live_title_norm
        and live_title_norm not in search_title_norm
    ):
        return True
    search_snippet_norm = _normalize_compare_text(search_snippet)
    live_description_norm = _normalize_compare_text(live_description)
    if not search_snippet_norm or not live_description_norm:
        return False
    if search_snippet_norm == live_description_norm:
        return False
    if search_snippet_norm in live_description_norm or live_description_norm in search_snippet_norm:
        return False
    if _extract_count_tokens(search_snippet_norm) != _extract_count_tokens(live_description_norm):
        return True
    return _token_overlap(search_snippet_norm, live_description_norm) < 0.7


def _extract_provider_errors(content: dict[str, Any]) -> tuple[set[str], list[str]]:
    raw_errors = content.get("errors")
    if not isinstance(raw_errors, list):
        return set(), []
    providers: set[str] = set()
    messages: list[str] = []
    for raw in raw_errors[:10]:
        item = _as_dict(raw) if isinstance(raw, dict) else {"error": raw}
        provider = _first_str(item, ("provider", "name", "source", "tool"))
        detail = _flatten(
            item.get("error") or item.get("message") or item.get("detail") or item,
            limit=200,
        )
        if provider:
            providers.add(provider.lower())
            messages.append(f"{provider}: {detail}" if detail else provider)
        elif detail:
            messages.append(detail)
    return providers, messages[:10]


def _build_profiles_and_sources(
    evidence: list[EvidenceRecord],
    case: CaseRecord,
    content_for: Callable[[EvidenceRecord], tuple[dict[str, Any], str]],
) -> tuple[list[dict[str, Any]], int, list[dict[str, Any]], dict[str, dict[str, Any]]]:
    profiles: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    fetched_pages: dict[str, dict[str, Any]] = {}
    needles = _target_needles(case)
    irrelevant_filtered = 0

    sources: list[dict[str, Any]] = []
    source_index: dict[str, dict[str, Any]] = {}
    by_sha: dict[str, dict[str, Any]] = {}

    def _add(
        *,
        url: str,
        title: str,
        snippet: str,
        provider: str,
        evidence_id: str,
        retrieved_at: str | None = None,
        partial_provider_result: bool = False,
        provider_errors: list[str] | None = None,
    ) -> None:
        normalized_url = _normalize_profile_url(url)
        if not normalized_url:
            return
        existing = profiles.get(normalized_url)
        if existing is None:
            profiles[normalized_url] = {
                "url": normalized_url,
                "domain": _domain_from_url(normalized_url),
                "title": title,
                "snippet": snippet,
                "provider": provider,
                "evidence_ids": [evidence_id],
                "fetched": False,
                "status": "unknown",
                "snippet_provider": provider or None,
                "snippet_evidence_id": evidence_id,
                "snippet_retrieved_at": retrieved_at,
                "search_title": title,
                "search_snippet": snippet,
                "live_title": None,
                "live_description": None,
                "fetched_evidence_id": None,
                "fetched_at": None,
                "page_retrieved_at": None,
                "snippet_possibly_stale": False,
                "partial_provider_result": partial_provider_result,
                "provider_errors": list(provider_errors or []),
                "mirror": False,
                "credibility": "unverified",
            }
            order.append(normalized_url)
            return
        if evidence_id not in existing["evidence_ids"]:
            existing["evidence_ids"].append(evidence_id)
        if not existing["title"] and title:
            existing["title"] = title
        if not existing["snippet"] and snippet:
            existing["snippet"] = snippet
        if not existing["search_title"] and title:
            existing["search_title"] = title
        if not existing["search_snippet"] and snippet:
            existing["search_snippet"] = snippet
        if not existing["snippet_provider"] and provider:
            existing["snippet_provider"] = provider
        if not existing["snippet_evidence_id"] and evidence_id:
            existing["snippet_evidence_id"] = evidence_id
        if not existing["snippet_retrieved_at"] and retrieved_at:
            existing["snippet_retrieved_at"] = retrieved_at
        if not existing["provider"] and provider:
            existing["provider"] = provider
        if partial_provider_result:
            existing["partial_provider_result"] = True
        for message in provider_errors or []:
            if message not in existing["provider_errors"] and len(existing["provider_errors"]) < 10:
                existing["provider_errors"].append(message)

    for record in evidence:
        content, raw_text = content_for(record)
        content = content or {}
        tool_name = _tool_name_from_parser(record.parser_version)
        retrieved_at = record.retrieved_at.isoformat()

        duplicate_of = by_sha.get(record.sha256) if record.sha256 else None
        if duplicate_of is not None:
            duplicate_of["evidence_ids"].append(record.id)
            duplicate_of["duplicate_evidence_ids"].append(record.id)
            duplicate_of["duplicate_count"] = len(duplicate_of["duplicate_evidence_ids"])
            for redaction in record.redactions:
                if redaction not in duplicate_of["redactions"]:
                    duplicate_of["redactions"].append(redaction)
            source_index[record.id] = dict(duplicate_of)
        else:
            content_url, domain = _source_url_for_domain(record, content)
            title = _content_title(content, record.source_url)
            if domain == "" and content_url:
                domain = _domain_from_url(content_url)
            preview = _content_preview(content, raw_text)
            source = {
                "id": record.id,
                "url": content_url or record.source_url,
                "domain": domain,
                "title": title,
                "source_url": record.source_url,
                "tool_call_id": record.tool_call_id,
                "tool_name": tool_name,
                "retrieved_at": retrieved_at,
                "sha256": record.sha256,
                "preview": preview,
                "parser_version": record.parser_version,
                "size_bytes": record.size_bytes,
                "redactions": list(record.redactions),
                "evidence_ids": [record.id],
                "duplicate_evidence_ids": [],
                "duplicate_count": 0,
            }
            sources.append(source)
            if record.sha256:
                by_sha[record.sha256] = source
            source_index[record.id] = dict(source)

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
                    "page_retrieved_at": retrieved_at,
                    "fetched_at": _first_str(content, ("fetched_at",)) or retrieved_at,
                }
                for page_url in page_urls:
                    fetched_pages[_normalize_profile_url(page_url)] = page_info

        if tool_name == "web_search":
            raw_results = content.get("results")
            providers = content.get("providers")
            errored_providers, provider_errors = _extract_provider_errors(content)
            partial_provider_result = bool(provider_errors)
            default_provider = (
                providers[0]
                if isinstance(providers, list) and providers and isinstance(providers[0], str)
                else tool_name
            )
            if isinstance(raw_results, list):
                for raw in raw_results:
                    item = _as_dict(raw)
                    url = _first_str(item, ("url",))
                    item_provider = _first_str(item, ("provider",)) or default_provider
                    if item_provider.lower() in errored_providers:
                        irrelevant_filtered += 1
                        continue
                    title = _first_str(item, ("title",)) or url
                    snippet = _first_str(item, ("snippet", "description"))
                    if not _search_result_relevant(
                        url=url, title=title, snippet=snippet, needles=needles
                    ):
                        irrelevant_filtered += 1
                        continue
                    _add(
                        url=url,
                        title=title,
                        snippet=snippet,
                        provider=item_provider,
                        evidence_id=record.id,
                        retrieved_at=retrieved_at,
                        partial_provider_result=partial_provider_result,
                        provider_errors=provider_errors,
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
                    title = login or url
                    snippet = _first_str(item, ("type", "bio"))
                    if not _search_result_relevant(
                        url=url, title=title, snippet=snippet, needles=needles
                    ):
                        irrelevant_filtered += 1
                        continue
                    _add(
                        url=url,
                        title=title,
                        snippet=snippet,
                        provider=_first_str(item, ("provider",)) or "github",
                        evidence_id=record.id,
                        retrieved_at=retrieved_at,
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
                retrieved_at=retrieved_at,
            )
        elif tool_name == "wikipedia_search":
            results = content.get("results")
            if isinstance(results, list):
                for raw in results:
                    item = _as_dict(raw)
                    url = _first_str(item, ("url",))
                    title = _first_str(item, ("title",)) or url
                    snippet = _first_str(item, ("snippet", "description"))
                    if not _search_result_relevant(
                        url=url, title=title, snippet=snippet, needles=needles
                    ):
                        irrelevant_filtered += 1
                        continue
                    _add(
                        url=url,
                        title=title,
                        snippet=snippet,
                        provider=_first_str(item, ("provider",)) or "wikipedia",
                        evidence_id=record.id,
                        retrieved_at=retrieved_at,
                    )
        elif tool_name == "wikipedia_summary":
            url = _first_str(content, ("url",))
            _add(
                url=url,
                title=_first_str(content, ("title",)) or url,
                snippet=_first_str(content, ("extract", "description")),
                provider=_first_str(content, ("provider",)) or "wikipedia",
                evidence_id=record.id,
                retrieved_at=retrieved_at,
            )
        elif tool_name == "wikidata_search":
            results = content.get("results")
            if isinstance(results, list):
                for raw in results:
                    item = _as_dict(raw)
                    url = _first_str(item, ("url",))
                    title = _first_str(item, ("label", "title")) or url
                    snippet = _first_str(item, ("description", "snippet"))
                    if not _search_result_relevant(
                        url=url, title=title, snippet=snippet, needles=needles
                    ):
                        irrelevant_filtered += 1
                        continue
                    _add(
                        url=url,
                        title=title,
                        snippet=snippet,
                        provider=_first_str(item, ("provider",)) or "wikidata",
                        evidence_id=record.id,
                        retrieved_at=retrieved_at,
                    )
        elif tool_name == "wikidata_entity":
            url = _first_str(content, ("url",))
            _add(
                url=url,
                title=_first_str(content, ("label", "title")) or url,
                snippet=_first_str(content, ("description",)),
                provider=_first_str(content, ("provider",)) or "wikidata",
                evidence_id=record.id,
                retrieved_at=retrieved_at,
            )

    for url in order:
        profile = profiles[url]
        # fetched_pages indexes both the original url and final_url, so redirects
        # still enrich the discovered profile.
        page = fetched_pages.get(url)
        search_title = str(profile.get("search_title") or profile.get("title") or "")
        search_snippet = str(profile.get("search_snippet") or profile.get("snippet") or "")
        if page is not None:
            profile["fetched"] = True
            page_evidence_id = page["evidence_id"]
            if page_evidence_id not in profile["evidence_ids"]:
                profile["evidence_ids"].append(page_evidence_id)
            profile["fetched_evidence_id"] = page_evidence_id
            profile["fetched_at"] = page["fetched_at"]
            profile["page_retrieved_at"] = page["page_retrieved_at"]
            profile["live_title"] = page["title"] or None
            profile["live_description"] = page["description"] or None
            if page["title"]:
                profile["title"] = page["title"]
            if page["description"]:
                profile["snippet"] = page["description"]
            profile["snippet_possibly_stale"] = _snippet_possibly_stale(
                search_title,
                search_snippet,
                page["title"],
                page["description"],
            )
        profile["title"] = profile["title"] or url
        profile["snippet"] = profile["snippet"] or ""
        profile["status"] = _profile_status(
            url, str(profile["title"]), str(profile["snippet"]), case.selector
        )
        mirror = _is_mirror_url(url)
        profile["mirror"] = mirror
        if mirror:
            profile["credibility"] = "mirror"
        elif profile["fetched"] or (_is_profile_url(url) and profile["status"] == "profile"):
            profile["credibility"] = "primary"
        else:
            profile["credibility"] = "unverified"

    result = [profiles[url] for url in order]
    result.sort(key=lambda item: 0 if item["fetched"] else 1)
    return result, irrelevant_filtered, sources, source_index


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
    *,
    irrelevant_search_results_filtered: int = 0,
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
        "irrelevant_search_results_filtered": irrelevant_search_results_filtered,
        "finding_status_note": CONFIDENCE_VS_STATUS_NOTE,
    }


def _build_limitations(
    research_map: ResearchMap,
    events: list[EventEnvelope],
    *,
    irrelevant_search_results_filtered: int = 0,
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
    limitations: dict[str, Any] = {
        "open_gaps": open_gaps,
        "open_hypotheses": open_hypotheses,
        "failed_tool_calls": failed_tool_calls,
        "partial_tool_calls": partial_tool_calls,
        "pending_identity_candidates": pending_identity_candidates,
        "irrelevant_search_results_filtered": irrelevant_search_results_filtered,
        "finding_status_note": CONFIDENCE_VS_STATUS_NOTE,
    }
    if irrelevant_search_results_filtered:
        limitations["irrelevant_search_results_note"] = (
            f"{irrelevant_search_results_filtered} search result(s) were filtered out as "
            "unrelated to the case selector."
        )
    return limitations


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
    *,
    content_loader: Callable[[EvidenceRecord], bytes | None] | None = None,
) -> dict[str, Any]:
    """Aggregate case data, research map, evidence, and events into a dossier.

    Evidence content is decoded and parsed one record at a time; callers such as
    the service can pass a bounded ``content_loader`` instead of preloading all
    blobs into memory.
    """

    contents = evidence_content or {}

    def _content_for(record: EvidenceRecord) -> tuple[dict[str, Any], str]:
        if content_loader is not None:
            raw = content_loader(record)
        else:
            raw = contents.get(record.id)
        if raw is not None and record.size_bytes > MAX_DOSSIER_CONTENT_BYTES:
            raw = raw[: MAX_DOSSIER_CONTENT_BYTES + 1]
        return _decode_dossier_content(raw)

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
            "platform_evidence": {
                platform: list(evidence_ids)
                for platform, evidence_ids in node.platform_evidence.items()
            },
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
    profiles, irrelevant_search_results_filtered, sources, source_index = (
        _build_profiles_and_sources(evidence, case, _content_for)
    )
    queries = _extract_queries(events)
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
    confidence_breakdown: dict[str, int] = {
        **{value: 0 for value in _CONFIDENCE_VALUES},
        "unspecified": 0,
    }
    for bucket in ("confirmed", "needs_review", "rejected"):
        for item in findings[bucket]:
            confidence = item.get("confidence")
            key = str(confidence) if confidence in confidence_breakdown else "unspecified"
            confidence_breakdown[key] += 1
    summary = {
        "entities": len(entities),
        "findings": sum(len(items) for items in findings.values()),
        "confirmed_findings": len(findings["confirmed"]),
        "needs_review_findings": len(findings["needs_review"]),
        "rejected_findings": len(findings["rejected"]),
        "findings_with_confirmed_confidence": confidence_breakdown["confirmed"],
        "confidence_breakdown": confidence_breakdown,
        "evidence": len(evidence),
        "sources": len(sources),
        "domains": len(domains),
        "queries": len(queries),
        "gaps": len(gaps),
        "identities": len(identities),
    }
    methodology = _build_methodology(
        evidence,
        sources,
        queries,
        events,
        irrelevant_search_results_filtered=irrelevant_search_results_filtered,
    )
    limitations = _build_limitations(
        research_map,
        events,
        irrelevant_search_results_filtered=irrelevant_search_results_filtered,
    )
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
        target_platform_evidence = target.get("platform_evidence")
        if isinstance(target_platform_evidence, dict) and target_platform_evidence:
            rendered = []
            for platform, ids in target_platform_evidence.items():
                id_list = [str(item) for item in ids or [] if str(item).strip()]
                if id_list:
                    rendered.append(f"{platform}: " + ", ".join(f"`{item}`" for item in id_list))
            if rendered:
                target_bits.append("**Platform evidence:** " + "; ".join(rendered))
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
            if key == "confidence_breakdown" and isinstance(value, dict):
                rendered_breakdown = ", ".join(f"{name}: {count}" for name, count in value.items())
                lines.append(f"- **confidence breakdown (analytic):** {rendered_breakdown}")
            else:
                lines.append(f"- **{str(key).replace('_', ' ')}:** {value}")
        if "findings_with_confirmed_confidence" in summary:
            lines.append(
                "- Finding counts are by review status (confirmed / needs_review / "
                "rejected); analytic confidence (confirmed / probable / unverified / "
                "inferred / speculative) is separate and does not by itself mean a "
                "finding was confirmed in review."
            )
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
            platform_evidence = entity.get("platform_evidence")
            if isinstance(platform_evidence, dict) and platform_evidence:
                rendered_platform_evidence = []
                for platform, ids in platform_evidence.items():
                    id_list = [str(item) for item in ids or [] if str(item).strip()]
                    if id_list:
                        rendered_platform_evidence.append(
                            f"{platform}: " + ", ".join(f"`{item}`" for item in id_list)
                        )
                if rendered_platform_evidence:
                    identity_bits.append(
                        "platform evidence: " + "; ".join(rendered_platform_evidence)
                    )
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
        if methodology.get("finding_status_note"):
            lines.append(f"- Finding status vs confidence: {methodology['finding_status_note']}")
        filtered = methodology.get("irrelevant_search_results_filtered")
        if isinstance(filtered, int) and filtered > 0:
            lines.append(f"- Search results filtered as unrelated to the selector: {filtered}")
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
        credibility = str(profile.get("credibility") or "")
        if profile.get("mirror"):
            line += " — credibility: mirror (unverified)"
        elif credibility and credibility != "primary":
            line += f" — credibility: {credibility}"
        if snippet:
            line += f" — {snippet}"
        if profile.get("snippet_possibly_stale") and profile.get("search_snippet"):
            line += f" — search snippet (possibly stale): {profile.get('search_snippet')}"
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
    filtered_results = limitations.get("irrelevant_search_results_filtered")
    if isinstance(filtered_results, int) and filtered_results > 0:
        limitation_lines.append(
            f"- {filtered_results} search result(s) were filtered out as unrelated to "
            "the case selector."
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
        duplicates = [
            str(item) for item in source.get("duplicate_evidence_ids") or [] if str(item).strip()
        ]
        if duplicates:
            lines.append(
                "  - Identical content also retained as: "
                + ", ".join(f"`{item}`" for item in duplicates)
            )
        if source.get("preview"):
            lines.append(f"  - Preview: {source.get('preview')}")
    lines.append("")
    return "\n".join(lines)
