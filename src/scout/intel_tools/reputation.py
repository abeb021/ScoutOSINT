"""Passive domain/host reputation lookups: Tranco popularity and URLhaus."""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import quote

import httpx

from .errors import IntelToolError
from .http import parse_error_hint, parse_json_body, redact_secrets, request_bytes
from .validation import (
    DEFAULT_TIMEOUT,
    bounded_text,
    collapse,
    int_or_none,
    normalize_domain_name,
    normalize_host,
)

TRANCO_API_URL = "https://tranco-list.eu/api/ranks/domain"
TRANCO_QUERY_URL = "https://tranco-list.eu/query"
URLHAUS_HOST_URL = "https://urlhaus-api.abuse.ch/v1/host/"
URLHAUS_HOST_PAGE = "https://urlhaus.abuse.ch/host"

MAX_TRANCO_RANKS = 100
MAX_URLHAUS_URLS = 20
MAX_URLHAUS_BLACKLISTS = 20


def _http_failure(provider: str, status: int, body: bytes) -> IntelToolError:
    hint = parse_error_hint(body)
    suffix = f": {hint}" if hint else ""
    if status == 429:
        return IntelToolError(
            f"{provider} rate limit or quota exceeded (HTTP 429); retry later{suffix}"
        )
    if status in {401, 403}:
        return IntelToolError(f"{provider} denied access (HTTP {status}){suffix}")
    return IntelToolError(f"{provider} returned HTTP {status}{suffix}")


def _normalize_rank_entry(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    rank = int_or_none(raw.get("rank"))
    if rank is None or rank <= 0:
        return None
    date_value = raw.get("date") or raw.get("updated") or raw.get("timestamp")
    date_text = bounded_text(date_value, 40) if date_value is not None else None
    return {"rank": rank, "date": date_text}


def tranco_rank(
    domain: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up a domain's Tranco popularity rank via the public API (passive)."""

    normalized = normalize_domain_name(domain, field="domain")
    url = f"{TRANCO_API_URL}/{quote(normalized, safe='')}"
    status, _headers, body = request_bytes(
        client,
        "GET",
        url,
        provider="Tranco",
        timeout=timeout,
        headers={"Accept": "application/json"},
    )
    if status == 404:
        return {
            "source": "tranco",
            "domain": normalized,
            "found": False,
            "latest_rank": None,
            "latest_date": None,
            "ranks": [],
            "rank_count": 0,
            "truncated": False,
            "api_url": url,
            "query_url": f"{TRANCO_QUERY_URL}?q={quote(normalized, safe='')}",
            "error": f"no Tranco rank found for {normalized} (HTTP 404)",
            "notes": [
                "Tranco is a research popularity ranking; absence means no listed rank, "
                "not that the domain is unreachable."
            ],
        }
    if status != 200:
        raise _http_failure("Tranco", status, body)

    payload = parse_json_body(body, provider="Tranco")
    raw_ranks: list[Any]
    if isinstance(payload, dict):
        candidate = payload.get("ranks")
        if isinstance(candidate, list):
            raw_ranks = candidate
        elif payload.get("rank") is not None:
            raw_ranks = [payload]
        else:
            raw_ranks = []
    elif isinstance(payload, list):
        raw_ranks = payload
    else:
        raise IntelToolError("Tranco returned an unexpected response shape")

    entries: list[dict[str, Any]] = []
    for raw in raw_ranks:
        entry = _normalize_rank_entry(raw)
        if entry is not None:
            entries.append(entry)
    entries.sort(key=lambda item: (str(item["date"] or ""), -int(item["rank"])), reverse=True)
    total = len(entries)
    truncated = total > MAX_TRANCO_RANKS
    ranks = entries[:MAX_TRANCO_RANKS]
    found = bool(ranks)
    latest = ranks[0] if ranks else None
    result: dict[str, Any] = {
        "source": "tranco",
        "domain": normalized,
        "found": found,
        "latest_rank": latest["rank"] if latest else None,
        "latest_date": latest["date"] if latest else None,
        "ranks": ranks,
        "rank_count": total,
        "truncated": truncated,
        "api_url": url,
        "query_url": f"{TRANCO_QUERY_URL}?q={quote(normalized, safe='')}",
        "error": None if found else f"no Tranco rank found for {normalized}",
        "notes": [
            "Tranco rank is a third-party popularity ranking, not a safety or ownership "
            "verdict; lower numbers are more popular."
        ],
    }
    return result


def _resolve_urlhaus_key(api_key: str | None) -> str:
    if api_key is not None:
        candidate = api_key.strip()
    else:
        candidate = ""
        for env_name in ("URLHAUS_AUTH_KEY", "ABUSE_CH_AUTH_KEY"):
            value = os.environ.get(env_name, "").strip()
            if value:
                candidate = value
                break
    if candidate and any(character.isspace() for character in candidate):
        raise IntelToolError("configured URLhaus Auth-Key contains invalid whitespace")
    return candidate


def _normalize_blacklists(value: Any) -> dict[str, str] | list[str] | None:
    if isinstance(value, dict):
        normalized: dict[str, str] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_URLHAUS_BLACKLISTS:
                break
            if not isinstance(key, str):
                continue
            text = bounded_text(item, 120) if not isinstance(item, bool) else str(item)
            if text is not None:
                normalized[collapse(key)[:60]] = text
        return normalized
    if isinstance(value, list):
        items: list[str] = []
        for raw in value[:MAX_URLHAUS_BLACKLISTS]:
            text = bounded_text(raw, 120)
            if text is not None and text not in items:
                items.append(text)
        return items
    return None


def _normalize_urlhaus_url(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    url_value = raw.get("url")
    normalized_url = bounded_text(url_value, 2048)
    if normalized_url is not None and not normalized_url.lower().startswith(
        ("http://", "https://")
    ):
        normalized_url = None
    status = bounded_text(raw.get("url_status") or raw.get("status"), 40)
    threat = bounded_text(raw.get("threat"), 80)
    tags_raw = raw.get("tags")
    tags: list[str] = []
    if isinstance(tags_raw, list):
        for tag in tags_raw[:10]:
            text = bounded_text(tag, 40)
            if text is not None and text not in tags:
                tags.append(text)
    elif isinstance(tags_raw, str):
        for tag in tags_raw.split(",")[:10]:
            text = bounded_text(tag, 40)
            if text is not None and text not in tags:
                tags.append(text)
    return {
        "id": bounded_text(raw.get("id"), 80),
        "url": normalized_url,
        "status": status.lower() if status else None,
        "threat": threat.lower() if threat else None,
        "tags": tags,
        "date_added": bounded_text(
            raw.get("date_added") or raw.get("dateadded") or raw.get("added"), 40
        ),
        "reporter": bounded_text(raw.get("reporter"), 80),
    }


def urlhaus_host(
    host: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Check a host against URLhaus's passive host reputation API.

    Sends only the host indicator (never a URL for scanning). An optional
    abuse.ch ``Auth-Key`` can be supplied via ``URLHAUS_AUTH_KEY`` or
    ``ABUSE_CH_AUTH_KEY``.
    """

    normalized, kind = normalize_host(host, field="host")
    key = _resolve_urlhaus_key(api_key)
    headers = {"Accept": "application/json"}
    if key:
        headers["Auth-Key"] = key
    status, _headers, body = request_bytes(
        client,
        "POST",
        URLHAUS_HOST_URL,
        provider="URLhaus",
        timeout=timeout,
        data={"host": normalized},
        headers=headers,
        secrets=(key,) if key else (),
    )
    secrets = (key,) if key else ()
    if status == 404:
        return {
            "source": "urlhaus",
            "host": normalized,
            "host_kind": kind,
            "found": False,
            "query_status": "no_results",
            "url_count": 0,
            "online_count": 0,
            "urls": [],
            "reputation": None,
            "blacklists": None,
            "source_url": f"{URLHAUS_HOST_PAGE}/{normalized}/",
            "error": None,
            "notes": [
                "URLhaus returned no entry for this host; this is passive lookup only and "
                "no URL was submitted for scanning."
            ],
        }
    if status in {401, 403}:
        raise IntelToolError(
            "URLhaus authentication required or rejected "
            f"(HTTP {status}); set URLHAUS_AUTH_KEY or ABUSE_CH_AUTH_KEY if the API "
            "requires an abuse.ch Auth-Key"
        )
    if status == 429:
        raise IntelToolError("URLhaus rate limit exceeded (HTTP 429); retry later")
    if status != 200:
        hint = parse_error_hint(body, secrets=secrets)
        suffix = f": {hint}" if hint else ""
        raise IntelToolError(f"URLhaus returned HTTP {status}{suffix}")

    payload = parse_json_body(body, provider="URLhaus")
    if not isinstance(payload, dict):
        raise IntelToolError("URLhaus returned an unexpected response shape")
    raw_status = payload.get("query_status")
    query_status = str(raw_status).strip().lower() if raw_status is not None else ""

    if not query_status:
        raw_error = payload.get("error") or payload.get("message")
        if isinstance(raw_error, str) and raw_error.strip():
            detail = redact_secrets(collapse(raw_error), secrets)
            if "auth" in detail.lower() or "key" in detail.lower():
                raise IntelToolError(
                    "URLhaus authentication required or invalid; set URLHAUS_AUTH_KEY or "
                    f"ABUSE_CH_AUTH_KEY ({detail[:200]})"
                )
            raise IntelToolError(f"URLhaus returned an error: {detail[:200]}")

    if query_status in {"no_results", "no_result", "not_found", "notfound"} or (
        not query_status and not payload.get("urls")
    ):
        return {
            "source": "urlhaus",
            "host": normalized,
            "host_kind": kind,
            "found": False,
            "query_status": query_status or "no_results",
            "url_count": 0,
            "online_count": 0,
            "urls": [],
            "reputation": None,
            "blacklists": _normalize_blacklists(payload.get("blacklists")),
            "source_url": f"{URLHAUS_HOST_PAGE}/{normalized}/",
            "error": None,
            "notes": [
                "URLhaus returned no entry for this host; this is passive lookup only and "
                "no URL was submitted for scanning."
            ],
        }
    if query_status and query_status not in {"ok", "success"}:
        if "auth" in query_status or "key" in query_status or "unauthorized" in query_status:
            raise IntelToolError(
                "URLhaus authentication required or rejected; set URLHAUS_AUTH_KEY or "
                "ABUSE_CH_AUTH_KEY"
            )
        if "rate" in query_status or "limit" in query_status:
            raise IntelToolError("URLhaus rate limit exceeded; retry later")
        raise IntelToolError(f"URLhaus returned error status: {query_status}")

    raw_urls = payload.get("urls")
    urls_raw: list[Any] = raw_urls if isinstance(raw_urls, list) else []
    urls: list[dict[str, Any]] = []
    for raw in urls_raw[:MAX_URLHAUS_URLS]:
        item = _normalize_urlhaus_url(raw)
        if item is not None:
            urls.append(item)
    online_from_list = sum(
        1
        for entry in urls_raw
        if isinstance(entry, dict)
        and str(entry.get("url_status") or entry.get("status") or "").lower() == "online"
    )
    url_count = int_or_none(payload.get("url_count"))
    if url_count is None:
        url_count = len(urls_raw)
    online_count = int_or_none(payload.get("online_count"))
    if online_count is None:
        online_count = online_from_list
    reputation = payload.get("reputation")
    reputation_text = (
        bounded_text(reputation, 120) if not isinstance(reputation, (dict, list)) else None
    )
    found = bool(urls) or url_count > 0 or bool(payload.get("blacklists"))
    result: dict[str, Any] = {
        "source": "urlhaus",
        "host": normalized,
        "host_kind": kind,
        "found": found,
        "query_status": query_status or ("ok" if found else "no_results"),
        "url_count": url_count,
        "online_count": online_count,
        "urls": urls,
        "urls_truncated": len(urls_raw) > MAX_URLHAUS_URLS,
        "reputation": reputation_text,
        "blacklists": _normalize_blacklists(payload.get("blacklists")),
        "source_url": f"{URLHAUS_HOST_PAGE}/{normalized}/",
        "error": None,
        "notes": [
            "Passive URLhaus host lookup only: no URL was submitted for scanning and no "
            "target host was contacted.",
            "A URLhaus listing is a third-party abuse report, not an ownership or "
            "maliciousness verdict.",
        ],
    }
    return result
