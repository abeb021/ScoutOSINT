"""Keyed passive OSINT API lookups: Shodan, VirusTotal v3 and IP2Location.io.

API keys come only from environment variables (or an explicit test-injected
argument) and are sent via headers where the provider supports it. Shodan's
official REST API requires its key as a query parameter; error text is
redacted so keys are never echoed in tool errors. Every request is bounded by
a hard timeout and a maximum response byte size, and all helpers accept an
injected ``httpx.Client`` for hermetic tests with ``httpx.MockTransport``.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import math
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from ..dns_tools import USER_AGENT, normalize_domain, query
from .errors import OsintToolError

DEFAULT_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 2_000_000
MAX_SHODAN_SERVICES = 50
MAX_SHODAN_BANNER_CHARS = 600
MAX_VT_DETECTIONS = 25
MAX_VT_LIST_ITEMS = 25
MAX_VT_CATEGORIES = 25
MAX_VULNS = 500

SHODAN_API_URL = "https://api.shodan.io"
VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3"
IP2LOCATION_API_URL = "https://api.ip2location.io/"
VIRUSTOTAL_GUI_URL = "https://www.virustotal.com/gui"

_KEY_QUERY_RE = re.compile(r"(?i)([?&](?:key|apikey|api_key|token)=)([^&\s]+)")
_HASH_RE = re.compile(r"^[0-9a-fA-F]+$")
_VT_STAT_KEYS = ("harmless", "malicious", "suspicious", "undetected", "timeout")
_VT_GUI_PATHS = {
    "domain": "domain",
    "ip": "ip-address",
    "hash": "file",
    "url": "url",
}


@contextmanager
def _client_scope(client: httpx.Client | None, timeout: float) -> Iterator[httpx.Client]:
    if client is not None:
        yield client
        return
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as owned:
        yield owned


def _api_key(api_key: str | None, env_name: str, tool_name: str) -> str:
    value = api_key if api_key is not None else os.environ.get(env_name, "")
    key = value.strip() if isinstance(value, str) else ""
    if not key:
        raise OsintToolError(
            f"{env_name} is not set; set {env_name} in the environment or MCP server env "
            f"to use {tool_name}"
        )
    if any(char.isspace() for char in key):
        raise OsintToolError(f"{env_name} contains invalid whitespace")
    return key


def _redact(text: str, secret: str | None = None) -> str:
    value = _KEY_QUERY_RE.sub(r"\1***", text)
    if secret:
        value = value.replace(secret, "***")
    return value


def _collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _short(text: str, limit: int) -> str:
    collapsed = _collapse(text)
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[:limit].rstrip() + "..."


def _error_detail(body: bytes, secret: str | None) -> str:
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return ""
    detail: Any = None
    try:
        payload = json.loads(text)
    except (ValueError, TypeError):
        detail = text
    else:
        if isinstance(payload, dict):
            error = payload.get("error")
            if isinstance(error, str):
                detail = error
            elif isinstance(error, dict):
                message = error.get("message") or error.get("error_message")
                reason = error.get("reason")
                if isinstance(message, str) and message.strip():
                    detail = (
                        f"{message.strip()} ({reason.strip()})"
                        if isinstance(reason, str) and reason.strip()
                        else message.strip()
                    )
                else:
                    detail = reason or error.get("code")
            if detail is None:
                for key in ("message", "detail", "description"):
                    candidate = payload.get(key)
                    if isinstance(candidate, str) and candidate.strip():
                        detail = candidate
                        break
        elif isinstance(payload, str):
            detail = payload
    if detail is None:
        return ""
    return _short(_redact(str(detail), secret), 240)


def _status_error(provider: str, status: int, body: bytes, secret: str | None) -> str:
    detail = _error_detail(body, secret)
    if status == 400:
        base = f"{provider} rejected the request (HTTP 400)"
    elif status == 401:
        base = f"{provider} authentication failed (HTTP 401); check the configured API key"
    elif status == 402:
        base = f"{provider} account credits exhausted (HTTP 402); check your plan or credits"
    elif status == 403:
        base = f"{provider} denied access (HTTP 403); check API key permissions or account access"
    elif status == 404:
        base = f"{provider} returned HTTP 404 (not found)"
    elif status == 422:
        base = f"{provider} rejected the request (HTTP 422)"
    elif status == 429:
        base = f"{provider} rate limit or quota exceeded (HTTP 429); retry later"
    else:
        base = f"{provider} returned HTTP {status}"
    return f"{base}: {detail}" if detail else base


def _request_json(
    provider: str,
    url: str,
    *,
    headers: dict[str, str],
    params: dict[str, str] | None,
    client: httpx.Client | None,
    timeout: float,
    secret: str | None = None,
    allow_not_found: bool = False,
    method: str = "GET",
    json_body: Any = None,
) -> tuple[int, Any]:
    if timeout <= 0:
        raise OsintToolError("timeout must be positive")
    body = b""
    status = 0
    with _client_scope(client, timeout) as http:
        try:
            with http.stream(
                method,
                url,
                params=params,
                headers=headers,
                json=json_body,
                timeout=timeout,
                follow_redirects=False,
            ) as response:
                status = response.status_code
                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_bytes():
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > MAX_RESPONSE_BYTES:
                        raise OsintToolError(
                            f"{provider} response exceeded {MAX_RESPONSE_BYTES} byte limit"
                        )
                    chunks.append(chunk)
                body = b"".join(chunks)
        except OsintToolError:
            raise
        except httpx.HTTPError as exc:
            detail = _short(_redact(str(exc), secret), 300)
            raise OsintToolError(
                f"{provider} request failed: {detail or type(exc).__name__}"
            ) from exc

    if 300 <= status < 400:
        raise OsintToolError(f"{provider} returned unexpected redirect (HTTP {status})")
    if status == 404 and allow_not_found:
        try:
            payload: Any = json.loads(body.decode("utf-8")) if body else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = None
        return status, payload
    if status >= 400:
        raise OsintToolError(_status_error(provider, status, body, secret))
    if not body:
        raise OsintToolError(f"{provider} returned an empty response")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OsintToolError(f"{provider} returned non-JSON response") from exc
    return status, payload


def _normalize_public_ip(value: str, *, provider: str) -> str:
    candidate = value.strip() if isinstance(value, str) else ""
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise OsintToolError(f"invalid IP address for {provider}: {value!r}") from exc
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    if not parsed.is_global:
        raise OsintToolError(f"{provider} lookup requires a public IP address")
    return str(parsed)


def _normalize_host_domain(value: str, *, provider: str) -> str:
    raw = value.strip() if isinstance(value, str) else ""
    try:
        normalized = normalize_domain(raw)
    except ValueError as exc:
        raise OsintToolError(f"invalid domain for {provider}: {value!r}") from exc
    if "_" in normalized:
        raise OsintToolError(f"invalid domain for {provider}: {value!r}")
    return normalized


def _number_or_none(value: Any) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return None


def _bool_or_none(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _text_or_none(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (str, int, float)):
        text = str(value).strip()
        return text or None
    return None


def _int_or_zero(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return int(value)
    return 0


def _string_list(value: Any, *, limit: int | None = None) -> list[str]:
    if not isinstance(value, list):
        return []
    items = sorted({item.strip() for item in value if isinstance(item, str) and item.strip()})
    if limit is not None and len(items) > limit:
        return items[:limit]
    return items


def _int_list(value: Any) -> list[int]:
    if not isinstance(value, list):
        return []
    numbers: set[int] = set()
    for item in value:
        if isinstance(item, int) and not isinstance(item, bool):
            numbers.add(item)
    return sorted(numbers)


def _shodan_base(ip: str, resolved_from: str | None) -> dict[str, Any]:
    return {
        "source": "shodan",
        "found": False,
        "ip": ip,
        "resolved_from": resolved_from,
        "hostnames": [],
        "domains": [],
        "tags": [],
        "ports": [],
        "vulns": [],
        "services": [],
        "os": None,
        "org": None,
        "isp": None,
        "asn": None,
        "city": None,
        "region_code": None,
        "country_code": None,
        "country_name": None,
        "latitude": None,
        "longitude": None,
        "last_update": None,
        "truncated": False,
    }


def _normalize_shodan_payload(
    result: dict[str, Any], payload: dict[str, Any], ip: str
) -> dict[str, Any]:
    result["found"] = True
    result["ip"] = _text_or_none(payload.get("ip_str")) or ip
    result["hostnames"] = _string_list(payload.get("hostnames"))
    result["domains"] = _string_list(payload.get("domains"))
    result["tags"] = _string_list(payload.get("tags"))
    result["os"] = _text_or_none(payload.get("os"))
    result["org"] = _text_or_none(payload.get("org"))
    result["isp"] = _text_or_none(payload.get("isp"))
    result["asn"] = _text_or_none(payload.get("asn"))
    result["city"] = _text_or_none(payload.get("city"))
    result["region_code"] = _text_or_none(payload.get("region_code"))
    result["country_code"] = _text_or_none(payload.get("country_code"))
    result["country_name"] = _text_or_none(payload.get("country_name"))
    result["latitude"] = _number_or_none(payload.get("latitude"))
    result["longitude"] = _number_or_none(payload.get("longitude"))
    result["last_update"] = _text_or_none(payload.get("last_update"))

    raw_vulns = payload.get("vulns")
    if isinstance(raw_vulns, dict):
        vulns = sorted(str(key) for key in raw_vulns)
    elif isinstance(raw_vulns, list):
        vulns = _string_list(raw_vulns)
    else:
        vulns = []
    if len(vulns) > MAX_VULNS:
        result["truncated"] = True
        vulns = vulns[:MAX_VULNS]
    result["vulns"] = vulns

    services: list[dict[str, Any]] = []
    raw_data = payload.get("data")
    if isinstance(raw_data, list):
        if len(raw_data) > MAX_SHODAN_SERVICES:
            result["truncated"] = True
        for item in raw_data[:MAX_SHODAN_SERVICES]:
            if not isinstance(item, dict):
                continue
            raw_banner = item.get("banner")
            banner: str | None = None
            if isinstance(raw_banner, str) and raw_banner.strip():
                banner = raw_banner.strip()
                if len(banner) > MAX_SHODAN_BANNER_CHARS:
                    banner = banner[:MAX_SHODAN_BANNER_CHARS]
                    result["truncated"] = True
            cpes = _string_list(item.get("cpe"))
            services.append(
                {
                    "port": _number_or_none(item.get("port")),
                    "transport": _text_or_none(item.get("transport")),
                    "product": _text_or_none(item.get("product")),
                    "version": _text_or_none(item.get("version")),
                    "timestamp": _text_or_none(item.get("timestamp")),
                    "cpe": cpes,
                    "banner": banner,
                }
            )
    result["services"] = services

    ports = _int_list(payload.get("ports"))
    if not ports:
        ports = sorted(
            {port for service in services if isinstance((port := service.get("port")), int)}
        )
    result["ports"] = ports
    return result


def _resolve_domain_for_shodan(
    domain: str,
    *,
    client: httpx.Client | None,
    timeout: float,
) -> str:
    last_error: str | None = None
    for record_type in ("A", "AAAA"):
        dns_result = query(domain, record_type, client=client, timeout=timeout)
        error = dns_result.get("error")
        if error:
            last_error = str(error)
            continue
        answers = dns_result.get("answers")
        if not isinstance(answers, list):
            continue
        for answer in answers:
            if not isinstance(answer, dict):
                continue
            data = str(answer.get("data") or "").strip()
            try:
                parsed = ipaddress.ip_address(data)
            except ValueError:
                continue
            if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
                parsed = parsed.ipv4_mapped
            if parsed.is_global:
                return str(parsed)
            last_error = f"{domain} resolves to a non-public IP address"
    if last_error:
        raise OsintToolError(f"could not resolve domain {domain} for Shodan lookup: {last_error}")
    raise OsintToolError(
        f"could not resolve domain {domain} for Shodan lookup: no public A/AAAA record"
    )


def shodan_host_lookup(
    ip_or_domain: str,
    *,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up passive Shodan host data for a public IP or hostname."""

    raw = ip_or_domain.strip() if isinstance(ip_or_domain, str) else ""
    if not raw:
        raise OsintToolError("ip_or_domain must not be empty")
    target_ip: str | None = None
    domain: str | None = None
    try:
        parsed_ip = ipaddress.ip_address(raw)
    except ValueError:
        domain = _normalize_host_domain(raw, provider="Shodan")
    else:
        if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped is not None:
            parsed_ip = parsed_ip.ipv4_mapped
        if not parsed_ip.is_global:
            raise OsintToolError("Shodan host lookup requires a public IP address")
        target_ip = str(parsed_ip)

    key = _api_key(api_key, "SHODAN_API_KEY", "shodan_host_lookup")
    if target_ip is None:
        assert domain is not None
        target_ip = _resolve_domain_for_shodan(domain, client=client, timeout=timeout)

    status, payload = _request_json(
        "Shodan",
        f"{SHODAN_API_URL}/shodan/host/{target_ip}",
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        params={"key": key},
        client=client,
        timeout=timeout,
        secret=key,
        allow_not_found=True,
    )
    result = _shodan_base(target_ip, domain)
    if status == 404 or payload is None:
        return result
    if not isinstance(payload, dict):
        raise OsintToolError("Shodan returned unexpected response shape")
    return _normalize_shodan_payload(result, payload, target_ip)


def shodan_search(
    query: str,
    *,
    max_results: int = 5,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Run a passive Shodan banner/keyword search (reads Shodan's existing index)."""

    payload_query = query.strip() if isinstance(query, str) else ""
    if not payload_query or len(payload_query) > 200:
        raise OsintToolError("query must be 1-200 characters")
    if isinstance(max_results, bool) or not isinstance(max_results, int):
        raise OsintToolError("max_results must be an integer between 1 and 10")
    if not 1 <= max_results <= 10:
        raise OsintToolError("max_results must be an integer between 1 and 10")

    key = _api_key(api_key, "SHODAN_API_KEY", "shodan_search")
    _, payload = _request_json(
        "Shodan",
        f"{SHODAN_API_URL}/shodan/host/search",
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        params={"key": key, "query": payload_query, "page": "1"},
        client=client,
        timeout=timeout,
        secret=key,
    )
    if not isinstance(payload, dict):
        raise OsintToolError("Shodan returned unexpected response shape")
    raw_matches = payload.get("matches")
    if not isinstance(raw_matches, list):
        raise OsintToolError(
            "Shodan returned an empty or unexpected reply, so nothing is known about this query"
        )
    total = _number_or_none(payload.get("total"))
    if not raw_matches:
        if total:
            raise OsintToolError(f"Shodan counts {total} results but sent none of them")
        if total is None:
            raise OsintToolError(
                "Shodan sent no results and no total, so nothing is known about this query"
            )
        return {
            "source": "shodan",
            "query": payload_query,
            "found": False,
            "total": 0,
            "matches": [],
            "truncated": False,
        }

    matches: list[dict[str, Any]] = []
    for item in raw_matches[:max_results]:
        if not isinstance(item, dict):
            continue
        raw_location = item.get("location")
        location: dict[str, Any] = raw_location if isinstance(raw_location, dict) else {}
        raw_banner = item.get("banner")
        banner = raw_banner.strip() if isinstance(raw_banner, str) and raw_banner.strip() else None
        if banner is not None and len(banner) > MAX_SHODAN_BANNER_CHARS:
            banner = banner[:MAX_SHODAN_BANNER_CHARS]
        matches.append(
            {
                "ip": _text_or_none(item.get("ip_str")),
                "port": _number_or_none(item.get("port")),
                "org": _text_or_none(item.get("org")),
                "product": _text_or_none(item.get("product")),
                "version": _text_or_none(item.get("version")),
                "transport": _text_or_none(item.get("transport")),
                "hostnames": _string_list(item.get("hostnames"), limit=10),
                "domains": _string_list(item.get("domains"), limit=10),
                "country_name": _text_or_none(location.get("country_name")),
                "country_code": _text_or_none(location.get("country_code")),
                "city": _text_or_none(location.get("city")),
                "timestamp": _text_or_none(item.get("timestamp")),
                "cpe": _string_list(item.get("cpe"), limit=20),
                "banner": banner,
            }
        )
    return {
        "source": "shodan",
        "query": payload_query,
        "found": bool(matches),
        "total": total,
        "matches": matches,
        "truncated": len(raw_matches) > len(matches) or len(raw_matches) > max_results,
    }


def _validate_vt_url(value: str) -> str:
    raw = value.strip()
    if (
        not raw
        or len(raw) > 2048
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in raw)
    ):
        raise OsintToolError("invalid URL indicator: expected a public http(s) URL")
    try:
        parsed = urlsplit(raw)
        _ = parsed.port
    except ValueError as exc:
        raise OsintToolError("invalid URL indicator: expected a public http(s) URL") from exc
    if parsed.username is not None or parsed.password is not None:
        raise OsintToolError("URL indicator must not contain userinfo credentials")
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise OsintToolError("invalid URL indicator: expected a public http(s) URL")
    if "%" in hostname:
        raise OsintToolError("URL indicator lookup requires a public host")
    if hostname == "localhost" or hostname.endswith(
        (".localhost", ".local", ".internal", ".home", ".lan", ".localdomain")
    ):
        raise OsintToolError("URL indicator lookup requires a public host")
    try:
        host_ip = ipaddress.ip_address(hostname)
    except ValueError:
        host_ip = None
    if host_ip is not None and not host_ip.is_global:
        raise OsintToolError("URL indicator lookup requires a public host")
    return raw


def _classify_vt_indicator(indicator: str, kind: str) -> tuple[str, str, str]:
    raw = indicator.strip() if isinstance(indicator, str) else ""
    if not raw:
        raise OsintToolError("indicator must not be empty")
    requested = kind.strip().lower() if isinstance(kind, str) else "auto"
    if requested not in {"auto", "domain", "ip", "url", "hash"}:
        raise OsintToolError("kind must be one of: auto, domain, ip, url, hash")

    detected = requested
    if requested == "auto":
        if "://" in raw:
            detected = "url"
        elif _HASH_RE.fullmatch(raw) and len(raw) in {32, 40, 64}:
            detected = "hash"
        else:
            try:
                ipaddress.ip_address(raw)
            except ValueError:
                detected = "domain"
            else:
                detected = "ip"

    if detected == "url":
        value = _validate_vt_url(raw)
        vt_id = base64.urlsafe_b64encode(value.encode("utf-8")).rstrip(b"=").decode("ascii")
        return "url", value, vt_id
    if detected == "hash":
        if _HASH_RE.fullmatch(raw) is None or len(raw) not in {32, 40, 64}:
            raise OsintToolError(
                "hash indicator must be a 32-character MD5, 40-character SHA-1, or "
                "64-character SHA-256 hex digest"
            )
        value = raw.lower()
        return "hash", value, value
    if detected == "ip":
        value = _normalize_public_ip(raw, provider="VirusTotal")
        return "ip", value, value
    value = _normalize_host_domain(raw, provider="VirusTotal")
    return "domain", value, value


def _vt_base(indicator: str, kind: str, vt_id: str) -> dict[str, Any]:
    gui_path = _VT_GUI_PATHS[kind]
    gui_id = quote(vt_id, safe="-_.~")
    return {
        "source": "virustotal",
        "found": False,
        "indicator": indicator,
        "kind": kind,
        "id": vt_id,
        "type": None,
        "gui_url": f"{VIRUSTOTAL_GUI_URL}/{gui_path}/{gui_id}",
        "stats": None,
        "malicious": None,
        "suspicious": None,
        "harmless": None,
        "undetected": None,
        "timeout": None,
        "reputation": None,
        "total_votes": None,
        "last_analysis_date": None,
        "detections": [],
        "categories": {},
        "tags": [],
        "meaningful_name": None,
        "names": [],
        "type_description": None,
        "size": None,
        "registrar": None,
        "creation_date": None,
        "last_modification_date": None,
        "last_final_url": None,
        "title": None,
        "network": None,
        "asn": None,
        "as_owner": None,
        "country": None,
        "truncated": False,
    }


def _normalize_vt_payload(
    result: dict[str, Any], payload: dict[str, Any], vt_id: str
) -> dict[str, Any]:
    data = payload.get("data")
    if not isinstance(data, dict):
        raise OsintToolError("VirusTotal returned unexpected response shape")
    attributes = data.get("attributes")
    if not isinstance(attributes, dict):
        raise OsintToolError("VirusTotal returned unexpected response shape")
    result["found"] = True
    result["id"] = _text_or_none(data.get("id")) or vt_id
    result["type"] = _text_or_none(data.get("type"))

    raw_stats = attributes.get("last_analysis_stats")
    if not isinstance(raw_stats, dict):
        raw_stats = {}
    stats = {key: _int_or_zero(raw_stats.get(key)) for key in _VT_STAT_KEYS}
    result["stats"] = stats
    for key in _VT_STAT_KEYS:
        result[key] = stats[key]

    result["reputation"] = _number_or_none(attributes.get("reputation"))
    raw_votes = attributes.get("total_votes")
    if isinstance(raw_votes, dict):
        result["total_votes"] = {
            "harmless": _int_or_zero(raw_votes.get("harmless")),
            "malicious": _int_or_zero(raw_votes.get("malicious")),
        }
    result["last_analysis_date"] = _number_or_none(attributes.get("last_analysis_date"))

    detections: list[dict[str, str | None]] = []
    raw_results = attributes.get("last_analysis_results")
    if isinstance(raw_results, dict):
        for engine in sorted(raw_results):
            engine_result = raw_results[engine]
            if not isinstance(engine_result, dict):
                continue
            category = _text_or_none(engine_result.get("category"))
            if category not in {"malicious", "suspicious"}:
                continue
            detections.append(
                {
                    "engine": str(engine),
                    "category": category,
                    "result": _text_or_none(engine_result.get("result")),
                    "method": _text_or_none(engine_result.get("method")),
                }
            )
    if len(detections) > MAX_VT_DETECTIONS:
        result["truncated"] = True
        detections = detections[:MAX_VT_DETECTIONS]
    result["detections"] = detections

    raw_categories = attributes.get("categories")
    if isinstance(raw_categories, dict):
        categories: dict[str, str] = {}
        for key in sorted(raw_categories)[:MAX_VT_CATEGORIES]:
            value = _text_or_none(raw_categories[key])
            if value is not None:
                categories[str(key)] = value
        if len(raw_categories) > MAX_VT_CATEGORIES:
            result["truncated"] = True
        result["categories"] = categories

    raw_tags = attributes.get("tags")
    if isinstance(raw_tags, list) and len(raw_tags) > MAX_VT_LIST_ITEMS:
        result["truncated"] = True
        raw_tags = raw_tags[:MAX_VT_LIST_ITEMS]
    result["tags"] = _string_list(raw_tags)
    raw_names = attributes.get("names")
    if isinstance(raw_names, list) and len(raw_names) > MAX_VT_LIST_ITEMS:
        result["truncated"] = True
        raw_names = raw_names[:MAX_VT_LIST_ITEMS]
    result["names"] = _string_list(raw_names)
    result["meaningful_name"] = _text_or_none(attributes.get("meaningful_name"))
    result["type_description"] = _text_or_none(attributes.get("type_description"))
    result["size"] = _number_or_none(attributes.get("size"))
    result["registrar"] = _text_or_none(attributes.get("registrar"))
    result["creation_date"] = _number_or_none(attributes.get("creation_date"))
    result["last_modification_date"] = _number_or_none(attributes.get("last_modification_date"))
    result["last_final_url"] = _text_or_none(attributes.get("last_final_url"))
    result["title"] = _text_or_none(attributes.get("title"))
    result["network"] = _text_or_none(attributes.get("network"))
    result["asn"] = _number_or_none(attributes.get("asn"))
    result["as_owner"] = _text_or_none(attributes.get("as_owner"))
    result["country"] = _text_or_none(attributes.get("country"))
    return result


def virustotal_lookup(
    indicator: str,
    *,
    kind: str = "auto",
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up a domain, public IP, URL, or file hash via VirusTotal API v3."""

    detected_kind, value, vt_id = _classify_vt_indicator(indicator, kind)
    key = _api_key(api_key, "VIRUSTOTAL_API_KEY", "virustotal_lookup")
    endpoint = {
        "domain": "domains",
        "ip": "ip_addresses",
        "url": "urls",
        "hash": "files",
    }[detected_kind]
    status, payload = _request_json(
        "VirusTotal",
        f"{VIRUSTOTAL_API_URL}/{endpoint}/{vt_id}",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "x-apikey": key,
        },
        params=None,
        client=client,
        timeout=timeout,
        secret=key,
        allow_not_found=True,
    )
    result = _vt_base(value, detected_kind, vt_id)
    if status == 404 or payload is None:
        return result
    if not isinstance(payload, dict):
        raise OsintToolError("VirusTotal returned unexpected response shape")
    return _normalize_vt_payload(result, payload, vt_id)


def ip2location_lookup(
    ip: str,
    *,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up public IP geolocation, ASN, proxy and threat data via IP2Location.io."""

    normalized_ip = _normalize_public_ip(ip, provider="IP2Location")
    key = _api_key(api_key, "IP2LOCATION_API_KEY", "ip2location_lookup")
    _, payload = _request_json(
        "IP2Location",
        IP2LOCATION_API_URL,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Authorization": f"Bearer {key}",
        },
        params={"ip": normalized_ip, "format": "json"},
        client=client,
        timeout=timeout,
        secret=key,
    )
    if not isinstance(payload, dict):
        raise OsintToolError("IP2Location returned unexpected response shape")
    raw_error = payload.get("error")
    if isinstance(raw_error, dict) and payload.get("ip") is None:
        message = raw_error.get("error_message") or raw_error.get("message") or "unknown error"
        code = raw_error.get("error_code")
        prefix = f"IP2Location error {code}" if code is not None else "IP2Location error"
        raise OsintToolError(f"{prefix}: {_short(_redact(str(message), key), 240)}")

    as_info = payload.get("as_info") if isinstance(payload.get("as_info"), dict) else {}
    assert isinstance(as_info, dict)
    raw_proxy = payload.get("proxy")
    proxy: dict[str, Any] | None = None
    if isinstance(raw_proxy, dict):
        proxy = {
            "type": _text_or_none(raw_proxy.get("proxy_type")),
            "threat": _text_or_none(raw_proxy.get("threat")),
            "provider": _text_or_none(raw_proxy.get("provider")),
            "last_seen_days": _number_or_none(raw_proxy.get("last_seen")),
            "is_vpn": _bool_or_none(raw_proxy.get("is_vpn")),
            "is_tor": _bool_or_none(raw_proxy.get("is_tor")),
            "is_data_center": _bool_or_none(raw_proxy.get("is_data_center")),
            "is_public_proxy": _bool_or_none(raw_proxy.get("is_public_proxy")),
            "is_web_proxy": _bool_or_none(raw_proxy.get("is_web_proxy")),
            "is_web_crawler": _bool_or_none(raw_proxy.get("is_web_crawler")),
            "is_ai_crawler": _bool_or_none(raw_proxy.get("is_ai_crawler")),
            "is_residential_proxy": _bool_or_none(raw_proxy.get("is_residential_proxy")),
            "is_consumer_privacy_network": _bool_or_none(
                raw_proxy.get("is_consumer_privacy_network")
            ),
            "is_enterprise_private_network": _bool_or_none(
                raw_proxy.get("is_enterprise_private_network")
            ),
            "is_spammer": _bool_or_none(raw_proxy.get("is_spammer")),
            "is_scanner": _bool_or_none(raw_proxy.get("is_scanner")),
            "is_botnet": _bool_or_none(raw_proxy.get("is_botnet")),
            "is_bogon": _bool_or_none(raw_proxy.get("is_bogon")),
        }

    return {
        "source": "ip2location.io",
        "found": True,
        "ip": _text_or_none(payload.get("ip")) or normalized_ip,
        "country_code": _text_or_none(payload.get("country_code")),
        "country_name": _text_or_none(payload.get("country_name")),
        "region_name": _text_or_none(payload.get("region_name")),
        "district": _text_or_none(payload.get("district")),
        "city_name": _text_or_none(payload.get("city_name")),
        "zip_code": _text_or_none(payload.get("zip_code")),
        "latitude": _number_or_none(payload.get("latitude")),
        "longitude": _number_or_none(payload.get("longitude")),
        "time_zone": _text_or_none(payload.get("time_zone")),
        "asn": _text_or_none(as_info.get("as_number")) or _text_or_none(payload.get("asn")),
        "as_name": (
            _text_or_none(as_info.get("as_name"))
            or _text_or_none(payload.get("as"))
            or _text_or_none(payload.get("as_name"))
        ),
        "as_domain": _text_or_none(as_info.get("as_domain")),
        "as_cidr": _text_or_none(as_info.get("as_cidr")),
        "as_usage_type": _text_or_none(as_info.get("as_usage_type")),
        "isp": _text_or_none(payload.get("isp")),
        "domain": _text_or_none(payload.get("domain")),
        "net_speed": _text_or_none(payload.get("net_speed")),
        "usage_type": _text_or_none(payload.get("usage_type")),
        "address_type": _text_or_none(payload.get("address_type")),
        "is_proxy": _bool_or_none(payload.get("is_proxy")),
        "fraud_score": _number_or_none(payload.get("fraud_score")),
        "proxy": proxy,
    }
