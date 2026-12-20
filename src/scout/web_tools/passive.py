"""Passive public-web infrastructure tools inspired by OSINT Agent Skills.

These helpers are read-only lookups against third-party public services:
certificate transparency (crt.sh), Internet Archive Wayback CDX, Shodan
InternetDB and RDAP IP registration data (rdap.org). They never contact the
target's own servers directly and enforce bounded, explicit timeouts and input
validation.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..security.http_bounds import bounded_client_scope
from .fetch import USER_AGENT, WebToolError

DEFAULT_TIMEOUT = 10.0
CRT_SH_URL = "https://crt.sh/"
WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"
SHODAN_INTERNETDB_URL = "https://internetdb.shodan.io"
RDAP_IP_URL = "https://rdap.org/ip"

_API_HEADERS = {"User-Agent": USER_AGENT, "Accept": "application/json"}
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DATE_RE = re.compile(r"^\d{8}$")


@contextmanager
def _client_scope(client: httpx.Client | None, timeout: float) -> Iterator[httpx.Client]:
    with bounded_client_scope(
        client,
        timeout=timeout,
        follow_redirects=True,
        error_factory=WebToolError,
    ) as bounded:
        yield bounded


def _clean_domain(domain: str) -> str:
    raw = (domain or "").strip().lower()
    raw = re.sub(r"^[a-z][a-z0-9+.-]*://", "", raw)
    raw = raw.split("/", 1)[0].split(":", 1)[0]
    raw = re.sub(r"^[%*]\.", "", raw).rstrip(".")
    labels = raw.split(".")
    if (
        len(labels) < 2
        or len(raw) > 253
        or any(not label or not _DOMAIN_LABEL_RE.match(label) for label in labels)
    ):
        raise WebToolError(f"invalid domain: {domain!r}")
    return raw


def _clean_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw or len(raw) > 2048 or any(ch.isspace() for ch in raw):
        raise WebToolError("invalid URL for archive lookup")
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise WebToolError("invalid URL for archive lookup") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise WebToolError("archive lookup requires a public http(s) URL")
    return raw


def _limit_arg(value: int, *, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise WebToolError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def _response_json(response: httpx.Response, provider: str) -> Any:
    if response.status_code >= 400:
        snippet = response.text[:200].strip()
        raise WebToolError(
            f"{provider} returned HTTP {response.status_code}" + (f": {snippet}" if snippet else "")
        )
    try:
        return response.json()
    except ValueError as exc:
        raise WebToolError(f"{provider} returned non-JSON response") from exc


def certificate_transparency(
    domain: str,
    *,
    max_results: int = 50,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up certificate transparency entries via crt.sh for a domain."""

    cleaned_domain = _clean_domain(domain)
    limit = _limit_arg(max_results, name="max_results", minimum=1, maximum=100)
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(
                CRT_SH_URL,
                params={"q": f"%.{cleaned_domain}", "output": "json"},
                headers=_API_HEADERS,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise WebToolError(f"crt.sh request failed: {exc}") from exc
    payload = _response_json(response, "crt.sh")
    raw_entries = payload if isinstance(payload, list) else []
    certificates: list[dict[str, Any]] = []
    seen_certs: set[tuple[str, str]] = set()
    for item in raw_entries:
        if not isinstance(item, dict):
            continue
        name_value = str(item.get("name_value") or "").strip()
        serial = str(item.get("serial_number") or "").strip()
        key = (name_value, serial)
        if key in seen_certs:
            continue
        seen_certs.add(key)
        certificates.append(
            {
                "id": item.get("id"),
                "common_name": str(item.get("common_name") or "").strip(),
                "name_value": name_value,
                "issuer_name": str(item.get("issuer_name") or "").strip(),
                "not_before": str(item.get("not_before") or "").strip(),
                "not_after": str(item.get("not_after") or "").strip(),
                "serial_number": serial,
            }
        )
        if len(certificates) >= limit:
            break
    subdomains: set[str] = set()
    for cert in certificates:
        for raw_name in str(cert.get("name_value") or "").splitlines():
            name = raw_name.strip().lower().lstrip("*.").rstrip(".")
            if name.endswith(f".{cleaned_domain}") or name == cleaned_domain:
                subdomains.add(name)
    return {
        "domain": cleaned_domain,
        "source": "crt.sh",
        "found": bool(certificates),
        "certificate_count": len(certificates),
        "certificates": certificates,
        "subdomains": sorted(subdomains)[:200],
    }


def wayback_snapshots(
    url: str,
    *,
    limit: int = 20,
    from_date: str | None = None,
    to_date: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Query Internet Archive Wayback CDX for historical snapshots of a URL."""

    cleaned_url = _clean_url(url)
    limit_value = _limit_arg(limit, name="limit", minimum=1, maximum=100)
    params: dict[str, str] = {
        "url": cleaned_url,
        "output": "json",
        "fl": "timestamp,original,statuscode,mimetype,digest",
        "collapse": "digest",
        "limit": str(limit_value),
    }
    for key, value in (("from", from_date), ("to", to_date)):
        if value is not None:
            if not _DATE_RE.match(value) or not value.isdigit():
                raise WebToolError(f"{key} must use YYYYMMDD format")
            params[key] = value
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(
                WAYBACK_CDX_URL,
                params=params,
                headers=_API_HEADERS,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise WebToolError(f"Wayback CDX request failed: {exc}") from exc
    payload = _response_json(response, "Wayback CDX")
    raw_rows = payload if isinstance(payload, list) else []
    snapshots: list[dict[str, Any]] = []
    for row in raw_rows:
        if not isinstance(row, list) or len(row) < 2:
            continue
        timestamp = str(row[0] or "").strip()
        if timestamp.lower() == "timestamp":
            continue
        snapshots.append(
            {
                "timestamp": timestamp,
                "url": str(row[1] or "").strip(),
                "status_code": (
                    int(row[2])
                    if len(row) > 2 and str(row[2]).isdigit()
                    else str(row[2] or "").strip() or None
                ),
                "mime_type": str(row[3] or "").strip() if len(row) > 3 else "",
                "digest": str(row[4] or "").strip() if len(row) > 4 else "",
            }
        )
        if len(snapshots) >= limit_value:
            break
    return {
        "url": cleaned_url,
        "source": "web.archive.org/cdx",
        "found": bool(snapshots),
        "snapshot_count": len(snapshots),
        "snapshots": snapshots,
    }


def ip_exposure_profile(
    ip: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Return passive exposure metadata for a public IP via Shodan InternetDB."""

    raw_ip = (ip or "").strip()
    try:
        parsed_ip = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise WebToolError(f"invalid IP address: {ip!r}") from exc
    if not parsed_ip.is_global:
        raise WebToolError("IP exposure lookup requires a public IP address")
    normalized_ip = str(parsed_ip)
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(
                f"{SHODAN_INTERNETDB_URL}/{normalized_ip}",
                headers=_API_HEADERS,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise WebToolError(f"Shodan InternetDB request failed: {exc}") from exc
    if response.status_code == 404:
        return {
            "ip": normalized_ip,
            "source": "internetdb.shodan.io",
            "found": False,
            "ports": [],
            "hostnames": [],
            "cpes": [],
            "tags": [],
            "vulns": [],
        }
    payload = _response_json(response, "Shodan InternetDB")
    if not isinstance(payload, dict):
        raise WebToolError("Shodan InternetDB returned unexpected response shape")
    ports = payload.get("ports")
    hostnames = payload.get("hostnames")
    cpes = payload.get("cpes")
    tags = payload.get("tags")
    vulns = payload.get("vulns")
    return {
        "ip": normalized_ip,
        "source": "internetdb.shodan.io",
        "found": True,
        "ports": sorted(int(item) for item in ports if isinstance(item, int))
        if isinstance(ports, list)
        else [],
        "hostnames": sorted(str(item) for item in hostnames if str(item).strip())
        if isinstance(hostnames, list)
        else [],
        "cpes": sorted(str(item) for item in cpes if str(item).strip())
        if isinstance(cpes, list)
        else [],
        "tags": sorted(str(item) for item in tags if str(item).strip())
        if isinstance(tags, list)
        else [],
        "vulns": sorted(str(item) for item in vulns if str(item).strip())
        if isinstance(vulns, list)
        else [],
    }


def _rdap_entity_name(entity: dict[str, Any]) -> str:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
        for entry in vcard[1]:
            if (
                isinstance(entry, list)
                and len(entry) > 3
                and entry[0] == "fn"
                and isinstance(entry[3], str)
                and entry[3].strip()
            ):
                return entry[3].strip()
    for key in ("name", "title", "fn"):
        value = entity.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _rdap_entities(raw: Any) -> list[dict[str, Any]]:
    entities: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return entities
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    pending: list[Any] = list(raw)
    while pending:
        item = pending.pop(0)
        if not isinstance(item, dict):
            continue
        roles_raw = item.get("roles")
        roles: list[str] = (
            sorted(
                {
                    str(role).strip().lower()
                    for role in roles_raw
                    if isinstance(role, str) and role.strip()
                }
            )
            if isinstance(roles_raw, list)
            else []
        )
        handle = str(item.get("handle") or "").strip()
        name = _rdap_entity_name(item)
        key = (handle, name, tuple(roles))
        if key not in seen and (handle or name or roles):
            seen.add(key)
            entities.append({"handle": handle, "name": name, "roles": roles})
        nested = item.get("entities")
        if isinstance(nested, list):
            pending.extend(nested)
    return entities


def rdap_ip_lookup(
    ip: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up public IP registration metadata via RDAP (rdap.org redirector)."""

    raw_ip = (ip or "").strip()
    try:
        parsed_ip = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise WebToolError(f"invalid IP address: {ip!r}") from exc
    if not parsed_ip.is_global:
        raise WebToolError("IP RDAP lookup requires a public IP address")
    normalized_ip = str(parsed_ip)
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(
                f"{RDAP_IP_URL}/{normalized_ip}",
                headers=_API_HEADERS,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise WebToolError(f"RDAP request failed: {exc}") from exc
    if response.status_code == 404:
        return {
            "ip": normalized_ip,
            "source": "rdap.org",
            "found": False,
            "handle": "",
            "name": "",
            "country": "",
            "start_address": "",
            "end_address": "",
            "entities": [],
            "status": [],
        }
    payload = _response_json(response, "RDAP")
    if not isinstance(payload, dict):
        raise WebToolError("RDAP returned unexpected response shape")
    raw_status = payload.get("status")
    statuses = (
        sorted(
            {
                str(item).strip()
                for item in raw_status
                if isinstance(item, str) and str(item).strip()
            }
        )
        if isinstance(raw_status, list)
        else []
    )
    return {
        "ip": normalized_ip,
        "source": "rdap.org",
        "found": True,
        "handle": str(payload.get("handle") or "").strip(),
        "name": str(payload.get("name") or "").strip(),
        "country": str(payload.get("country") or "").strip(),
        "start_address": str(payload.get("startAddress") or "").strip(),
        "end_address": str(payload.get("endAddress") or "").strip(),
        "entities": _rdap_entities(payload.get("entities")),
        "status": statuses,
    }
