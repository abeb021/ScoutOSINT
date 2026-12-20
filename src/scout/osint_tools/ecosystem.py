"""Passive ecosystem lookups aligned with OpenOSINT's tool surface.

Covers ipinfo.io (optional IPINFO_TOKEN), psbdmp.ws paste mentions, Have I Been
Pwned v3 breaches (HIBP_API_KEY), AbuseIPDB v2 (ABUSEIPDB_API_KEY), Censys
Platform v3 hosts/certificates (CENSYS_API_TOKEN + optional CENSYS_ORG_ID, with
legacy Censys Search v2 fallback via CENSYS_API_ID + CENSYS_SECRET), URLScan
(optional URLSCAN_API_KEY), GDELT DOC 2.0 news search (no key), and GitHub
profile/repo/commit-email/user search (optional GITHUB_TOKEN). Every helper uses
bounded ``httpx`` requests through the shared client/response guards and accepts
an injected client for hermetic tests.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
from typing import Any
from urllib.parse import quote

import httpx

from ..dns_tools import USER_AGENT
from .cli_tools import normalize_email
from .errors import OsintToolError
from .http_apis import (
    DEFAULT_TIMEOUT,
    _api_key,
    _bool_or_none,
    _client_scope,
    _collapse,
    _normalize_host_domain,
    _normalize_public_ip,
    _number_or_none,
    _request_json,
    _short,
    _string_list,
    _text_or_none,
    _validate_vt_url,
)

IPINFO_URL = "https://ipinfo.io"
PSBDMP_URL = "https://psbdmp.ws/api/search"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
CENSYS_PLATFORM_BASE_URL = "https://api.platform.censys.io/v3/global"
CENSYS_LEGACY_BASE_URL = "https://search.censys.io/api/v2"
# Kept as a compatibility alias for callers that imported the old constant.
CENSYS_BASE_URL = CENSYS_LEGACY_BASE_URL
URLSCAN_API_URL = "https://urlscan.io/api/v1"
GDELT_DOC_URL = "https://api.gdeltproject.org/api/v2/doc/doc"
GITHUB_API_URL = "https://api.github.com"

IPINFO_TOKEN_ENV = "IPINFO_TOKEN"
HIBP_API_KEY_ENV = "HIBP_API_KEY"
ABUSEIPDB_API_KEY_ENV = "ABUSEIPDB_API_KEY"
CENSYS_API_TOKEN_ENV = "CENSYS_API_TOKEN"
CENSYS_ORG_ID_ENV = "CENSYS_ORG_ID"
CENSYS_API_ID_ENV = "CENSYS_API_ID"
CENSYS_SECRET_ENV = "CENSYS_SECRET"
URLSCAN_API_KEY_ENV = "URLSCAN_API_KEY"
GITHUB_TOKEN_ENV = "GITHUB_TOKEN"

MAX_PASTE_RESULTS = 10
MAX_BREACHES = 100
MAX_GITHUB_REPOS = 10
GITHUB_COMMIT_REPOS_SAMPLE = 3
GITHUB_COMMITS_PER_REPO = 5
GITHUB_USER_SEARCH_LIMIT = 5
MAX_CENSYS_SERVICES = 50
MAX_CENSYS_CERTS = 50
MAX_URLSCAN_RESULTS = 50
MAX_URLSCAN_LIST_ITEMS = 25
MAX_GDELT_ARTICLES = 25


def _optional_token(token: str | None, env_name: str) -> str:
    value = token if token is not None else os.environ.get(env_name, "")
    cleaned = value.strip() if isinstance(value, str) else ""
    if cleaned and any(char.isspace() for char in cleaned):
        raise OsintToolError(f"{env_name} contains invalid whitespace")
    return cleaned


def _json_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if extra:
        headers.update(extra)
    return headers


def _parse_ip_address(
    value: str, *, provider: str
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    raw = value.strip() if isinstance(value, str) else ""
    try:
        parsed = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise OsintToolError(f"invalid IP address for {provider}: {value!r}") from exc
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def _public_ip(value: str, *, provider: str) -> str:
    parsed = _parse_ip_address(value, provider=provider)
    if not parsed.is_global:
        raise OsintToolError(f"{provider} lookup requires a public IP address")
    return str(parsed)


def ipinfo_lookup(
    ip: str,
    *,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up geolocation/ASN/org data for an IP via ipinfo.io (token optional)."""

    parsed = _parse_ip_address(ip, provider="ipinfo.io")
    normalized_ip = str(parsed)
    if not parsed.is_global:
        return {
            "source": "ipinfo.io",
            "found": False,
            "ip": normalized_ip,
            "bogon": True,
            "hostname": None,
            "org": None,
            "city": None,
            "region": None,
            "country": None,
            "loc": None,
            "postal": None,
            "timezone": None,
            "anycast": None,
            "message": f"'{normalized_ip}' is a private, reserved, or bogon address; "
            "no public ipinfo.io data is available.",
        }
    token = _optional_token(api_key, IPINFO_TOKEN_ENV)
    headers = _json_headers({"Authorization": f"Bearer {token}"} if token else None)
    _, payload = _request_json(
        "ipinfo.io",
        f"{IPINFO_URL}/{normalized_ip}/json",
        headers=headers,
        params=None,
        client=client,
        timeout=timeout,
        secret=token or None,
    )
    if not isinstance(payload, dict) or not payload:
        raise OsintToolError(
            "ipinfo.io returned an empty or unexpected reply, so nothing is known "
            "about this address."
        )
    if isinstance(payload.get("error"), (dict, str)):
        error = payload.get("error")
        message = (
            error.get("message") or error.get("title") if isinstance(error, dict) else str(error)
        )
        raise OsintToolError(f"ipinfo.io returned an error: {_short(str(message), 200)}")
    bogon = _bool_or_none(payload.get("bogon"))
    if bogon:
        return {
            "source": "ipinfo.io",
            "found": False,
            "ip": _text_or_none(payload.get("ip")) or normalized_ip,
            "bogon": True,
            "hostname": None,
            "org": None,
            "city": None,
            "region": None,
            "country": None,
            "loc": None,
            "postal": None,
            "timezone": None,
            "anycast": _bool_or_none(payload.get("anycast")),
            "message": f"'{normalized_ip}' is a bogon/private address; "
            "no public ipinfo.io data is available.",
        }
    return {
        "source": "ipinfo.io",
        "found": True,
        "ip": _text_or_none(payload.get("ip")) or normalized_ip,
        "bogon": False,
        "hostname": _text_or_none(payload.get("hostname")),
        "org": _text_or_none(payload.get("org")),
        "city": _text_or_none(payload.get("city")),
        "region": _text_or_none(payload.get("region")),
        "country": _text_or_none(payload.get("country")),
        "loc": _text_or_none(payload.get("loc")),
        "postal": _text_or_none(payload.get("postal")),
        "timezone": _text_or_none(payload.get("timezone")),
        "anycast": _bool_or_none(payload.get("anycast")),
        "message": None,
    }


def paste_search(
    query: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Search Pastebin dumps mentioning an email or username via psbdmp.ws."""

    cleaned = query.strip() if isinstance(query, str) else ""
    if not cleaned or len(cleaned) > 256 or any(char in cleaned for char in "\r\n\x00"):
        raise OsintToolError("query must be 1-256 characters without newlines")
    status, payload = _request_json(
        "psbdmp.ws",
        f"{PSBDMP_URL}/{quote(cleaned, safe='')}",
        headers=_json_headers(),
        params=None,
        client=client,
        timeout=timeout,
        allow_not_found=True,
    )
    if status == 404 or payload is None:
        return {
            "source": "psbdmp.ws",
            "query": cleaned,
            "found": False,
            "paste_count": 0,
            "pastes": [],
            "truncated": False,
        }
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        raise OsintToolError("psbdmp.ws returned an unexpected response shape")
    raw_pastes = payload["data"]
    pastes: list[dict[str, Any]] = []
    for item in raw_pastes[:MAX_PASTE_RESULTS]:
        if not isinstance(item, dict):
            continue
        paste_id = _text_or_none(item.get("id"))
        pastes.append(
            {
                "id": paste_id,
                "url": f"https://pastebin.com/{paste_id}" if paste_id else None,
                "time": _text_or_none(item.get("time")) or _text_or_none(item.get("date")),
            }
        )
    total = len(raw_pastes)
    return {
        "source": "psbdmp.ws",
        "query": cleaned,
        "found": total > 0,
        "paste_count": total,
        "pastes": pastes,
        "truncated": total > MAX_PASTE_RESULTS,
    }


def _normalize_breach(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    name = _text_or_none(raw.get("Name"))
    if not name:
        return None
    return {
        "name": name,
        "title": _text_or_none(raw.get("Title")),
        "domain": _text_or_none(raw.get("Domain")),
        "breach_date": _text_or_none(raw.get("BreachDate")),
        "added_date": _text_or_none(raw.get("AddedDate")),
        "modified_date": _text_or_none(raw.get("ModifiedDate")),
        "pwn_count": _number_or_none(raw.get("PwnCount")),
        "data_classes": _string_list(raw.get("DataClasses"), limit=20),
        "description": _text_or_none(
            _collapse(str(raw.get("Description")))[:600] if raw.get("Description") else None
        ),
        "is_verified": _bool_or_none(raw.get("IsVerified")),
        "is_fabricated": _bool_or_none(raw.get("IsFabricated")),
        "is_sensitive": _bool_or_none(raw.get("IsSensitive")),
        "is_retired": _bool_or_none(raw.get("IsRetired")),
        "is_spam_list": _bool_or_none(raw.get("IsSpamList")),
    }


def breach_lookup(
    email: str,
    *,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Check an email against Have I Been Pwned v3 breach data."""

    normalized_email = normalize_email(email)
    key = _api_key(api_key, HIBP_API_KEY_ENV, "breach_lookup")
    status, payload = _request_json(
        "HIBP",
        f"{HIBP_URL}/{quote(normalized_email, safe='@')}",
        headers=_json_headers({"hibp-api-key": key}),
        params={"truncateResponse": "false"},
        client=client,
        timeout=timeout,
        secret=key,
        allow_not_found=True,
    )
    if status == 404 or payload is None:
        return {
            "source": "haveibeenpwned",
            "email": normalized_email,
            "found": False,
            "breach_count": 0,
            "breaches": [],
            "truncated": False,
        }
    if not isinstance(payload, list) or not payload:
        raise OsintToolError(
            "HIBP returned an empty or unexpected reply, so nothing is known about this address."
        )
    breaches = [
        item for raw in payload[:MAX_BREACHES] if (item := _normalize_breach(raw)) is not None
    ]
    if not breaches:
        raise OsintToolError(
            "HIBP returned an empty or unexpected reply, so nothing is known about this address."
        )
    return {
        "source": "haveibeenpwned",
        "email": normalized_email,
        "found": True,
        "breach_count": len(payload),
        "breaches": breaches,
        "truncated": len(payload) > MAX_BREACHES,
    }


def abuseipdb_lookup(
    ip: str,
    *,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Check an IP's abuse reputation via the AbuseIPDB v2 API."""

    normalized_ip = _public_ip(ip, provider="AbuseIPDB")
    key = _api_key(api_key, ABUSEIPDB_API_KEY_ENV, "abuseipdb_lookup")
    _, payload = _request_json(
        "AbuseIPDB",
        ABUSEIPDB_URL,
        headers=_json_headers({"Key": key}),
        params={"ipAddress": normalized_ip, "maxAgeInDays": "90"},
        client=client,
        timeout=timeout,
        secret=key,
    )
    data = payload.get("data") if isinstance(payload, dict) else None
    score = data.get("abuseConfidenceScore") if isinstance(data, dict) else None
    if not isinstance(data, dict) or score is None:
        raise OsintToolError(
            "AbuseIPDB returned an empty or unexpected reply, so nothing is known about "
            "this address."
        )
    score_number = _number_or_none(score)
    if score_number is None:
        raise OsintToolError("AbuseIPDB returned an invalid abuse confidence score")
    return {
        "source": "abuseipdb",
        "found": True,
        "ip": _text_or_none(data.get("ipAddress")) or normalized_ip,
        "abuse_confidence_score": score_number,
        "high_abuse_confidence": score_number > 50,
        "total_reports": _number_or_none(data.get("totalReports")),
        "num_distinct_users": _number_or_none(data.get("numDistinctUsers")),
        "country_code": _text_or_none(data.get("countryCode")),
        "isp": _text_or_none(data.get("isp")),
        "domain": _text_or_none(data.get("domain")),
        "usage_type": _text_or_none(data.get("usageType")),
        "is_public": _bool_or_none(data.get("isPublic")),
        "ip_version": _number_or_none(data.get("ipVersion")),
        "is_whitelisted": _bool_or_none(data.get("isWhitelisted")),
        "hostnames": _string_list(data.get("hostnames"), limit=20),
        "last_reported_at": _text_or_none(data.get("lastReportedAt")),
        "max_age_in_days": 90,
    }


def _normalize_censys_host(
    result: dict[str, Any], ip: str, *, api_version: str = "v2"
) -> dict[str, Any]:
    raw_services_value = result.get("services")
    raw_services: list[Any] = raw_services_value if isinstance(raw_services_value, list) else []
    services: list[dict[str, Any]] = []
    scan_times: list[str] = []
    for service in raw_services[:MAX_CENSYS_SERVICES]:
        if not isinstance(service, dict):
            continue
        raw_banner = service.get("banner")
        banner = raw_banner.strip() if isinstance(raw_banner, str) and raw_banner.strip() else None
        if banner and len(banner) > 400:
            banner = banner[:400]
        scan_time = _text_or_none(service.get("scan_time"))
        if scan_time:
            scan_times.append(scan_time)
        services.append(
            {
                "port": _number_or_none(service.get("port")),
                "service_name": _text_or_none(
                    service.get("service_name") or service.get("protocol")
                ),
                "transport": _text_or_none(
                    service.get("transport_protocol") or service.get("transport")
                ),
                "extended_service_name": _text_or_none(service.get("extended_service_name")),
                "banner": banner,
            }
        )
    ports = sorted(
        {
            int(service["port"])
            for service in services
            if isinstance(service.get("port"), int) and not isinstance(service.get("port"), bool)
        }
    )
    service_names = sorted(
        {str(service["service_name"]) for service in services if service.get("service_name")}
    )
    raw_asn_value = result.get("autonomous_system")
    raw_asn: dict[str, Any] = raw_asn_value if isinstance(raw_asn_value, dict) else {}
    raw_location_value = result.get("location")
    raw_location: dict[str, Any] = (
        raw_location_value if isinstance(raw_location_value, dict) else {}
    )
    last_updated = _text_or_none(result.get("last_updated_at"))
    if last_updated is None and scan_times:
        last_updated = max(scan_times)
    return {
        "source": "censys",
        "api_version": api_version,
        "found": True,
        "target": ip,
        "target_type": "ip",
        "ip": _text_or_none(result.get("ip")) or ip,
        "ports": ports,
        "service_names": service_names,
        "services": services,
        "asn": _text_or_none(raw_asn.get("asn")),
        "as_name": _text_or_none(raw_asn.get("name") or raw_asn.get("organization")),
        "as_description": _text_or_none(raw_asn.get("description")),
        "as_country_code": _text_or_none(raw_asn.get("country_code")),
        "as_routed_prefix": _text_or_none(
            raw_asn.get("routed_prefix") or raw_asn.get("bgp_prefix")
        ),
        "as_bgp_prefix": _text_or_none(raw_asn.get("bgp_prefix")),
        "country": _text_or_none(raw_location.get("country")),
        "country_code": _text_or_none(raw_location.get("country_code")),
        "province": _text_or_none(raw_location.get("province")),
        "city": _text_or_none(raw_location.get("city")),
        "postal_code": _text_or_none(raw_location.get("postal_code")),
        "coordinates": raw_location.get("coordinates")
        if isinstance(raw_location.get("coordinates"), dict)
        else None,
        "last_updated_at": last_updated,
        "services_truncated": len(raw_services) > MAX_CENSYS_SERVICES,
    }


def _censys_empty_host(ip: str, *, api_version: str) -> dict[str, Any]:
    return {
        "source": "censys",
        "api_version": api_version,
        "found": False,
        "target": ip,
        "target_type": "ip",
        "ip": ip,
        "ports": [],
        "service_names": [],
        "services": [],
        "asn": None,
        "as_name": None,
        "as_description": None,
        "as_country_code": None,
        "as_routed_prefix": None,
        "as_bgp_prefix": None,
        "country": None,
        "country_code": None,
        "province": None,
        "city": None,
        "postal_code": None,
        "coordinates": None,
        "last_updated_at": None,
        "services_truncated": False,
    }


def _censys_cert_resource(raw_hit: Any) -> dict[str, Any] | None:
    """Unwrap Platform v3 search hits and legacy v2 certificate hits."""

    if not isinstance(raw_hit, dict):
        return None
    certificate = raw_hit.get("certificate_v1")
    if isinstance(certificate, dict):
        resource = certificate.get("resource")
        return resource if isinstance(resource, dict) else certificate
    certificate = raw_hit.get("certificate")
    if isinstance(certificate, dict):
        resource = certificate.get("resource")
        return resource if isinstance(resource, dict) else certificate
    return raw_hit


def _normalize_censys_certs(
    hits: list[Any], domain: str, total: int | None, *, api_version: str = "v2"
) -> dict[str, Any]:
    issuer: str | None = None
    sans: set[str] = set()
    starts: list[str] = []
    ends: list[str] = []
    certificates: list[dict[str, Any]] = []
    for raw_hit in hits[:MAX_CENSYS_CERTS]:
        hit = _censys_cert_resource(raw_hit)
        if hit is None:
            continue
        raw_parsed = hit.get("parsed")
        parsed: dict[str, Any] = raw_parsed if isinstance(raw_parsed, dict) else hit
        raw_issuer_value = parsed.get("issuer")
        raw_issuer: dict[str, Any] = raw_issuer_value if isinstance(raw_issuer_value, dict) else {}
        issuer_orgs = raw_issuer.get("organization")
        issuer_name: str | None = None
        if isinstance(issuer_orgs, list) and issuer_orgs:
            issuer_name = _text_or_none(issuer_orgs[0])
        elif isinstance(issuer_orgs, str):
            issuer_name = _text_or_none(issuer_orgs)
        if issuer_name is None:
            issuer_name = _text_or_none(parsed.get("issuer_dn"))
        if issuer is None and issuer_name:
            issuer = issuer_name
        raw_names = hit.get("names")
        if not isinstance(raw_names, list):
            raw_names = parsed.get("names")
        names = _string_list(raw_names, limit=50)
        sans.update(names)
        validity_value = parsed.get("validity")
        validity: dict[str, Any] = validity_value if isinstance(validity_value, dict) else {}
        period_value = parsed.get("validity_period")
        period: dict[str, Any] = period_value if isinstance(period_value, dict) else {}
        start = _text_or_none(validity.get("start") or period.get("not_before"))
        end = _text_or_none(validity.get("end") or period.get("not_after"))
        if start:
            starts.append(start)
        if end:
            ends.append(end)
        certificates.append(
            {
                "fingerprint_sha256": _text_or_none(
                    hit.get("fingerprint_sha256") or parsed.get("fingerprint_sha256")
                ),
                "issuer": issuer_name,
                "names": names,
                "validity_start": start,
                "validity_end": end,
            }
        )
    first_seen = min(starts) if starts else None
    last_seen = max(ends) if ends else None
    return {
        "source": "censys",
        "api_version": api_version,
        "found": bool(certificates),
        "target": domain,
        "target_type": "domain",
        "domain": domain,
        "certificate_count": total if total is not None else len(certificates),
        "returned_certificate_count": len(certificates),
        "issuer": issuer,
        "sans": sorted(sans)[:100],
        "first_seen": first_seen[:10] if first_seen else None,
        "last_seen": last_seen[:10] if last_seen else None,
        "certificates": certificates,
        "truncated": (total is not None and total > len(certificates))
        or len(certificates) > MAX_CENSYS_CERTS,
    }


def censys_lookup(
    target: str,
    *,
    api_token: str | None = None,
    org_id: str | None = None,
    api_id: str | None = None,
    api_secret: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up Censys host data (IP) or certificate history (domain).

    Uses Censys Platform v3 with a Personal Access Token (``CENSYS_API_TOKEN``,
    optional ``CENSYS_ORG_ID``) when configured. Explicit legacy ``api_id`` /
    ``api_secret`` arguments or legacy env vars ``CENSYS_API_ID`` +
    ``CENSYS_SECRET`` still use the Censys Search v2 API.
    """

    raw_target = target.strip() if isinstance(target, str) else ""
    if not raw_target:
        raise OsintToolError("target must not be empty")
    is_ip = False
    ip_value = ""
    domain_value = ""
    try:
        parsed = ipaddress.ip_address(raw_target)
    except ValueError:
        domain_value = _normalize_host_domain(raw_target, provider="Censys")
    else:
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
            parsed = parsed.ipv4_mapped
        if not parsed.is_global:
            raise OsintToolError("Censys lookup requires a public IP address")
        is_ip = True
        ip_value = str(parsed)

    if api_id is not None or api_secret is not None:
        mode = "v2"
    elif api_token is not None:
        mode = "v3"
    else:
        env_token = os.environ.get(CENSYS_API_TOKEN_ENV, "").strip()
        if not env_token:
            env_id = os.environ.get(CENSYS_API_ID_ENV, "").strip()
            env_secret = os.environ.get(CENSYS_SECRET_ENV, "").strip()
            if not env_id and not env_secret:
                raise OsintToolError(
                    f"{CENSYS_API_TOKEN_ENV} is not set; {CENSYS_API_ID_ENV} is not set; "
                    f"set {CENSYS_API_TOKEN_ENV} (Censys Platform v3 personal access token) "
                    "or legacy CENSYS_API_ID and CENSYS_SECRET to use censys_lookup"
                )
        mode = "v3" if env_token else "v2"

    if mode == "v3":
        token = api_token if api_token is not None else os.environ.get(CENSYS_API_TOKEN_ENV, "")
        cleaned_token = token.strip() if isinstance(token, str) else ""
        if not cleaned_token:
            raise OsintToolError(
                f"{CENSYS_API_TOKEN_ENV} is not set; set {CENSYS_API_TOKEN_ENV} to a Censys "
                "Platform v3 personal access token to use censys_lookup"
            )
        if any(char.isspace() for char in cleaned_token):
            raise OsintToolError(f"{CENSYS_API_TOKEN_ENV} contains invalid whitespace")
        raw_org = org_id if org_id is not None else os.environ.get(CENSYS_ORG_ID_ENV, "")
        cleaned_org = raw_org.strip() if isinstance(raw_org, str) else ""
        if any(char.isspace() for char in cleaned_org):
            raise OsintToolError(f"{CENSYS_ORG_ID_ENV} contains invalid whitespace")
        params = {"organization_id": cleaned_org} if cleaned_org else None
        headers = _json_headers({"Authorization": f"Bearer {cleaned_token}"})
        secret = cleaned_token
        if is_ip:
            headers["Accept"] = "application/vnd.censys.api.v3.host.v1+json"
            status, payload = _request_json(
                "Censys",
                f"{CENSYS_PLATFORM_BASE_URL}/asset/host/{quote(ip_value, safe='')}",
                headers=headers,
                params=params,
                client=client,
                timeout=timeout,
                secret=secret,
                allow_not_found=True,
            )
            if status == 404 or payload is None:
                return _censys_empty_host(ip_value, api_version="v3")
            if not isinstance(payload, dict):
                raise OsintToolError("Censys returned unexpected response shape")
            result = payload.get("result")
            if not isinstance(result, dict):
                raise OsintToolError("Censys returned an empty or unexpected response shape")
            resource = result.get("resource")
            if not isinstance(resource, dict) or not resource:
                if "services" in result or "ip" in result:
                    resource = result
                else:
                    raise OsintToolError("Censys returned an empty or unexpected response shape")
            return _normalize_censys_host(resource, ip_value, api_version="v3")

        status, payload = _request_json(
            "Censys",
            f"{CENSYS_PLATFORM_BASE_URL}/search/query",
            headers=headers,
            params=params,
            client=client,
            timeout=timeout,
            secret=secret,
            allow_not_found=True,
            method="POST",
            json_body={
                "query": f'cert.names: "{domain_value}"',
                "page_size": MAX_CENSYS_CERTS,
            },
        )
        if status == 404 or payload is None:
            return _normalize_censys_certs([], domain_value, 0, api_version="v3")
        if not isinstance(payload, dict):
            raise OsintToolError("Censys returned unexpected response shape")
        result = payload.get("result")
        if not isinstance(result, dict):
            raise OsintToolError("Censys returned an empty or unexpected response shape")
        hits = result.get("hits")
        if hits is None:
            hits = []
        if not isinstance(hits, list):
            raise OsintToolError("Censys returned an empty or unexpected response shape")
        total_raw = result.get("total_hits")
        total = (
            int(total_raw)
            if isinstance(total_raw, (int, float)) and not isinstance(total_raw, bool)
            else None
        )
        return _normalize_censys_certs(hits, domain_value, total, api_version="v3")

    resolved_id = _api_key(api_id, CENSYS_API_ID_ENV, "censys_lookup")
    resolved_secret = _api_key(api_secret, CENSYS_SECRET_ENV, "censys_lookup")
    basic = base64.b64encode(f"{resolved_id}:{resolved_secret}".encode()).decode("ascii")
    headers = _json_headers({"Authorization": f"Basic {basic}"})

    if is_ip:
        status, payload = _request_json(
            "Censys",
            f"{CENSYS_LEGACY_BASE_URL}/hosts/{ip_value}",
            headers=headers,
            params=None,
            client=client,
            timeout=timeout,
            secret=resolved_secret,
            allow_not_found=True,
        )
        if status == 404 or payload is None:
            return _censys_empty_host(ip_value, api_version="v2")
        if not isinstance(payload, dict):
            raise OsintToolError("Censys returned unexpected response shape")
        result = payload.get("result")
        if not isinstance(result, dict) or not result:
            raise OsintToolError("Censys returned an empty or unexpected response shape")
        return _normalize_censys_host(result, ip_value, api_version="v2")

    status, payload = _request_json(
        "Censys",
        f"{CENSYS_LEGACY_BASE_URL}/certificates/search",
        headers=headers,
        params={"q": f"parsed.names: {domain_value}", "per_page": str(MAX_CENSYS_CERTS)},
        client=client,
        timeout=timeout,
        secret=resolved_secret,
        allow_not_found=True,
    )
    if status == 404 or payload is None:
        return _normalize_censys_certs([], domain_value, 0, api_version="v2")
    if not isinstance(payload, dict):
        raise OsintToolError("Censys returned unexpected response shape")
    result = payload.get("result")
    if isinstance(result, dict):
        hits = result.get("hits")
        if not isinstance(hits, list):
            raise OsintToolError("Censys returned an empty or unexpected response shape")
        total_raw = result.get("total")
        total = (
            int(total_raw)
            if isinstance(total_raw, (int, float)) and not isinstance(total_raw, bool)
            else None
        )
    elif isinstance(result, list):
        hits = result
        total = len(hits)
    else:
        raise OsintToolError("Censys returned an empty or unexpected response shape")
    return _normalize_censys_certs(hits, domain_value, total, api_version="v2")


def _urlscan_http_headers(api_key: str | None) -> dict[str, str]:
    token = _optional_token(api_key, URLSCAN_API_KEY_ENV)
    headers = _json_headers()
    if token:
        headers["API-Key"] = token
    return headers


def _urlscan_normalize_result(
    item: dict[str, Any], *, scan_id: str | None = None
) -> dict[str, Any]:
    task = item.get("task") if isinstance(item.get("task"), dict) else {}
    page = item.get("page") if isinstance(item.get("page"), dict) else {}
    assert isinstance(task, dict) and isinstance(page, dict)
    verdicts_raw = item.get("verdicts") if isinstance(item.get("verdicts"), dict) else {}
    assert isinstance(verdicts_raw, dict)
    fallback_verdict: dict[str, Any] = {}
    for verdict_key in ("overall", "urlscan", "engines"):
        candidate = verdicts_raw.get(verdict_key)
        if isinstance(candidate, dict):
            fallback_verdict = candidate
            break
    verdicts_malicious = verdicts_raw.get("malicious", fallback_verdict.get("malicious"))
    verdicts_score = verdicts_raw.get("score", fallback_verdict.get("score"))
    if isinstance(verdicts_malicious, dict):
        if verdicts_score is None:
            verdicts_score = verdicts_malicious.get("score")
        verdicts_malicious = verdicts_malicious.get("malicious")
    resolved_id = (
        _text_or_none(scan_id) or _text_or_none(task.get("uuid")) or _text_or_none(item.get("_id"))
    )
    report_url = _text_or_none(task.get("reportURL"))
    if report_url is None and resolved_id:
        report_url = f"https://urlscan.io/result/{resolved_id}/"
    screenshot_url = _text_or_none(task.get("screenshotURL"))
    if screenshot_url is None and resolved_id:
        screenshot_url = f"https://urlscan.io/screenshots/{resolved_id}.png"
    return {
        "scan_id": resolved_id,
        "url": _text_or_none(task.get("url")) or _text_or_none(page.get("url")),
        "page_url": _text_or_none(page.get("url")),
        "domain": _text_or_none(page.get("domain")),
        "ip": _text_or_none(page.get("ip")),
        "asn": _text_or_none(page.get("asn")),
        "country": _text_or_none(page.get("country")),
        "server": _text_or_none(page.get("server")),
        "title": _text_or_none(page.get("title")),
        "status": _text_or_none(page.get("status")),
        "mime_type": _text_or_none(page.get("mimeType")),
        "task_time": _text_or_none(task.get("time")),
        "visibility": _text_or_none(task.get("visibility")),
        "report_url": report_url,
        "screenshot_url": screenshot_url,
        "tags": _string_list(task.get("tags"), limit=20),
        "verdicts": {
            "malicious": _bool_or_none(verdicts_malicious),
            "score": _number_or_none(verdicts_score),
        },
    }


def urlscan_lookup(
    target: str,
    *,
    kind: str = "auto",
    max_results: int = 10,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Search URLScan history or look up an existing scan result by UUID."""

    cleaned = target.strip() if isinstance(target, str) else ""
    if not cleaned or len(cleaned) > 2048 or any(char in cleaned for char in "\r\n\x00"):
        raise OsintToolError("target must be 1-2048 characters without newlines")
    if isinstance(max_results, bool) or not isinstance(max_results, int):
        raise OsintToolError("max_results must be an integer between 1 and 50")
    if not 1 <= max_results <= MAX_URLSCAN_RESULTS:
        raise OsintToolError("max_results must be an integer between 1 and 50")
    requested = kind.strip().lower() if isinstance(kind, str) else "auto"
    if requested not in {"auto", "domain", "ip", "url", "scan", "query"}:
        raise OsintToolError("kind must be one of: auto, domain, ip, url, scan, query")
    headers = _urlscan_http_headers(api_key)
    token = _optional_token(api_key, URLSCAN_API_KEY_ENV)
    scan_uuid_re = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"

    detected = requested
    if detected == "auto":
        if re.fullmatch(scan_uuid_re, cleaned):
            detected = "scan"
        elif "://" in cleaned:
            detected = "url"
        else:
            try:
                ipaddress.ip_address(cleaned)
            except ValueError:
                detected = "query" if (" " in cleaned or ":" in cleaned) else "domain"
            else:
                detected = "ip"

    if detected == "scan":
        if re.fullmatch(scan_uuid_re, cleaned) is None:
            raise OsintToolError("scan id must be a URLScan UUID")
        status, payload = _request_json(
            "URLScan",
            f"{URLSCAN_API_URL}/result/{cleaned}/",
            headers=headers,
            params=None,
            client=client,
            timeout=timeout,
            secret=token or None,
            allow_not_found=True,
        )
        if status == 404 or payload is None:
            return {
                "source": "urlscan",
                "found": False,
                "mode": "scan",
                "scan_id": cleaned,
                "result": None,
                "note": "the scan was not found or is not visible to this API key",
            }
        if not isinstance(payload, dict):
            raise OsintToolError("URLScan returned unexpected response shape")
        result = _urlscan_normalize_result(payload, scan_id=cleaned)
        lists_raw = payload.get("lists") if isinstance(payload.get("lists"), dict) else {}
        assert isinstance(lists_raw, dict)
        result["lists"] = {
            "domains": _string_list(lists_raw.get("domains"), limit=MAX_URLSCAN_LIST_ITEMS),
            "ips": _string_list(lists_raw.get("ips"), limit=MAX_URLSCAN_LIST_ITEMS),
            "asns": _string_list(lists_raw.get("asns"), limit=MAX_URLSCAN_LIST_ITEMS),
            "servers": _string_list(lists_raw.get("servers"), limit=MAX_URLSCAN_LIST_ITEMS),
        }
        stats_raw = payload.get("stats") if isinstance(payload.get("stats"), dict) else {}
        assert isinstance(stats_raw, dict)
        result["stats"] = {
            "requests": _number_or_none(stats_raw.get("requests")),
            "unique_ips": _number_or_none(stats_raw.get("uniqIPs") or stats_raw.get("uniqueIPs")),
            "unique_countries": _number_or_none(stats_raw.get("uniqCountries")),
            "malicious": _number_or_none(stats_raw.get("malicious")),
        }
        return {
            "source": "urlscan",
            "found": True,
            "mode": "scan",
            "scan_id": cleaned,
            "result": result,
        }

    if detected == "domain":
        q = f"page.domain:{_normalize_host_domain(cleaned, provider='URLScan')}"
    elif detected == "ip":
        q = f"page.ip:{_normalize_public_ip(cleaned, provider='URLScan')}"
    elif detected == "url":
        validated_url = _validate_vt_url(cleaned)
        q = f'task.url:"{validated_url}"'
    else:
        if any(char in cleaned for char in "\x00") or len(cleaned) > 300:
            raise OsintToolError("query must be 1-300 characters without control characters")
        q = cleaned

    _, payload = _request_json(
        "URLScan",
        f"{URLSCAN_API_URL}/search",
        headers=headers,
        params={"q": q, "size": str(min(max_results, MAX_URLSCAN_RESULTS))},
        client=client,
        timeout=timeout,
        secret=token or None,
    )
    if not isinstance(payload, dict):
        raise OsintToolError("URLScan returned unexpected response shape")
    raw_results = payload.get("results")
    if raw_results is None:
        raw_results = []
    if not isinstance(raw_results, list):
        raise OsintToolError("URLScan returned an empty or unexpected response shape")
    results = [
        _urlscan_normalize_result(item)
        for item in raw_results[:max_results]
        if isinstance(item, dict)
    ]
    total = _number_or_none(payload.get("total"))
    limit_days = _number_or_none(payload.get("search_date_limit_days"))
    return {
        "source": "urlscan",
        "found": bool(results),
        "mode": "search",
        "query": q,
        "target_kind": detected,
        "total": total,
        "returned": len(results),
        "truncated": (total is not None and total > len(results))
        or len(raw_results) > len(results)
        or len(raw_results) > max_results,
        "has_more": bool(payload.get("has_more")) if "has_more" in payload else None,
        "search_date_limit_days": limit_days,
        "results": results,
    }


def gdelt_search(
    query: str,
    *,
    max_results: int = 10,
    timespan: str = "3months",
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Search GDELT DOC 2.0's public news index (no API key)."""

    cleaned = query.strip() if isinstance(query, str) else ""
    if (
        not cleaned
        or len(cleaned) > 300
        or any(char.isspace() and char in "\r\n\t\x00" for char in cleaned)
        or any(ord(char) < 32 for char in cleaned)
    ):
        raise OsintToolError("query must be 1-300 characters without control characters")
    if isinstance(max_results, bool) or not isinstance(max_results, int):
        raise OsintToolError("max_results must be an integer between 1 and 25")
    if not 1 <= max_results <= MAX_GDELT_ARTICLES:
        raise OsintToolError("max_results must be an integer between 1 and 25")
    span = timespan.strip() if isinstance(timespan, str) else ""
    if not span or re.fullmatch(r"\d{1,4}(min|h|d|weeks?|months?)", span) is None:
        raise OsintToolError("timespan must be a GDELT value such as 24h, 1week, or 3months")
    _, payload = _request_json(
        "GDELT",
        GDELT_DOC_URL,
        headers=_json_headers(),
        params={
            "query": cleaned,
            "mode": "artlist",
            "format": "json",
            "maxrecords": str(max_results),
            "sort": "hybridrel",
            "timespan": span,
        },
        client=client,
        timeout=timeout,
    )
    if not isinstance(payload, dict):
        raise OsintToolError("GDELT returned unexpected response shape")
    raw_articles = payload.get("articles")
    if raw_articles is None:
        raw_articles = []
    if not isinstance(raw_articles, list):
        raise OsintToolError("GDELT returned an unexpected response shape")
    articles: list[dict[str, Any]] = []
    for item in raw_articles[:max_results]:
        if not isinstance(item, dict):
            continue
        articles.append(
            {
                "url": _text_or_none(item.get("url")),
                "title": _text_or_none(item.get("title")),
                "seendate": _text_or_none(item.get("seendate")),
                "domain": _text_or_none(item.get("domain")),
                "language": _text_or_none(item.get("language")),
                "source_country": _text_or_none(item.get("sourcecountry")),
                "social_image": _text_or_none(item.get("socialimage")),
            }
        )
    return {
        "source": "gdelt",
        "query": cleaned,
        "timespan": span,
        "found": bool(articles),
        "article_count": len(articles),
        "truncated": len(raw_articles) > len(articles) or len(raw_articles) > max_results,
        "articles": articles,
    }


def _github_headers(token: str) -> dict[str, str]:
    headers = _json_headers(
        {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
    )
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _normalize_github_profile(
    user: dict[str, Any],
    raw_repos: list[Any] | None,
    commit_emails: list[str],
    failed_repos: int,
) -> dict[str, Any]:
    profile = {
        "login": _text_or_none(user.get("login")),
        "name": _text_or_none(user.get("name")),
        "bio": _text_or_none(user.get("bio")),
        "location": _text_or_none(user.get("location")),
        "company": _text_or_none(user.get("company")),
        "email": _text_or_none(user.get("email")),
        "followers": _number_or_none(user.get("followers")),
        "following": _number_or_none(user.get("following")),
        "public_repos": _number_or_none(user.get("public_repos")),
        "public_gists": _number_or_none(user.get("public_gists")),
        "type": _text_or_none(user.get("type")),
        "created_at": _text_or_none(user.get("created_at")),
        "html_url": _text_or_none(user.get("html_url")),
    }
    repos: list[dict[str, Any]] | None = None
    if raw_repos is not None:
        repos = []
        for raw_repo in raw_repos[:MAX_GITHUB_REPOS]:
            if not isinstance(raw_repo, dict):
                continue
            repos.append(
                {
                    "name": _text_or_none(raw_repo.get("name")),
                    "html_url": _text_or_none(raw_repo.get("html_url")),
                    "description": _text_or_none(raw_repo.get("description")),
                    "language": _text_or_none(raw_repo.get("language")),
                    "stargazers_count": _number_or_none(raw_repo.get("stargazers_count")),
                    "forks_count": _number_or_none(raw_repo.get("forks_count")),
                    "updated_at": _text_or_none(raw_repo.get("updated_at")),
                }
            )
    not_checked: list[str] = []
    if raw_repos is None:
        not_checked.append(
            "repositories and commit emails: GitHub did not send the repository list"
        )
    if raw_repos and failed_repos:
        not_checked.append(
            f"commit emails: {failed_repos} of {min(len(raw_repos), GITHUB_COMMIT_REPOS_SAMPLE)} "
            "repositories could not be read"
        )
    return {
        "source": "github",
        "found": True,
        "kind": "profile",
        "query": profile["login"],
        "profile": profile,
        "repos": repos,
        "commit_emails": sorted(commit_emails),
        "commit_emails_incomplete": bool(raw_repos and failed_repos),
        "not_checked": not_checked,
    }


def github_lookup(
    query: str,
    *,
    token: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Search GitHub for an exact username profile or top matching accounts."""

    cleaned_query = query.strip() if isinstance(query, str) else ""
    if (
        not cleaned_query
        or len(cleaned_query) > 256
        or any(char in cleaned_query for char in "\r\n\x00")
    ):
        raise OsintToolError("query must be 1-256 characters without newlines")
    resolved_token = _optional_token(token, GITHUB_TOKEN_ENV)
    headers = _github_headers(resolved_token)

    with _client_scope(client, timeout) as http:
        status, user_payload = _request_json(
            "GitHub",
            f"{GITHUB_API_URL}/users/{quote(cleaned_query, safe='')}",
            headers=headers,
            params=None,
            client=http,
            timeout=timeout,
            secret=resolved_token or None,
            allow_not_found=True,
        )
        if status == 200:
            if not isinstance(user_payload, dict) or not user_payload.get("login"):
                raise OsintToolError(
                    "GitHub returned an empty or unexpected reply, so nothing is known "
                    "about this query."
                )
            login = str(user_payload["login"])
            repo_status, repo_payload = _request_json(
                "GitHub",
                f"{GITHUB_API_URL}/users/{quote(login, safe='')}/repos",
                headers=headers,
                params={"per_page": str(MAX_GITHUB_REPOS), "sort": "updated"},
                client=http,
                timeout=timeout,
                secret=resolved_token or None,
                allow_not_found=True,
            )
            raw_repos = (
                repo_payload if repo_status == 200 and isinstance(repo_payload, list) else None
            )
            commit_emails: set[str] = set()
            failed_repos = 0
            if raw_repos is not None:
                repo_names = [
                    str(repo["name"])
                    for repo in raw_repos[:GITHUB_COMMIT_REPOS_SAMPLE]
                    if isinstance(repo, dict) and repo.get("name")
                ]
                for repo_name in repo_names:
                    try:
                        commits_status, commits_payload = _request_json(
                            "GitHub",
                            f"{GITHUB_API_URL}/repos/{quote(login, safe='')}/"
                            f"{quote(repo_name, safe='')}/commits",
                            headers=headers,
                            params={"author": login, "per_page": str(GITHUB_COMMITS_PER_REPO)},
                            client=http,
                            timeout=timeout,
                            secret=resolved_token or None,
                            allow_not_found=True,
                        )
                    except OsintToolError:
                        failed_repos += 1
                        continue
                    if commits_status != 200 or not isinstance(commits_payload, list):
                        failed_repos += 1
                        continue
                    for commit in commits_payload:
                        if not isinstance(commit, dict):
                            continue
                        commit_block = commit.get("commit")
                        author = (
                            commit_block.get("author") if isinstance(commit_block, dict) else None
                        )
                        email = (
                            _text_or_none(author.get("email")) if isinstance(author, dict) else None
                        )
                        if email and not email.lower().endswith("noreply.github.com"):
                            commit_emails.add(email)
            result = _normalize_github_profile(
                user_payload, raw_repos, sorted(commit_emails), failed_repos
            )
            result["query"] = cleaned_query
            return result

        _, search_payload = _request_json(
            "GitHub",
            f"{GITHUB_API_URL}/search/users",
            headers=headers,
            params={"q": cleaned_query, "per_page": str(GITHUB_USER_SEARCH_LIMIT)},
            client=http,
            timeout=timeout,
            secret=resolved_token or None,
        )
        if not isinstance(search_payload, dict) or not isinstance(
            search_payload.get("items"), list
        ):
            raise OsintToolError(
                "GitHub returned an empty or unexpected reply, so nothing is known about "
                "this query."
            )
        raw_items = search_payload["items"]
        incomplete = bool(search_payload.get("incomplete_results"))
        total_count = _number_or_none(search_payload.get("total_count"))
        if not raw_items and incomplete and total_count:
            raise OsintToolError(
                "GitHub did not finish the search, so there can be matches it did not send."
            )
        matches = []
        for item in raw_items[:GITHUB_USER_SEARCH_LIMIT]:
            if not isinstance(item, dict):
                continue
            match_login = _text_or_none(item.get("login"))
            if not match_login:
                continue
            matches.append(
                {
                    "login": match_login,
                    "html_url": _text_or_none(item.get("html_url"))
                    or f"https://github.com/{match_login}",
                    "type": _text_or_none(item.get("type")),
                }
            )
        not_checked: list[str] = []
        if incomplete:
            not_checked.append("other matches: GitHub did not finish the search")
        return {
            "source": "github",
            "found": bool(matches),
            "kind": "user_search",
            "query": cleaned_query,
            "total_count": total_count,
            "matches": matches,
            "search_complete": not incomplete,
            "not_checked": not_checked,
        }
