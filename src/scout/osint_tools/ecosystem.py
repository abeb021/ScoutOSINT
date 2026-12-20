"""Passive ecosystem lookups aligned with OpenOSINT's tool surface.

Covers ipinfo.io (optional IPINFO_TOKEN), psbdmp.ws paste mentions, Have I Been
Pwned v3 breaches (HIBP_API_KEY), AbuseIPDB v2 (ABUSEIPDB_API_KEY), Censys Search
v2 hosts/certificates (CENSYS_API_ID + CENSYS_SECRET), and GitHub profile/repo/
commit-email/user search (optional GITHUB_TOKEN). Every helper uses bounded
``httpx`` requests through the shared client/response guards and accepts an
injected client for hermetic tests.
"""

from __future__ import annotations

import base64
import ipaddress
import os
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
    _number_or_none,
    _request_json,
    _short,
    _string_list,
    _text_or_none,
)

IPINFO_URL = "https://ipinfo.io"
PSBDMP_URL = "https://psbdmp.ws/api/search"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
CENSYS_BASE_URL = "https://search.censys.io/api/v2"
GITHUB_API_URL = "https://api.github.com"

IPINFO_TOKEN_ENV = "IPINFO_TOKEN"
HIBP_API_KEY_ENV = "HIBP_API_KEY"
ABUSEIPDB_API_KEY_ENV = "ABUSEIPDB_API_KEY"
CENSYS_API_ID_ENV = "CENSYS_API_ID"
CENSYS_SECRET_ENV = "CENSYS_SECRET"
GITHUB_TOKEN_ENV = "GITHUB_TOKEN"

MAX_PASTE_RESULTS = 10
MAX_BREACHES = 100
MAX_GITHUB_REPOS = 10
GITHUB_COMMIT_REPOS_SAMPLE = 3
GITHUB_COMMITS_PER_REPO = 5
GITHUB_USER_SEARCH_LIMIT = 5
MAX_CENSYS_SERVICES = 50
MAX_CENSYS_CERTS = 50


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


def _normalize_censys_host(result: dict[str, Any], ip: str) -> dict[str, Any]:
    raw_services_value = result.get("services")
    raw_services: list[Any] = raw_services_value if isinstance(raw_services_value, list) else []
    services: list[dict[str, Any]] = []
    for service in raw_services[:MAX_CENSYS_SERVICES]:
        if not isinstance(service, dict):
            continue
        raw_banner = service.get("banner")
        banner = raw_banner.strip() if isinstance(raw_banner, str) and raw_banner.strip() else None
        if banner and len(banner) > 400:
            banner = banner[:400]
        services.append(
            {
                "port": _number_or_none(service.get("port")),
                "service_name": _text_or_none(service.get("service_name")),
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
    return {
        "source": "censys",
        "found": True,
        "target": ip,
        "target_type": "ip",
        "ip": ip,
        "ports": ports,
        "service_names": service_names,
        "services": services,
        "asn": _text_or_none(raw_asn.get("asn")),
        "as_name": _text_or_none(raw_asn.get("name")),
        "as_description": _text_or_none(raw_asn.get("description")),
        "as_country_code": _text_or_none(raw_asn.get("country_code")),
        "as_routed_prefix": _text_or_none(raw_asn.get("routed_prefix")),
        "as_bgp_prefix": _text_or_none(raw_asn.get("bgp_prefix")),
        "country": _text_or_none(raw_location.get("country")),
        "country_code": _text_or_none(raw_location.get("country_code")),
        "province": _text_or_none(raw_location.get("province")),
        "city": _text_or_none(raw_location.get("city")),
        "postal_code": _text_or_none(raw_location.get("postal_code")),
        "coordinates": raw_location.get("coordinates")
        if isinstance(raw_location.get("coordinates"), dict)
        else None,
        "last_updated_at": _text_or_none(result.get("last_updated_at")),
        "services_truncated": len(raw_services) > MAX_CENSYS_SERVICES,
    }


def _normalize_censys_certs(hits: list[Any], domain: str, total: int | None) -> dict[str, Any]:
    issuer: str | None = None
    sans: set[str] = set()
    starts: list[str] = []
    ends: list[str] = []
    certificates: list[dict[str, Any]] = []
    for raw_hit in hits[:MAX_CENSYS_CERTS]:
        if not isinstance(raw_hit, dict):
            continue
        raw_parsed = raw_hit.get("parsed")
        parsed: dict[str, Any] = raw_parsed if isinstance(raw_parsed, dict) else raw_hit
        raw_issuer_value = parsed.get("issuer")
        raw_issuer: dict[str, Any] = raw_issuer_value if isinstance(raw_issuer_value, dict) else {}
        issuer_orgs = raw_issuer.get("organization")
        issuer_name: str | None = None
        if isinstance(issuer_orgs, list) and issuer_orgs:
            issuer_name = _text_or_none(issuer_orgs[0])
        elif isinstance(issuer_orgs, str):
            issuer_name = _text_or_none(issuer_orgs)
        if issuer is None and issuer_name:
            issuer = issuer_name
        names = _string_list(parsed.get("names"), limit=50)
        sans.update(names)
        validity_value = parsed.get("validity")
        validity: dict[str, Any] = validity_value if isinstance(validity_value, dict) else {}
        start = _text_or_none(validity.get("start"))
        end = _text_or_none(validity.get("end"))
        if start:
            starts.append(start)
        if end:
            ends.append(end)
        certificates.append(
            {
                "fingerprint_sha256": _text_or_none(
                    raw_hit.get("fingerprint_sha256") or parsed.get("fingerprint_sha256")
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
    api_id: str | None = None,
    api_secret: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up Censys host data (IP) or certificate history (domain)."""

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

    resolved_id = _api_key(api_id, CENSYS_API_ID_ENV, "censys_lookup")
    resolved_secret = _api_key(api_secret, CENSYS_SECRET_ENV, "censys_lookup")
    basic = base64.b64encode(f"{resolved_id}:{resolved_secret}".encode()).decode("ascii")
    headers = _json_headers({"Authorization": f"Basic {basic}"})

    if is_ip:
        status, payload = _request_json(
            "Censys",
            f"{CENSYS_BASE_URL}/hosts/{ip_value}",
            headers=headers,
            params=None,
            client=client,
            timeout=timeout,
            secret=resolved_secret,
            allow_not_found=True,
        )
        if status == 404 or payload is None:
            return {
                "source": "censys",
                "found": False,
                "target": ip_value,
                "target_type": "ip",
                "ip": ip_value,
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
        if not isinstance(payload, dict):
            raise OsintToolError("Censys returned unexpected response shape")
        result = payload.get("result")
        if not isinstance(result, dict) or not result:
            raise OsintToolError("Censys returned an empty or unexpected response shape")
        return _normalize_censys_host(result, ip_value)

    status, payload = _request_json(
        "Censys",
        f"{CENSYS_BASE_URL}/certificates/search",
        headers=headers,
        params={"q": f"parsed.names: {domain_value}", "per_page": str(MAX_CENSYS_CERTS)},
        client=client,
        timeout=timeout,
        secret=resolved_secret,
        allow_not_found=True,
    )
    if status == 404 or payload is None:
        return _normalize_censys_certs([], domain_value, 0)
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
    return _normalize_censys_certs(hits, domain_value, total)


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
