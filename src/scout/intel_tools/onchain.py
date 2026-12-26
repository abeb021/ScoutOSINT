"""Optional keyed scam/phishing report lookups for EVM addresses."""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from .errors import IntelToolError
from .http import parse_error_hint, parse_json_body, request_bytes
from .validation import (
    DEFAULT_TIMEOUT,
    bounded_text,
    float_or_none,
    normalize_evm_address,
)

CHAINABUSE_API_KEY_ENV = "CHAINABUSE_API_KEY"
SCAMSNIFFER_API_KEY_ENV = "SCAMSNIFFER_API_KEY"
SCAMSNIFFER_API_URL_ENV = "SCAMSNIFFER_API_URL"
SCAMSNIFFER_BASE_URL_ENV = "SCAMSNIFFER_BASE_URL"
SCAMSNIFFER_AUTH_HEADER_ENV = "SCAMSNIFFER_AUTH_HEADER"
SCAMSNIFFER_AUTH_SCHEME_ENV = "SCAMSNIFFER_AUTH_SCHEME"

CHAINABUSE_REPORTS_URL = "https://api.chainabuse.com/v0/reports"
CHAINABUSE_ADDRESS_PAGE = "https://www.chainabuse.com/address"
SCAMSNIFFER_PAGE = "https://scamsniffer.io/"
MAX_REPORTS_PER_SOURCE = 25
MAX_REPORTS_TOTAL = 50


def _resolve_key(explicit: str | None, env_name: str) -> str | None:
    if explicit is not None:
        key = explicit.strip()
    else:
        key = os.environ.get(env_name, "").strip()
    if not key:
        return None
    if any(character.isspace() for character in key):
        raise IntelToolError(f"{env_name} contains invalid whitespace")
    return key


def _report_text(value: Any, limit: int) -> str | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return bounded_text(value, limit)


def _normalize_report(
    raw: Any,
    *,
    source: str,
    address: str,
) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    fallback_url = (
        f"{CHAINABUSE_ADDRESS_PAGE}/{quote(address, safe='')}"
        if source == "chainabuse"
        else SCAMSNIFFER_PAGE
    )
    raw_url = raw.get("url") or raw.get("reportUrl") or raw.get("report_url") or raw.get("link")
    report_url = bounded_text(raw_url, 2048)
    if report_url is not None and not report_url.lower().startswith(("http://", "https://")):
        report_url = None
    report_id = _report_text(raw.get("id") or raw.get("uuid") or raw.get("reportId"), 100)
    category = _report_text(
        raw.get("category") or raw.get("scamCategory") or raw.get("type") or raw.get("kind"),
        120,
    )
    description = bounded_text(
        raw.get("description") or raw.get("details") or raw.get("comment") or raw.get("summary"),
        500,
    )
    created_at = _report_text(
        raw.get("createdAt") or raw.get("created_at") or raw.get("date") or raw.get("timestamp"),
        60,
    )
    chain = _report_text(raw.get("chain") or raw.get("blockchain") or raw.get("network"), 40)
    if not any((report_id, category, description, created_at)):
        return None
    return {
        "source": source,
        "id": report_id,
        "url": report_url or fallback_url,
        "category": category.lower() if category else None,
        "description": description,
        "created_at": created_at,
        "confidence": float_or_none(raw.get("confidence")),
        "score": float_or_none(raw.get("score") or raw.get("riskScore")),
        "chain": chain.lower() if chain else None,
    }


def _extract_report_list(payload: Any) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("reports", "data", "results", "items"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
            if isinstance(value, dict):
                inner = value.get("reports")
                if isinstance(inner, list):
                    return inner
    return []


def _fetch_chainabuse(
    client: httpx.Client | None,
    address: str,
    key: str,
    *,
    timeout: float,
) -> list[dict[str, Any]]:
    url = f"{CHAINABUSE_REPORTS_URL}?address={quote(address, safe='')}"
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {key}",
    }
    status, _headers, body = request_bytes(
        client,
        "GET",
        url,
        provider="Chainabuse",
        timeout=timeout,
        headers=headers,
        secrets=(key,),
    )
    if status in {401, 403}:
        raise IntelToolError(
            "Chainabuse rejected the API key (HTTP "
            f"{status}); check CHAINABUSE_API_KEY permissions/quota"
        )
    if status == 429:
        raise IntelToolError("Chainabuse rate limit exceeded (HTTP 429); retry later")
    if status == 404:
        return []
    if status != 200:
        hint = parse_error_hint(body, secrets=(key,))
        suffix = f": {hint}" if hint else ""
        raise IntelToolError(f"Chainabuse returned HTTP {status}{suffix}")
    payload = parse_json_body(body, provider="Chainabuse")
    raw_reports = _extract_report_list(payload)
    reports: list[dict[str, Any]] = []
    for raw in raw_reports[:MAX_REPORTS_PER_SOURCE]:
        normalized = _normalize_report(raw, source="chainabuse", address=address)
        if normalized is not None:
            reports.append(normalized)
    return reports


def _validate_configured_endpoint(url: str, env_name: str) -> str:
    """Validate an operator-configured ScamSniffer http(s) endpoint URL.

    These URLs come from trusted operator environment variables rather than
    untrusted tool arguments, so localhost/private self-hosted gateways are
    allowed; only malformed/non-http(s)/userinfo-bearing values are rejected.
    """

    cleaned = url.strip()
    if not cleaned or len(cleaned) > 2048:
        raise IntelToolError(f"{env_name} must be an http(s) URL between 1 and 2048 characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise IntelToolError(f"{env_name} must not contain whitespace or control characters")
    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise IntelToolError(f"{env_name} URL is invalid: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise IntelToolError(f"{env_name} must use an http or https URL")
    if not parsed.hostname:
        raise IntelToolError(f"{env_name} URL is missing a hostname")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise IntelToolError(f"{env_name} URL must not include embedded credentials")
    if port == 0:
        raise IntelToolError(f"{env_name} URL port must be between 1 and 65535")
    return cleaned


def _scamsniffer_url(address: str) -> str | None:
    template = os.environ.get(SCAMSNIFFER_API_URL_ENV, "").strip()
    if template:
        encoded = quote(address, safe="")
        if "{address}" in template:
            candidate = template.replace("{address}", encoded)
        else:
            separator = "&" if "?" in template else "?"
            candidate = f"{template}{separator}address={encoded}"
        return _validate_configured_endpoint(candidate, SCAMSNIFFER_API_URL_ENV)
    base = os.environ.get(SCAMSNIFFER_BASE_URL_ENV, "").strip()
    if base:
        candidate = f"{base.rstrip('/')}/v1/address/{quote(address, safe='')}"
        return _validate_configured_endpoint(candidate, SCAMSNIFFER_BASE_URL_ENV)
    return None


def _fetch_scamsniffer(
    client: httpx.Client | None,
    address: str,
    key: str,
    *,
    timeout: float,
) -> list[dict[str, Any]]:
    url = _scamsniffer_url(address)
    if url is None:
        raise IntelToolError(
            "ScamSniffer endpoint URL is not configured; set SCAMSNIFFER_API_URL (full URL "
            "or template with {address}) or SCAMSNIFFER_BASE_URL rather than guessing an "
            "undocumented endpoint"
        )
    header_name = os.environ.get(SCAMSNIFFER_AUTH_HEADER_ENV, "Authorization").strip()
    scheme = os.environ.get(SCAMSNIFFER_AUTH_SCHEME_ENV, "Bearer").strip()
    if not header_name:
        header_name = "Authorization"
    auth_value = f"{scheme} {key}".strip() if scheme else key
    headers = {"Accept": "application/json", header_name: auth_value}
    status, _headers, body = request_bytes(
        client,
        "GET",
        url,
        provider="ScamSniffer",
        timeout=timeout,
        headers=headers,
        secrets=(key,),
    )
    if status in {401, 403}:
        raise IntelToolError(
            f"ScamSniffer rejected the API key (HTTP {status}); check SCAMSNIFFER_API_KEY "
            "and SCAMSNIFFER_AUTH_HEADER/SCAMSNIFFER_AUTH_SCHEME configuration"
        )
    if status == 429:
        raise IntelToolError("ScamSniffer rate limit exceeded (HTTP 429); retry later")
    if status == 404:
        return []
    if status != 200:
        hint = parse_error_hint(body, secrets=(key,))
        suffix = f": {hint}" if hint else ""
        raise IntelToolError(f"ScamSniffer returned HTTP {status}{suffix}")
    payload = parse_json_body(body, provider="ScamSniffer")
    raw_reports = _extract_report_list(payload)
    reports: list[dict[str, Any]] = []
    for raw in raw_reports[:MAX_REPORTS_PER_SOURCE]:
        normalized = _normalize_report(raw, source="scamsniffer", address=address)
        if normalized is not None:
            reports.append(normalized)
    return reports


def onchain_scam_reports(
    address: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    chainabuse_api_key: str | None = None,
    scamsniffer_api_key: str | None = None,
) -> dict[str, Any]:
    """Query optional Chainabuse/ScamSniffer report databases for an EVM address."""

    normalized = normalize_evm_address(address)
    resolve_error: str | None = None
    try:
        chainabuse_key = _resolve_key(chainabuse_api_key, CHAINABUSE_API_KEY_ENV)
    except IntelToolError as exc:
        chainabuse_key = None
        resolve_error = str(exc)
    try:
        scamsniffer_key = _resolve_key(scamsniffer_api_key, SCAMSNIFFER_API_KEY_ENV)
    except IntelToolError as exc:
        scamsniffer_key = None
        if resolve_error is None:
            resolve_error = str(exc)

    missing_sources: list[dict[str, str]] = []
    source_errors: list[dict[str, str]] = []
    screened_sources: list[str] = []
    reports: list[dict[str, Any]] = []
    truncated = False

    if resolve_error is not None and not chainabuse_key and not scamsniffer_key:
        source_errors.append({"source": "configuration", "error": resolve_error})

    if chainabuse_key:
        try:
            fetched = _fetch_chainabuse(client, normalized, chainabuse_key, timeout=timeout)
        except IntelToolError as exc:
            source_errors.append({"source": "chainabuse", "error": str(exc)})
        else:
            screened_sources.append("chainabuse")
            if len(reports) + len(fetched) > MAX_REPORTS_TOTAL:
                truncated = True
            reports.extend(fetched[: max(0, MAX_REPORTS_TOTAL - len(reports))])
    else:
        missing_sources.append(
            {
                "source": "chainabuse",
                "reason": "CHAINABUSE_API_KEY is not set (optional keyed add-on)",
            }
        )

    scamsniffer_endpoint: str | None = None
    if scamsniffer_key:
        scamsniffer_config_error: str | None = None
        try:
            scamsniffer_endpoint = _scamsniffer_url(normalized)
        except IntelToolError as exc:
            scamsniffer_config_error = str(exc)
        if scamsniffer_endpoint is None:
            if scamsniffer_config_error is not None:
                source_errors.append({"source": "scamsniffer", "error": scamsniffer_config_error})
            else:
                missing_sources.append(
                    {
                        "source": "scamsniffer",
                        "reason": (
                            "endpoint URL is not configured; set SCAMSNIFFER_API_URL or "
                            "SCAMSNIFFER_BASE_URL to the documented API endpoint"
                        ),
                    }
                )
        else:
            try:
                fetched = _fetch_scamsniffer(client, normalized, scamsniffer_key, timeout=timeout)
            except IntelToolError as exc:
                source_errors.append({"source": "scamsniffer", "error": str(exc)})
            else:
                screened_sources.append("scamsniffer")
                if len(reports) + len(fetched) > MAX_REPORTS_TOTAL:
                    truncated = True
                reports.extend(fetched[: max(0, MAX_REPORTS_TOTAL - len(reports))])
    else:
        missing_sources.append(
            {
                "source": "scamsniffer",
                "reason": "SCAMSNIFFER_API_KEY is not set (optional keyed add-on)",
            }
        )

    error: str | None = None
    if not screened_sources:
        reasons: list[str] = []
        if missing_sources and not source_errors:
            reasons.append(
                "no scam/phishing report database is configured; set CHAINABUSE_API_KEY "
                "and/or SCAMSNIFFER_API_KEY"
            )
            if scamsniffer_key:
                reasons.append(
                    "ScamSniffer key is present but its endpoint URL is not configured "
                    "(set SCAMSNIFFER_API_URL or SCAMSNIFFER_BASE_URL)"
                )
        for item in source_errors:
            reasons.append(f"{item['source']}: {item['error']}")
        if not reasons:
            reasons.append("no scam/phishing report source returned a usable response")
        error = "; ".join(reasons)

    notes = [
        "Membership in a third-party scam/phishing report database is an unverified "
        "public allegation, never a verdict of criminality or fraud; reports can be "
        "false, stale, or about a different chain/context.",
        "Report descriptions are bounded and normalized; API keys are sent only in "
        "headers and are redacted from errors.",
    ]
    if scamsniffer_key and scamsniffer_endpoint is not None:
        notes.append(
            "ScamSniffer's endpoint is operator-configurable via SCAMSNIFFER_API_URL/"
            "SCAMSNIFFER_BASE_URL because its public API route is not assumed stable."
        )
    if truncated:
        notes.append(f"Reports were truncated to the first {MAX_REPORTS_TOTAL} entries.")

    return {
        "source": "onchain_scam_reports",
        "address": normalized,
        "reports": reports,
        "report_count": len(reports),
        "screened_sources": screened_sources,
        "missing_sources": missing_sources,
        "source_errors": source_errors,
        "truncated": truncated,
        "error": error,
        "notes": notes,
    }


__all__ = [
    "CHAINABUSE_API_KEY_ENV",
    "CHAINABUSE_REPORTS_URL",
    "SCAMSNIFFER_API_KEY_ENV",
    "SCAMSNIFFER_API_URL_ENV",
    "SCAMSNIFFER_BASE_URL_ENV",
    "onchain_scam_reports",
]
