"""Passive RDAP WHOIS lookups with normalized registration metadata."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx

from ..security.http_bounds import bounded_client_scope
from .resolver import USER_AGENT, normalize_domain

RDAP_BASE_URL = "https://rdap.org/domain/"
RDAP_SOURCE = "rdap.org"
DEFAULT_TIMEOUT = 15.0


def _base_result(domain: str) -> dict[str, Any]:
    return {
        "domain": domain,
        "found": False,
        "registrar": None,
        "registration_date": None,
        "expiration_date": None,
        "last_changed": None,
        "age_days": None,
        "age_years": None,
        "statuses": [],
        "nameservers": [],
        "source": RDAP_SOURCE,
        "error": None,
    }


def _error_text(exc: Exception) -> str:
    return str(exc) or exc.__class__.__name__


def _parse_iso_datetime(value: str) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _utc_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _extract_registrar(payload: dict[str, Any]) -> str | None:
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles")
        role_names = (
            [str(role).strip().lower() for role in roles] if isinstance(roles, list) else []
        )
        if "registrar" not in role_names:
            continue
        vcard = entity.get("vcardArray")
        if (
            isinstance(vcard, (list, tuple))
            and len(vcard) >= 2
            and isinstance(vcard[1], (list, tuple))
        ):
            for prop in vcard[1]:
                if not isinstance(prop, (list, tuple)) or len(prop) < 4:
                    continue
                if str(prop[0]).strip().lower() != "fn":
                    continue
                value = prop[3]
                if isinstance(value, str) and value.strip():
                    return value.strip()
                if isinstance(value, (list, tuple)):
                    parts = [str(part).strip() for part in value if str(part).strip()]
                    if parts:
                        return " ".join(parts)
        handle = entity.get("handle")
        if isinstance(handle, str) and handle.strip():
            return handle.strip()
    return None


def _extract_dates(
    payload: dict[str, Any],
) -> tuple[str | None, str | None, str | None]:
    registration: str | None = None
    expiration: str | None = None
    last_changed: str | None = None
    events = payload.get("events")
    if not isinstance(events, list):
        return registration, expiration, last_changed
    for event in events:
        if not isinstance(event, dict):
            continue
        action = event.get("eventAction")
        event_date = event.get("eventDate")
        if not isinstance(action, str) or not isinstance(event_date, str):
            continue
        date_text = event_date.strip()
        if not date_text:
            continue
        normalized_action = action.strip().lower()
        if normalized_action == "registration" and registration is None:
            registration = date_text
        elif normalized_action == "expiration" and expiration is None:
            expiration = date_text
        elif normalized_action == "last changed" and last_changed is None:
            last_changed = date_text
    return registration, expiration, last_changed


def _extract_statuses(payload: dict[str, Any]) -> list[str]:
    statuses = payload.get("status")
    if not isinstance(statuses, list):
        return []
    return [str(status) for status in statuses if isinstance(status, str) and status.strip()]


def _extract_nameservers(payload: dict[str, Any]) -> list[str]:
    nameservers = payload.get("nameservers")
    if not isinstance(nameservers, list):
        return []
    result: list[str] = []
    for nameserver in nameservers:
        if not isinstance(nameserver, dict):
            continue
        ldh_name = nameserver.get("ldhName")
        if isinstance(ldh_name, str) and ldh_name.strip():
            result.append(ldh_name.strip())
            continue
        fallback = nameserver.get("name")
        if isinstance(fallback, str) and fallback.strip():
            result.append(fallback.strip())
    return result


def whois_lookup(
    domain: str,
    client: httpx.Client | None = None,
    now: datetime | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up passive WHOIS/RDAP data from rdap.org for a domain."""

    raw_domain = domain.strip().rstrip(".") if isinstance(domain, str) else str(domain)
    try:
        normalized = normalize_domain(domain)
    except ValueError as exc:
        result = _base_result(raw_domain)
        result["error"] = f"invalid domain: {exc}"
        return result

    result = _base_result(normalized)
    url = f"{RDAP_BASE_URL}{normalized}"
    headers = {
        "Accept": "application/rdap+json, application/json",
        "User-Agent": USER_AGENT,
    }
    try:
        with bounded_client_scope(
            client,
            timeout=timeout,
            follow_redirects=True,
            error_factory=ValueError,
        ) as bounded:
            response = bounded.get(url, headers=headers, timeout=timeout)
    except Exception as exc:
        result["error"] = _error_text(exc)
        return result

    if response.status_code == 404:
        return result
    try:
        response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        result["error"] = _error_text(exc)
        return result
    try:
        payload = response.json()
    except ValueError as exc:
        result["error"] = f"invalid RDAP JSON: {_error_text(exc)}"
        return result
    if not isinstance(payload, dict):
        result["error"] = "invalid RDAP response: expected object"
        return result

    error_code = payload.get("errorCode")
    if error_code == 404:
        return result
    if isinstance(error_code, int) and error_code != 0:
        result["error"] = f"RDAP error code {error_code}"
        return result

    result["found"] = True
    result["registrar"] = _extract_registrar(payload)
    registration, expiration, last_changed = _extract_dates(payload)
    result["registration_date"] = registration
    result["expiration_date"] = expiration
    result["last_changed"] = last_changed
    result["statuses"] = _extract_statuses(payload)
    result["nameservers"] = _extract_nameservers(payload)

    if registration is not None:
        registration_dt = _parse_iso_datetime(registration)
        if registration_dt is not None:
            age_days = max(0, (_utc_now(now) - registration_dt).days)
            result["age_days"] = age_days
            result["age_years"] = round(age_days / 365.25, 2)
    return result


def rdap_lookup(
    domain: str,
    client: httpx.Client | None = None,
    now: datetime | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Alias for :func:`whois_lookup` using the RDAP terminology."""

    return whois_lookup(domain, client=client, now=now, timeout=timeout)


def domain_age(
    domain: str,
    client: httpx.Client | None = None,
    now: datetime | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Return a narrow registration/age subset of the RDAP lookup result."""

    full = whois_lookup(domain, client=client, now=now, timeout=timeout)
    return {
        "domain": full["domain"],
        "found": full["found"],
        "registration_date": full["registration_date"],
        "expiration_date": full["expiration_date"],
        "age_days": full["age_days"],
        "age_years": full["age_years"],
        "registrar": full["registrar"],
        "error": full["error"],
    }
