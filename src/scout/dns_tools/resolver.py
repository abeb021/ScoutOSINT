"""Passive DNS-over-HTTPS resolver helpers.

Queries Cloudflare's DoH JSON endpoint with a Google DNS JSON fallback.  The
resolver accepts an injected ``httpx.Client`` so tests can use
``httpx.MockTransport`` without any live network access.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

USER_AGENT = "ScoutOSINT/0.2 (+local-research-harness)"
CLOUDFLARE_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"
GOOGLE_DOH_ENDPOINT = "https://dns.google/resolve"
DEFAULT_ENDPOINTS: tuple[str, ...] = (CLOUDFLARE_DOH_ENDPOINT, GOOGLE_DOH_ENDPOINT)
DEFAULT_TIMEOUT = 10.0

_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_RECORD_TYPE_RE = re.compile(r"^[A-Z0-9]{1,16}$")

_RECORD_TYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    35: "NAPTR",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    52: "TLSA",
    64: "SVCB",
    65: "HTTPS",
    99: "SPF",
    257: "CAA",
}


def normalize_domain(value: str) -> str:
    """Normalize and validate a domain name, allowing underscores in labels.

    Trailing dots are stripped, labels are lowercased, Unicode labels are
    IDNA-encoded, and empty/invalid/oversized labels raise ``ValueError``.
    """

    if not isinstance(value, str):
        raise ValueError("domain must be a string")
    candidate = value.strip()
    if not candidate:
        raise ValueError("domain must not be empty")
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate:
        raise ValueError("domain must not be empty")
    labels = candidate.split(".")
    if any(label == "" for label in labels):
        raise ValueError("domain contains an empty label")
    if len(labels) < 2:
        raise ValueError("domain must contain at least two labels")

    ascii_labels: list[str] = []
    for label in labels:
        if any(char.isspace() for char in label):
            raise ValueError(f"invalid whitespace in domain label: {label!r}")
        if label.isascii():
            ascii_label = label.lower()
        else:
            try:
                ascii_label = label.encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise ValueError(f"invalid IDNA label: {label!r}") from exc
        if len(ascii_label) > 63:
            raise ValueError(f"domain label too long: {label!r}")
        if _LABEL_RE.fullmatch(ascii_label) is None:
            raise ValueError(f"invalid domain label: {label!r}")
        ascii_labels.append(ascii_label)

    normalized = ".".join(ascii_labels)
    if len(normalized) > 253:
        raise ValueError("domain name too long")
    return normalized


def _normalize_record_type(record_type: str) -> str:
    return str(record_type).strip().upper()


def _answer_type(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return _RECORD_TYPE_NAMES.get(value, str(value))
    if isinstance(value, str):
        stripped = value.strip()
        return stripped.upper() if stripped else value
    return value


def _parse_answers(raw_answers: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_answers, list):
        return []
    answers: list[dict[str, Any]] = []
    for item in raw_answers:
        if not isinstance(item, dict):
            continue
        raw_ttl = item.get("ttl", item.get("TTL", 0))
        try:
            ttl = int(str(raw_ttl))
        except (TypeError, ValueError):
            ttl = 0
        raw_data = item.get("data", "")
        data = raw_data if isinstance(raw_data, str) else str(raw_data)
        raw_name = item.get("name", "")
        name = raw_name if isinstance(raw_name, str) else str(raw_name)
        answers.append(
            {
                "name": name,
                "type": _answer_type(item.get("type")),
                "ttl": ttl,
                "data": data,
            }
        )
    return answers


def _request_json(
    url: str,
    *,
    domain: str,
    record_type: str,
    client: httpx.Client | None,
    timeout: float,
    headers: dict[str, str],
) -> Any:
    params = {"name": domain, "type": record_type}
    if client is not None:
        response = client.get(url, params=params, headers=headers, timeout=timeout)
        response.raise_for_status()
        return response.json()
    with httpx.Client(timeout=timeout, follow_redirects=True) as owned:
        response = owned.get(url, params=params, headers=headers, timeout=timeout)
        response.raise_for_status()
        return response.json()


def _error_text(exc: Exception) -> str:
    return str(exc) or exc.__class__.__name__


def query(
    name: str,
    record_type: str = "A",
    client: httpx.Client | None = None,
    endpoint: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Resolve a DNS record via DoH JSON, falling back to Google DNS.

    Invalid domains and network/HTTP errors are returned as structured results
    with ``found=False`` and an ``error`` string; NXDOMAIN is not an error.
    """

    normalized_type = _normalize_record_type(record_type)
    raw_name = name.strip() if isinstance(name, str) else str(name)
    try:
        domain = normalize_domain(name)
    except ValueError as exc:
        return {
            "name": raw_name.rstrip("."),
            "record_type": normalized_type,
            "status": None,
            "found": False,
            "answers": [],
            "error": f"invalid domain: {exc}",
        }
    if _RECORD_TYPE_RE.fullmatch(normalized_type) is None:
        return {
            "name": domain,
            "record_type": normalized_type,
            "status": None,
            "found": False,
            "answers": [],
            "error": f"invalid record type: {record_type!r}",
        }

    headers = {
        "Accept": "application/dns-json",
        "User-Agent": USER_AGENT,
    }
    endpoints = (endpoint,) if endpoint is not None else DEFAULT_ENDPOINTS
    errors: list[str] = []
    payload: Any = None
    for index, candidate_endpoint in enumerate(endpoints):
        try:
            raw_payload = _request_json(
                candidate_endpoint,
                domain=domain,
                record_type=normalized_type,
                client=client,
                timeout=timeout,
                headers=headers,
            )
        except Exception as exc:
            errors.append(f"{candidate_endpoint}: {_error_text(exc)}")
            if index == len(endpoints) - 1:
                return {
                    "name": domain,
                    "record_type": normalized_type,
                    "status": None,
                    "found": False,
                    "answers": [],
                    "error": "; ".join(errors),
                }
            continue
        if not isinstance(raw_payload, dict):
            errors.append(f"{candidate_endpoint}: invalid DoH response object")
            if index == len(endpoints) - 1:
                return {
                    "name": domain,
                    "record_type": normalized_type,
                    "status": None,
                    "found": False,
                    "answers": [],
                    "error": "; ".join(errors),
                }
            continue
        payload = raw_payload
        break

    if payload is None:
        return {
            "name": domain,
            "record_type": normalized_type,
            "status": None,
            "found": False,
            "answers": [],
            "error": "; ".join(errors) or "DNS query failed",
        }

    assert isinstance(payload, dict)
    raw_status = payload.get("Status")
    try:
        status = int(raw_status) if raw_status is not None else None
    except (TypeError, ValueError):
        status = None
    answers = _parse_answers(payload.get("Answer"))

    if status == 0:
        return {
            "name": domain,
            "record_type": normalized_type,
            "status": status,
            "found": True,
            "answers": answers,
            "error": None,
        }
    if status == 3:
        return {
            "name": domain,
            "record_type": normalized_type,
            "status": status,
            "found": False,
            "answers": answers,
            "error": None,
        }
    if status is None:
        error = "invalid DNS response: missing or invalid Status"
    else:
        error = f"DNS query failed with status {status}"
        message = payload.get("Message")
        if isinstance(message, str) and message.strip():
            error = f"{error}: {message.strip()}"
    return {
        "name": domain,
        "record_type": normalized_type,
        "status": status,
        "found": False,
        "answers": answers,
        "error": error,
    }
