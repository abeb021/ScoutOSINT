"""Normalized passive DNS record helpers built on the DoH resolver."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import httpx

from .resolver import DEFAULT_TIMEOUT, normalize_domain, query

DEFAULT_DKIM_SELECTORS: tuple[str, ...] = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "mail",
)


def _error_text(exc: Exception) -> str:
    return str(exc) or exc.__class__.__name__


def _safe_query(
    domain: str,
    record_type: str,
    client: httpx.Client | None,
    timeout: float,
) -> dict[str, Any]:
    try:
        return query(domain, record_type, client=client, timeout=timeout)
    except Exception as exc:
        raw_domain = domain.strip().rstrip(".") if isinstance(domain, str) else str(domain)
        return {
            "name": raw_domain,
            "record_type": str(record_type).strip().upper(),
            "status": None,
            "found": False,
            "answers": [],
            "error": _error_text(exc),
        }


def _query_domain(domain: str, result: dict[str, Any]) -> str:
    raw_name = result.get("name")
    if isinstance(raw_name, str) and raw_name:
        return raw_name
    return domain.strip().rstrip(".") if isinstance(domain, str) else str(domain)


def _error_or_none(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if text else None


def _parse_tag_list(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        normalized_key = key.strip().lower()
        if normalized_key:
            tags[normalized_key] = value.strip()
    return tags


def dns_records(
    domain: str,
    record_type: str = "A",
    client: httpx.Client | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Return normalized record answers for a domain and record type."""

    result = _safe_query(domain, record_type, client, timeout)
    answers_raw = result.get("answers")
    records: list[dict[str, Any]] = (
        [item for item in answers_raw if isinstance(item, dict)]
        if isinstance(answers_raw, list)
        else []
    )
    error = _error_or_none(result.get("error"))
    raw_type = result.get("record_type")
    normalized_type = str(raw_type if raw_type is not None else record_type).strip().upper()
    return {
        "domain": _query_domain(domain, result),
        "record_type": normalized_type,
        "found": bool(records) and error is None,
        "records": records,
        "error": error,
    }


def dns_mx(
    domain: str,
    client: httpx.Client | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Return MX records parsed into priority/exchange pairs sorted by priority."""

    result = dns_records(domain, "MX", client=client, timeout=timeout)
    raw_records: list[dict[str, Any]] = result["records"]
    records: list[dict[str, Any]] = []
    for answer in raw_records:
        data = str(answer.get("data", "")).strip()
        parts = data.split()
        if len(parts) < 2:
            continue
        try:
            priority = int(parts[0])
        except ValueError:
            continue
        exchange = " ".join(parts[1:]).rstrip(".").lower()
        records.append({"priority": priority, "exchange": exchange})
    records.sort(key=lambda item: (item["priority"], item["exchange"]))
    return {
        "domain": result["domain"],
        "found": bool(records),
        "records": records,
        "raw": raw_records,
        "error": result["error"],
    }


def _decode_txt(data: str) -> str:
    raw = data.strip()
    if not raw or not raw.startswith('"'):
        return raw
    chunks: list[str] = []
    index = 0
    length = len(raw)
    parsed_ok = True
    while index < length:
        while index < length and raw[index].isspace():
            index += 1
        if index >= length:
            break
        if raw[index] != '"':
            parsed_ok = False
            break
        index += 1
        buffer: list[str] = []
        closed = False
        while index < length:
            char = raw[index]
            if char == "\\" and index + 1 < length:
                next_char = raw[index + 1]
                if next_char in {'"', "\\"}:
                    buffer.append(next_char)
                else:
                    buffer.append(char)
                    buffer.append(next_char)
                index += 2
                continue
            if char == '"':
                index += 1
                closed = True
                break
            buffer.append(char)
            index += 1
        if not closed:
            parsed_ok = False
            break
        chunks.append("".join(buffer))
    if parsed_ok and (chunks or raw == '""'):
        return "".join(chunks)
    fallback = raw
    if len(fallback) >= 2 and fallback.endswith('"'):
        fallback = fallback[1:-1]
    return fallback.replace('\\"', '"').replace("\\\\", "\\")


def dns_txt(
    domain: str,
    client: httpx.Client | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Return decoded TXT records as strings."""

    result = dns_records(domain, "TXT", client=client, timeout=timeout)
    raw_records: list[dict[str, Any]] = result["records"]
    records = [_decode_txt(str(answer.get("data", ""))) for answer in raw_records]
    return {
        "domain": result["domain"],
        "found": bool(records),
        "records": records,
        "raw": raw_records,
        "error": result["error"],
    }


def dns_spf(
    domain: str,
    client: httpx.Client | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Extract SPF records, mechanisms, and the trailing ``all`` token."""

    txt = dns_txt(domain, client=client, timeout=timeout)
    spf_records: list[str] = []
    mechanisms: list[str] = []
    all_token: str | None = None
    records_raw = txt.get("records")
    records: list[str] = (
        [str(item) for item in records_raw] if isinstance(records_raw, list) else []
    )
    for record in records:
        stripped = record.strip()
        if not stripped.lower().startswith("v=spf1"):
            continue
        spf_records.append(stripped)
        tokens = stripped.split()[1:]
        for token in tokens:
            mechanisms.append(token)
            if all_token is None and token.lower().endswith("all"):
                all_token = token
    return {
        "domain": txt["domain"],
        "found": bool(spf_records),
        "spf_records": spf_records,
        "mechanisms": mechanisms,
        "all": all_token,
        "error": txt["error"],
    }


def dns_dmarc(
    domain: str,
    client: httpx.Client | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Query ``_dmarc.<domain>`` TXT records and parse DMARC tags."""

    raw_domain = domain.strip().rstrip(".") if isinstance(domain, str) else str(domain)
    try:
        normalized = normalize_domain(domain)
    except ValueError as exc:
        return {
            "domain": raw_domain,
            "record_name": f"_dmarc.{raw_domain}",
            "found": False,
            "records": [],
            "policy": None,
            "tags": {},
            "error": f"invalid domain: {exc}",
        }
    record_name = f"_dmarc.{normalized}"
    txt = dns_txt(record_name, client=client, timeout=timeout)
    records_raw = txt.get("records")
    txt_records: list[str] = (
        [str(item) for item in records_raw] if isinstance(records_raw, list) else []
    )
    dmarc_records = [
        record.strip() for record in txt_records if record.strip().lower().startswith("v=dmarc1")
    ]
    tags: dict[str, str] = {}
    if dmarc_records:
        tags = _parse_tag_list(dmarc_records[0])
    return {
        "domain": normalized,
        "record_name": record_name,
        "found": bool(dmarc_records),
        "records": dmarc_records,
        "policy": tags.get("p"),
        "tags": tags,
        "error": txt["error"],
    }


def _normalize_selectors(
    selector: str | None,
    selectors: Iterable[str] | None,
) -> list[str]:
    if selector is not None and str(selector).strip():
        single = str(selector).strip().lower().rstrip(".")
        return [single] if single else []
    if selectors is not None:
        items: Iterable[str] = [selectors] if isinstance(selectors, str) else selectors
        choices: list[str] = []
        for item in items:
            candidate = str(item).strip().lower().rstrip(".")
            if candidate and candidate not in choices:
                choices.append(candidate)
        return choices
    return list(DEFAULT_DKIM_SELECTORS)


def dns_dkim(
    domain: str,
    selector: str | None = None,
    selectors: Iterable[str] | None = None,
    client: httpx.Client | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Probe common (or explicit) DKIM selectors and parse key records."""

    raw_domain = domain.strip().rstrip(".") if isinstance(domain, str) else str(domain)
    choices = _normalize_selectors(selector, selectors)
    try:
        normalized = normalize_domain(domain)
    except ValueError as exc:
        return {
            "domain": raw_domain,
            "selectors_checked": [],
            "found": False,
            "keys": [],
            "errors": [
                {
                    "selector": selector.strip() if isinstance(selector, str) else "",
                    "error": f"invalid domain: {exc}",
                }
            ],
        }

    selectors_checked: list[str] = []
    keys: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for choice in choices:
        selectors_checked.append(choice)
        record_name = f"{choice}._domainkey.{normalized}"
        txt = dns_txt(record_name, client=client, timeout=timeout)
        if txt["error"]:
            errors.append({"selector": choice, "error": str(txt["error"])})
            continue
        records_raw = txt.get("records")
        records: list[str] = (
            [str(item) for item in records_raw] if isinstance(records_raw, list) else []
        )
        for record in records:
            raw_record = record.strip()
            if not raw_record:
                continue
            tags = _parse_tag_list(raw_record)
            public_key = tags.get("p", "").strip()
            keys.append(
                {
                    "selector": choice,
                    "record_name": record_name,
                    "raw": raw_record,
                    "key_present": bool(public_key),
                    "tags": tags,
                }
            )
    return {
        "domain": normalized,
        "selectors_checked": selectors_checked,
        "found": bool(keys),
        "keys": keys,
        "errors": errors,
    }


def domain_security_profile(
    domain: str,
    dkim_selector: str | None = None,
    client: httpx.Client | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Aggregate MX, SPF, DMARC, DKIM, A, and NS findings for email triage."""

    try:
        target = normalize_domain(domain)
    except ValueError:
        target = domain.strip().rstrip(".") if isinstance(domain, str) else str(domain)
    mx = dns_mx(target, client=client, timeout=timeout)
    spf = dns_spf(target, client=client, timeout=timeout)
    dmarc = dns_dmarc(target, client=client, timeout=timeout)
    dkim = dns_dkim(target, selector=dkim_selector, client=client, timeout=timeout)
    a = dns_records(target, "A", client=client, timeout=timeout)
    ns = dns_records(target, "NS", client=client, timeout=timeout)
    return {
        "domain": target,
        "mx": mx,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
        "a": a,
        "ns": ns,
    }
