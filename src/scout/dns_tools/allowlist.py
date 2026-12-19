"""Optional local bank allowlist checks for domain triage.

The allowlist is intentionally local-only and loaded from a JSON file.  Missing
or invalid files degrade gracefully to an unconfigured (empty) allowlist.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .resolver import normalize_domain

BANK_ALLOWLIST_FILENAME = "bank_allowlist.json"
BANK_ALLOWLIST_ENV = "SCOUT_BANK_ALLOWLIST_PATH"
SCOUT_DATA_DIR_ENV = "SCOUT_DATA_DIR"


def normalize_domain_candidate(value: str) -> str:
    """Normalize a domain, email address, or URL into a lowercase domain name."""

    if not isinstance(value, str):
        raise ValueError("domain candidate must be a string")
    raw = value.strip()
    if not raw:
        raise ValueError("domain candidate must not be empty")
    lowered = raw.lower()
    candidate: str
    if lowered.startswith("mailto:"):
        rest = raw[7:].strip().split("?", 1)[0]
        if "@" in rest:
            candidate = rest.rsplit("@", 1)[1]
        else:
            candidate = rest.lstrip("@")
    elif "://" in raw or lowered.startswith(("http:", "https:")):
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError(f"unsupported URL scheme: {parts.scheme!r}")
        host = parts.hostname
        if not host:
            raise ValueError("URL has no hostname")
        candidate = host
    elif raw.startswith("//"):
        parts = urlsplit("https:" + raw)
        host = parts.hostname
        if not host:
            raise ValueError("URL has no hostname")
        candidate = host
    elif "@" in raw:
        candidate = raw.rsplit("@", 1)[1]
    else:
        candidate = raw
    candidate = candidate.strip().rstrip(".")
    if not candidate:
        raise ValueError("domain candidate must not be empty")
    normalized = normalize_domain(candidate)
    if "_" in normalized:
        raise ValueError(f"invalid domain candidate: {value!r}")
    return normalized


def _resolve_allowlist_path(path: str | Path | None = None) -> Path:
    if path is not None:
        return Path(path).expanduser()
    env_path = os.environ.get(BANK_ALLOWLIST_ENV)
    if env_path is not None and env_path.strip():
        return Path(env_path).expanduser()
    data_dir = os.environ.get(SCOUT_DATA_DIR_ENV)
    if data_dir is not None and data_dir.strip():
        base = Path(data_dir).expanduser()
    else:
        base = Path("~/.local/share/scout").expanduser()
    return base / BANK_ALLOWLIST_FILENAME


def _normalize_bank_name(name: str) -> str:
    return " ".join(name.strip().lower().split())


def load_bank_allowlist(path: str | Path | None = None) -> dict[str, list[str]]:
    """Load and normalize a bank allowlist JSON file.

    Accepts ``{"banks": [{"name": "Bank", "domains": ["bank.com"]}]}`` or a
    direct mapping ``{"Bank": ["bank.com"]}``.  Missing/invalid files return
    an empty mapping.
    """

    allowlist_path = _resolve_allowlist_path(path)
    try:
        raw_text = allowlist_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return {}
    try:
        payload = json.loads(raw_text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}
    if not isinstance(payload, dict):
        return {}

    result: dict[str, list[str]] = {}

    def add_entry(name: Any, domains: Any) -> None:
        if not isinstance(name, str) or not name.strip():
            return
        if not isinstance(domains, list):
            return
        normalized_name = _normalize_bank_name(name)
        if not normalized_name:
            return
        cleaned: list[str] = []
        for item in domains:
            if not isinstance(item, str):
                continue
            try:
                normalized_domain = normalize_domain_candidate(item)
            except ValueError:
                continue
            if normalized_domain not in cleaned:
                cleaned.append(normalized_domain)
        if not cleaned:
            return
        existing = result.setdefault(normalized_name, [])
        for normalized_domain in cleaned:
            if normalized_domain not in existing:
                existing.append(normalized_domain)

    banks_value = payload.get("banks")
    if isinstance(banks_value, list):
        for entry in banks_value:
            if isinstance(entry, dict):
                add_entry(entry.get("name"), entry.get("domains"))
    elif isinstance(banks_value, dict):
        for name, domains in banks_value.items():
            add_entry(name, domains)
    else:
        for name, domains in payload.items():
            add_entry(name, domains)
    return result


def allowlist_status(path: str | Path | None = None) -> dict[str, Any]:
    """Return metadata about the effective allowlist path and loaded entries."""

    resolved_path = _resolve_allowlist_path(path)
    allowlist = load_bank_allowlist(path)
    return {
        "path": str(resolved_path),
        "configured": bool(allowlist),
        "banks": sorted(allowlist.keys()),
        "bank_count": len(allowlist),
        "domain_count": sum(len(domains) for domains in allowlist.values()),
    }


def _base_check_result(
    domain: str,
    bank_requested: str | None,
    *,
    allowlist_configured: bool,
) -> dict[str, Any]:
    return {
        "domain": domain,
        "bank_requested": bank_requested,
        "bank": None,
        "allowed": False,
        "match_type": "none",
        "matched_official_domain": None,
        "matched_banks": [],
        "checked_banks": [],
        "allowlist_configured": allowlist_configured,
        "unknown_bank": False,
        "note": "",
    }


def check_bank_domain(
    domain: str,
    bank: str | None = None,
    allowlist_path: str | Path | None = None,
) -> dict[str, Any]:
    """Check whether a domain is an official bank domain or a subdomain of one."""

    allowlist = load_bank_allowlist(allowlist_path)
    configured = bool(allowlist)
    try:
        normalized = normalize_domain_candidate(domain)
    except ValueError as exc:
        fallback_domain = domain.strip() if isinstance(domain, str) else str(domain)
        result = _base_check_result(fallback_domain, bank, allowlist_configured=configured)
        result["note"] = f"invalid domain: {exc}"
        return result

    if not configured:
        result = _base_check_result(normalized, bank, allowlist_configured=False)
        result["note"] = "no bank allowlist configured"
        return result

    requested_filter: str | None = None
    if isinstance(bank, str) and bank.strip():
        requested_filter = _normalize_bank_name(bank)

    if requested_filter is not None:
        if requested_filter not in allowlist:
            result = _base_check_result(normalized, bank, allowlist_configured=True)
            result["checked_banks"] = [requested_filter]
            result["unknown_bank"] = True
            result["note"] = f"unknown bank: {bank}"
            return result
        candidates: list[tuple[str, list[str]]] = [(requested_filter, allowlist[requested_filter])]
        checked_banks = [requested_filter]
    else:
        candidates = list(allowlist.items())
        checked_banks = [name for name, _ in candidates]

    matches: list[tuple[str, str, str]] = []
    for bank_name, domains in candidates:
        exact_official = next(
            (official for official in domains if official and normalized == official),
            None,
        )
        if exact_official is not None:
            matches.append((bank_name, exact_official, "exact"))
            continue
        subdomain_official = next(
            (official for official in domains if official and normalized.endswith("." + official)),
            None,
        )
        if subdomain_official is not None:
            matches.append((bank_name, subdomain_official, "subdomain"))

    if not matches:
        result = _base_check_result(normalized, bank, allowlist_configured=True)
        result["checked_banks"] = checked_banks
        if requested_filter is not None:
            result["note"] = (
                f"domain {normalized} does not match allowlisted domains for {requested_filter}"
            )
        else:
            result["note"] = f"domain {normalized} is not in the bank allowlist"
        return result

    matched_bank, matched_official, match_type = matches[0]
    matched_banks: list[str] = []
    for bank_name, _, _ in matches:
        if bank_name not in matched_banks:
            matched_banks.append(bank_name)
    return {
        "domain": normalized,
        "bank_requested": bank,
        "bank": matched_bank,
        "allowed": True,
        "match_type": match_type,
        "matched_official_domain": matched_official,
        "matched_banks": matched_banks,
        "checked_banks": checked_banks,
        "allowlist_configured": True,
        "unknown_bank": False,
        "note": (
            f"domain {normalized} matches {matched_bank} official domain "
            f"{matched_official} ({match_type})"
        ),
    }
