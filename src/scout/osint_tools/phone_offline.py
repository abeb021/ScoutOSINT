"""Offline phone-number parsing and format validation (no network calls).

Normalizes common separators, parses the country calling code by longest prefix
from a bundled compact table, splits out the national number, and reports
E.164-style length plausibility (7-15 digits). It never verifies assignment,
activity, carrier, or line type.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from .errors import OsintToolError

MAX_INPUT_CHARS = 80
MAX_DIGITS = 40
_ALLOWED_RE = re.compile(r"^\+?[\d\s().-]+$")
_DATA_PATH = Path(__file__).resolve().parent / "data" / "calling_codes.json"


@lru_cache(maxsize=1)
def load_calling_codes() -> dict[str, list[tuple[str, str]]]:
    """Load the bundled calling-code table keyed by digits without '+'."""

    raw = json.loads(_DATA_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise OsintToolError("bundled calling-code table is invalid")
    table: dict[str, list[tuple[str, str]]] = {}
    for code, entries in raw.items():
        if not isinstance(code, str) or not code.isdigit() or not isinstance(entries, list):
            continue
        countries: list[tuple[str, str]] = []
        for entry in entries:
            if (
                isinstance(entry, list)
                and len(entry) >= 2
                and isinstance(entry[0], str)
                and isinstance(entry[1], str)
            ):
                countries.append((entry[0], entry[1]))
        if countries:
            table[code] = countries
    if len(table) < 100:
        raise OsintToolError("bundled calling-code table is incomplete")
    return table


def _find_calling_code(digits: str, table: dict[str, list[tuple[str, str]]]) -> str | None:
    for length in (3, 2, 1):
        if len(digits) < length:
            continue
        prefix = digits[:length]
        if prefix in table:
            return prefix
    return None


def phone_intel_offline(phone: str) -> dict[str, Any]:
    """Parse and plausibility-check a phone number locally without network access."""

    if not isinstance(phone, str):
        raise OsintToolError("phone must be a string")
    raw = phone.strip()
    if not raw:
        raise OsintToolError("phone must not be empty")
    if len(raw) > MAX_INPUT_CHARS:
        raise OsintToolError(f"phone exceeds {MAX_INPUT_CHARS} character limit")
    if _ALLOWED_RE.fullmatch(raw) is None:
        raise OsintToolError(
            f"invalid phone number: {phone!r} (use digits, spaces, dashes, dots, "
            "parentheses, and an optional leading +)"
        )
    if raw.count("+") > 1 or ("+" in raw and not raw.startswith("+")):
        raise OsintToolError(f"invalid phone number: {phone!r} ('+' must be a leading sign)")
    digits = "".join(ch for ch in raw if ch.isdigit())
    if not digits:
        raise OsintToolError(f"invalid phone number: {phone!r} (no digits found)")
    if len(digits) > MAX_DIGITS:
        raise OsintToolError(f"invalid phone number: {phone!r} (too many digits)")
    table = load_calling_codes()
    calling_code = _find_calling_code(digits, table)
    if calling_code is None:
        raise OsintToolError(
            f"could not determine country calling code for {phone!r}; include the "
            "international prefix such as +1 or +44"
        )
    national_number = digits[len(calling_code) :]
    e164 = f"+{digits}"
    countries = table[calling_code]
    iso2, country_name = countries[0]
    valid_format = bool(7 <= len(digits) <= 15 and national_number)
    return {
        "source": "phone_intel_offline",
        "input": phone,
        "e164": e164,
        "valid_format": valid_format,
        "calling_code": f"+{calling_code}",
        "calling_code_digits": calling_code,
        "country_name": country_name,
        "country_iso2": iso2,
        "national_number": national_number,
        "possible_countries": [
            {"country_iso2": iso, "country_name": name} for iso, name in countries
        ],
        "line_type": "unknown",
        "carrier": None,
        "offline_only": True,
        "network": False,
        "note": (
            "Offline parsing and length plausibility only; this does not verify whether "
            "the number is assigned, active, its carrier, or its line type."
        ),
    }
