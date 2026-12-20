"""WHOIS delegation to Scout's existing passive RDAP implementation."""

from __future__ import annotations

from typing import Any

import httpx

from ..dns_tools import whois_lookup as _rdap_whois_lookup

DEFAULT_TIMEOUT = 15.0


def whois_lookup(
    domain: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Look up passive domain WHOIS/RDAP registration data via rdap.org.

    This intentionally reuses ``scout.dns_tools.whois_lookup`` (normalized
    registrar/dates/age/statuses/nameservers and structured errors) rather than
    duplicating WHOIS parsing logic.
    """

    return _rdap_whois_lookup(domain, client=client, timeout=timeout)
