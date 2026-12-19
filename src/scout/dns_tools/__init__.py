"""Passive DNS, RDAP WHOIS, and local bank-allowlist tools.

All network helpers accept an injected ``httpx.Client`` for hermetic tests and
return normalized, JSON-friendly dictionaries.
"""

from __future__ import annotations

from .allowlist import (
    allowlist_status,
    check_bank_domain,
    load_bank_allowlist,
    normalize_domain_candidate,
)
from .records import (
    DEFAULT_DKIM_SELECTORS,
    dns_dkim,
    dns_dmarc,
    dns_mx,
    dns_records,
    dns_spf,
    dns_txt,
    domain_security_profile,
)
from .resolver import (
    CLOUDFLARE_DOH_ENDPOINT,
    DEFAULT_ENDPOINTS,
    GOOGLE_DOH_ENDPOINT,
    USER_AGENT,
    normalize_domain,
    query,
)
from .whois import RDAP_BASE_URL, domain_age, rdap_lookup, whois_lookup

__all__ = [
    "CLOUDFLARE_DOH_ENDPOINT",
    "DEFAULT_DKIM_SELECTORS",
    "DEFAULT_ENDPOINTS",
    "GOOGLE_DOH_ENDPOINT",
    "RDAP_BASE_URL",
    "USER_AGENT",
    "allowlist_status",
    "check_bank_domain",
    "dns_dkim",
    "dns_dmarc",
    "dns_mx",
    "dns_records",
    "dns_spf",
    "dns_txt",
    "domain_age",
    "domain_security_profile",
    "load_bank_allowlist",
    "normalize_domain",
    "normalize_domain_candidate",
    "query",
    "rdap_lookup",
    "whois_lookup",
]
