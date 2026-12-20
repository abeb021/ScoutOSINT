"""Extended passive/active source-intelligence helpers for the built-in intel server.

Provides passive lookups (Tranco rank, URLhaus host reputation, Gravatar profile,
keys.openpgp.org PGP key, mail provider/BIMI DNS profile, website fingerprint and
optional keyed on-chain scam-report databases) plus two opt-in active tools
(username presence across curated public platforms and TCP connect port checks).
All helpers accept injected ``httpx.Client`` / resolver / connector callables for
hermetic tests; no source datasets are bundled.
"""

from __future__ import annotations

from .errors import IntelToolError
from .handles import DEFAULT_PLATFORMS, handle_presence
from .identity import gravatar_lookup, pgp_key_lookup
from .mail_profile import email_provider_profile
from .onchain import (
    CHAINABUSE_API_KEY_ENV,
    SCAMSNIFFER_API_KEY_ENV,
    onchain_scam_reports,
)
from .ports import port_check
from .reputation import tranco_rank, urlhaus_host
from .validation import (
    DEFAULT_TIMEOUT,
    USER_AGENT,
    default_resolver,
    is_public_ip,
    normalize_domain_name,
    normalize_email,
    normalize_evm_address,
    normalize_host,
    normalize_username,
    resolve_public_addresses,
    validate_public_url,
)
from .website import website_fingerprint

__all__ = [
    "CHAINABUSE_API_KEY_ENV",
    "DEFAULT_PLATFORMS",
    "DEFAULT_TIMEOUT",
    "SCAMSNIFFER_API_KEY_ENV",
    "USER_AGENT",
    "IntelToolError",
    "default_resolver",
    "email_provider_profile",
    "gravatar_lookup",
    "handle_presence",
    "is_public_ip",
    "normalize_domain_name",
    "normalize_email",
    "normalize_evm_address",
    "normalize_host",
    "normalize_username",
    "onchain_scam_reports",
    "pgp_key_lookup",
    "port_check",
    "resolve_public_addresses",
    "tranco_rank",
    "urlhaus_host",
    "validate_public_url",
    "website_fingerprint",
]
