"""Built-in open-source OSINT ecosystem tool helpers.

Provides safe wrappers for optional local CLIs (Holehe, Sherlock), passive
WHOIS/RDAP delegation, and keyed API lookups (Shodan, VirusTotal, IP2Location).
All network helpers accept an injected ``httpx.Client`` for hermetic tests.
"""

from __future__ import annotations

from .cli_tools import (
    HOLEHE_INSTALL_HINT,
    SHERLOCK_INSTALL_HINT,
    holehe_check,
    normalize_email,
    normalize_username,
    sherlock_search,
)
from .errors import OsintToolError
from .http_apis import (
    DEFAULT_TIMEOUT,
    ip2location_lookup,
    shodan_host_lookup,
    virustotal_lookup,
)
from .whois import whois_lookup

__all__ = [
    "DEFAULT_TIMEOUT",
    "HOLEHE_INSTALL_HINT",
    "SHERLOCK_INSTALL_HINT",
    "OsintToolError",
    "holehe_check",
    "ip2location_lookup",
    "normalize_email",
    "normalize_username",
    "sherlock_search",
    "shodan_host_lookup",
    "virustotal_lookup",
    "whois_lookup",
]
