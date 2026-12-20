"""Built-in open-source OSINT ecosystem tool helpers.

Provides safe wrappers for optional local CLIs (Holehe, Sherlock, Sublist3r,
PhoneInfoga), local dork generation, passive WHOIS/RDAP delegation, and keyed
or keyless passive API lookups (Shodan, VirusTotal, IP2Location, ipinfo,
psbdmp.ws, Have I Been Pwned, AbuseIPDB, Censys, GitHub). All network helpers
accept an injected ``httpx.Client`` for hermetic tests.
"""

from __future__ import annotations

from .cli_tools import (
    HOLEHE_INSTALL_HINT,
    PHONEINFOGA_INSTALL_HINT,
    SHERLOCK_INSTALL_HINT,
    SUBLIST3R_INSTALL_HINT,
    holehe_check,
    normalize_domain_target,
    normalize_email,
    normalize_phone,
    normalize_username,
    phoneinfoga_search,
    sherlock_search,
    sublist3r_search,
)
from .dorks import generate_dorks
from .ecosystem import (
    abuseipdb_lookup,
    breach_lookup,
    censys_lookup,
    github_lookup,
    ipinfo_lookup,
    paste_search,
)
from .errors import OsintToolError
from .http_apis import (
    DEFAULT_TIMEOUT,
    ip2location_lookup,
    shodan_host_lookup,
    shodan_search,
    virustotal_lookup,
)
from .whois import whois_lookup

__all__ = [
    "DEFAULT_TIMEOUT",
    "HOLEHE_INSTALL_HINT",
    "PHONEINFOGA_INSTALL_HINT",
    "SHERLOCK_INSTALL_HINT",
    "SUBLIST3R_INSTALL_HINT",
    "OsintToolError",
    "abuseipdb_lookup",
    "breach_lookup",
    "censys_lookup",
    "generate_dorks",
    "github_lookup",
    "holehe_check",
    "ip2location_lookup",
    "ipinfo_lookup",
    "normalize_domain_target",
    "normalize_email",
    "normalize_phone",
    "normalize_username",
    "paste_search",
    "phoneinfoga_search",
    "sherlock_search",
    "shodan_host_lookup",
    "shodan_search",
    "sublist3r_search",
    "virustotal_lookup",
    "whois_lookup",
]
