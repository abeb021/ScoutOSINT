"""Open-source OSINT ecosystem stdio MCP server (newline-delimited JSON-RPC 2.0).

Exposes passive local and third-party lookups by default: RDAP WHOIS, Shodan
host/banner lookups, VirusTotal v3, IP2Location.io, ipinfo.io, psbdmp.ws paste
search, Have I Been Pwned breaches, AbuseIPDB, Censys Platform v3 (or legacy
v2), URLScan, GDELT news search, GitHub profile/search, local Google dork and
reverse-image link generation, bounded image EXIF/GPS metadata extraction, local
OpenSanctions CSV name screening, OCCRP Aleph public-collection search, passive
website profiling, HTTPS security posture checks, offline phone-number parsing,
and bounded RSS/Atom feed parsing. Active tools (Holehe email checks, Sherlock
username search, Sublist3r subdomain enumeration, PhoneInfoga phone scans) are
hidden from tools/list and refused on call unless ``--allow-active`` or
``SCOUT_OSINT_ALLOW_ACTIVE=1`` is enabled; in Scout runs they also require policy
approval in restricted mode. The opt-in on-chain tool (``onchain_lookup``) is
hidden/refused unless ``--allow-onchain`` or ``SCOUT_OSINT_ALLOW_ONCHAIN=1`` is
enabled. API keys are read from environment variables only; missing keys or CLIs
return clear actionable errors on call without preventing server discovery.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from .. import __version__
from ..osint_tools import (
    abuseipdb_lookup,
    aleph_search,
    breach_lookup,
    censys_lookup,
    gdelt_search,
    generate_dorks,
    github_lookup,
    holehe_check,
    ip2location_lookup,
    ipinfo_lookup,
    onchain_lookup,
    paste_search,
    phone_intel_offline,
    phoneinfoga_search,
    photo_metadata,
    reverse_image_links,
    rss_feed,
    sanctions_screen,
    security_posture,
    sherlock_search,
    shodan_host_lookup,
    shodan_search,
    sublist3r_search,
    urlscan_lookup,
    virustotal_lookup,
    website_profile,
    whois_lookup,
)

ALLOW_ACTIVE_ENV = "SCOUT_OSINT_ALLOW_ACTIVE"
ALLOW_ONCHAIN_ENV = "SCOUT_OSINT_ALLOW_ONCHAIN"
_TRUE_VALUES = {"1", "true", "yes", "on"}

PASSIVE_NETWORK_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": True,
}

LOCAL_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "openWorldHint": False,
}

ENUMERATION_NETWORK_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "openWorldHint": True,
}

_STR = {"type": "string", "minLength": 1}
_OBJECT_OUTPUT_SCHEMA: dict[str, Any] = {"type": "object"}

ACTIVE_TOOL_NAMES: frozenset[str] = frozenset(
    {"holehe_check", "sherlock_search", "sublist3r_search", "phoneinfoga_search"}
)
ONCHAIN_TOOL_NAMES: frozenset[str] = frozenset({"onchain_lookup"})

TOOL_NOTES: dict[str, str] = {
    "holehe_check": (
        "Holehe probes many sites' sign-up/reset flows with the email from your IP; "
        "it may trigger security alerts."
    ),
    "sherlock_search": (
        "Sherlock sends requests from your IP to hundreds of sites; expect rate limits "
        "and WAF blocks."
    ),
    "sublist3r_search": (
        "Sublist3r scrapes several search engines and aggregators from your IP; expect "
        "captchas and blocks."
    ),
    "phoneinfoga_search": (
        "Runs phoneinfoga; what it sends over the network has not been verified with a "
        "traffic capture."
    ),
    "whois_lookup": "Queries rdap.org's RDAP lookup, not the target's servers.",
    "shodan_host_lookup": (
        "One Shodan API request; reads Shodan's existing index and requests no new scan."
    ),
    "shodan_search": (
        "One Shodan API request; reads Shodan's existing index and requests no new scan."
    ),
    "virustotal_lookup": (
        "Reads VirusTotal's existing report for an IP, domain, hash, or URL; URL lookups "
        "do not submit or fetch the URL."
    ),
    "ip2location_lookup": "One request to api.ip2location.io.",
    "ipinfo_lookup": "One request to ipinfo.io.",
    "generate_dorks": "Builds Google search URLs locally; sends nothing.",
    "reverse_image_links": (
        "Builds Google Lens/Yandex/TinEye/Bing reverse-image URLs locally; sends nothing."
    ),
    "photo_metadata": (
        "One bounded fetch of the image URL (no redirects); reads EXIF/GPS locally."
    ),
    "urlscan_lookup": (
        "Reads URLScan's existing public scan history; it does not submit a new scan."
    ),
    "gdelt_search": (
        "Searches GDELT's public news index; reads existing articles and sends no probes."
    ),
    "paste_search": "One request to psbdmp.ws.",
    "github_lookup": "A few requests to api.github.com.",
    "breach_lookup": "One request to haveibeenpwned.com.",
    "abuseipdb_lookup": "One request to api.abuseipdb.com.",
    "censys_lookup": (
        "Censys Platform v3 (or legacy Search v2); returns data Censys already holds."
    ),
    "sanctions_screen": (
        "Streams a bounded local CSV scan; no network calls and no dataset download. "
        "Hits are scored name-similarity leads only."
    ),
    "aleph_search": (
        "One OCCRP Aleph API request to aleph.occrp.org; returns public collections only."
    ),
    "onchain_lookup": (
        "Opt-in read-only JSON-RPC/Etherscan requests; returns membership/exposure facts "
        "only, never a taint, clustering, or attribution verdict."
    ),
    "website_profile": (
        "One bounded public page fetch with SSRF checks; parses static HTML only and "
        "executes no scripts."
    ),
    "security_posture": (
        "One HTTPS page fetch, one security.txt fetch, and an optional single TLS "
        "handshake to port 443; no port scan or exploitation."
    ),
    "phone_intel_offline": (
        "Local offline parsing only; makes no network requests and does not verify the "
        "number's assignment, carrier, or line type."
    ),
    "rss_feed": (
        "One bounded public feed fetch; rejects DTD/entity declarations and parses XML "
        "locally without external libraries."
    ),
}


def _active_enabled() -> bool:
    return os.environ.get(ALLOW_ACTIVE_ENV, "").strip().lower() in _TRUE_VALUES


def _onchain_enabled() -> bool:
    return os.environ.get(ALLOW_ONCHAIN_ENV, "").strip().lower() in _TRUE_VALUES


def _label(name: str) -> str:
    if name in ACTIVE_TOOL_NAMES:
        return "[active — off by default, needs --allow-active]"
    if name in ONCHAIN_TOOL_NAMES:
        return "[passive] [onchain — off by default, needs --allow-onchain]"
    return "[passive]"


def _describe(name: str, base: str) -> str:
    return f"{base} {_label(name)} {TOOL_NOTES[name]}"


def _schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def _tool(
    name: str,
    base_description: str,
    schema: dict[str, Any],
    annotations: dict[str, Any],
) -> dict[str, Any]:
    return {
        "name": name,
        "description": _describe(name, base_description),
        "inputSchema": schema,
        "outputSchema": _OBJECT_OUTPUT_SCHEMA,
        "annotations": annotations,
    }


TOOLS: list[dict[str, Any]] = [
    _tool(
        "holehe_check",
        (
            "Check which websites have an account registered for an email using the optional "
            "local Holehe CLI (password-recovery probes disabled). Returns normalized "
            "used/not-used sites, counts, or a clear error if Holehe is missing/times out. "
            "Install `holehe` (or set SCOUT_HOLEHE_BIN)."
        ),
        _schema(
            {
                "email": {
                    "type": "string",
                    "minLength": 3,
                    "maxLength": 254,
                    "description": "Target email address.",
                }
            },
            ["email"],
        ),
        ENUMERATION_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "sherlock_search",
        (
            "Search public sites for a username using the optional local Sherlock CLI "
            "(active enumeration across hundreds of third-party sites). Returns normalized "
            "found sites/URLs, absent/unanswered counts, or a clear error if Sherlock is "
            "not installed/times out. Use a local `sherlock` executable (install with "
            "uv/pipx/pip or set SCOUT_SHERLOCK_BIN)."
        ),
        _schema(
            {
                "username": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 65,
                    "pattern": "^@?[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$",
                    "description": "Target username or alias (optional leading @).",
                }
            },
            ["username"],
        ),
        ENUMERATION_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "sublist3r_search",
        (
            "Enumerate subdomains of a target domain using the optional local Sublist3r "
            "CLI (active/noisy scraping of public sources). Validates the domain, bounds "
            "time/output, and returns subdomains plus blocked-source/incompleteness notes; "
            "no subdomains is an honest error because Sublist3r hides failed sources. Use a "
            "local `sublist3r` executable or set SCOUT_SUBLIST3R_BIN."
        ),
        _schema(
            {
                "domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Target domain (e.g. example.com).",
                }
            },
            ["domain"],
        ),
        ENUMERATION_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "phoneinfoga_search",
        (
            "Gather carrier/country/line-type data for a phone number with the optional "
            "local PhoneInfoga CLI (active; network egress is not traffic-capture verified). "
            "Accepts international/E.164-style numbers such as +14155552671; use a local "
            "`phoneinfoga` executable or set SCOUT_PHONEINFOGA_BIN."
        ),
        _schema(
            {
                "phone": {
                    "type": "string",
                    "minLength": 5,
                    "maxLength": 26,
                    "description": (
                        "Target phone number in international format (e.g. +14155552671)."
                    ),
                }
            },
            ["phone"],
        ),
        ENUMERATION_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "generate_dorks",
        (
            "Generate 12 targeted Google dork queries and URLs locally for any target "
            "(name, email, username, or domain). Pure URL generation; no network calls."
        ),
        _schema(
            {
                "target": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 200,
                    "description": "Any target: name, email, username, or domain.",
                }
            },
            ["target"],
        ),
        LOCAL_ANNOTATIONS,
    ),
    _tool(
        "whois_lookup",
        (
            "Look up passive domain WHOIS/RDAP registration data via rdap.org: registrar, "
            "registration/expiration dates, domain age, statuses, and nameservers."
        ),
        _schema(
            {
                "domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Target domain (e.g. example.com).",
                }
            },
            ["domain"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "shodan_host_lookup",
        (
            "Look up passive Shodan host intelligence (open ports, hostnames, org/ISP/ASN, "
            "geo, services/banners, known CVEs) for a public IP or hostname. Hostnames are "
            "resolved via passive DoH A/AAAA records. Uses SHODAN_API_KEY."
        ),
        _schema(
            {
                "ip_or_domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Public IP address or hostname to look up.",
                }
            },
            ["ip_or_domain"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "shodan_search",
        (
            "Search Shodan's existing index for hosts/banners matching a keyword or service "
            "query (e.g. 'apache port:443'). Returns normalized matches and total count. "
            "Uses SHODAN_API_KEY; does not request a new scan."
        ),
        _schema(
            {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 200,
                    "description": "Shodan search query (keyword/service/banner).",
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 10,
                    "description": "Maximum normalized matches to return (default 5, max 10).",
                },
            },
            ["query"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "virustotal_lookup",
        (
            "Look up threat intelligence for a domain, public IP, file hash (MD5/SHA-1/"
            "SHA-256), or http(s) URL in VirusTotal's existing reports via API v3. "
            "Auto-detects the indicator kind unless specified; returns normalized detection "
            "stats, reputation, votes, engine detections and metadata. Uses VIRUSTOTAL_API_KEY."
        ),
        _schema(
            {
                "indicator": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 2048,
                    "description": "Domain, public IP, URL, or file hash to look up.",
                },
                "kind": {
                    "type": "string",
                    "enum": ["auto", "domain", "ip", "url", "hash"],
                    "description": "Optional explicit indicator kind (default auto).",
                },
            },
            ["indicator"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "ip2location_lookup",
        (
            "Look up geolocation, ASN/ISP, proxy/threat and fraud data for a public IP "
            "via IP2Location.io. Security-plan fields the source did not send remain null "
            "rather than false. Uses IP2LOCATION_API_KEY."
        ),
        _schema(
            {
                "ip": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 45,
                    "description": "Public IPv4 or IPv6 address to look up.",
                }
            },
            ["ip"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "ipinfo_lookup",
        (
            "Retrieve geolocation, hostname, ASN/org and timezone data for an IP address "
            "via ipinfo.io. Works without a token; optional IPINFO_TOKEN raises rate limits. "
            "Private/bogon addresses return a structured not-found result without a request."
        ),
        _schema(
            {
                "ip": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 45,
                    "description": "Target IPv4 or IPv6 address.",
                }
            },
            ["ip"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "paste_search",
        (
            "Search Pastebin dumps mentioning an email or username via psbdmp.ws. Returns "
            "bounded paste IDs, URLs and timestamps."
        ),
        _schema(
            {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": "Email address or username to search for.",
                }
            },
            ["query"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "github_lookup",
        (
            "Search GitHub for a username, email, or keyword. Exact username matches return "
            "the profile, recent public repos, and commit-discovered emails; other queries "
            "return top matching accounts. Optional GITHUB_TOKEN raises API rate limits."
        ),
        _schema(
            {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": "GitHub username, email address, or keyword to search for.",
                }
            },
            ["query"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "breach_lookup",
        (
            "Check whether an email address appears in known data breaches via the "
            "HaveIBeenPwned v3 API. Returns normalized breach names, dates, data classes, "
            "and counts; a 404 is reported as no breaches found. Uses HIBP_API_KEY."
        ),
        _schema(
            {
                "email": {
                    "type": "string",
                    "minLength": 3,
                    "maxLength": 254,
                    "description": "Target email address (never a name).",
                }
            },
            ["email"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "abuseipdb_lookup",
        (
            "Check a public IP address against the AbuseIPDB v2 API for abuse reputation: "
            "confidence score (0-100), report count, country, ISP, domain and last report "
            "time, with a high-confidence flag above 50%. Uses ABUSEIPDB_API_KEY."
        ),
        _schema(
            {
                "ip": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 45,
                    "description": "Public IPv4 or IPv6 address to check.",
                }
            },
            ["ip"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "censys_lookup",
        (
            "Search Censys for internet-facing infrastructure data. A public IP returns "
            "host ports, services, ASN and location; a domain returns certificate history, "
            "SANs, issuer and first/last-seen dates. Uses CENSYS_API_TOKEN (Censys Platform "
            "v3 personal access token) with optional CENSYS_ORG_ID; legacy CENSYS_API_ID "
            "and CENSYS_SECRET are still accepted."
        ),
        _schema(
            {
                "target": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Public IPv4/IPv6 address or domain name to look up.",
                }
            },
            ["target"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "urlscan_lookup",
        (
            "Search URLScan's existing public scan history for a domain, public IP, URL, "
            "raw query, or fetch an existing scan result by UUID. Returns normalized page/"
            "task/verdict data with bounded lists. Optional URLSCAN_API_KEY raises rate "
            "limits; unauthenticated search works with recent-history limits."
        ),
        _schema(
            {
                "target": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 2048,
                    "description": "Domain, public IP, URL, URLScan UUID, or query string.",
                },
                "kind": {
                    "type": "string",
                    "enum": ["auto", "domain", "ip", "url", "scan", "query"],
                    "description": "Optional explicit target kind (default auto).",
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum normalized search results to return (default 10).",
                },
            },
            ["target"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "gdelt_search",
        (
            "Search GDELT DOC 2.0's public global news index (no API key) for articles "
            "matching a query over a recent timespan. Returns normalized headline, URL, "
            "domain, language, country, and seen-date records."
        ),
        _schema(
            {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 300,
                    "description": "GDELT news query (keywords, phrases, domain filters).",
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 25,
                    "description": "Maximum articles to return (default 10).",
                },
                "timespan": {
                    "type": "string",
                    "minLength": 2,
                    "maxLength": 20,
                    "description": "Lookback window such as 24h, 1week, or 3months.",
                },
            },
            ["query"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "reverse_image_links",
        (
            "Generate reverse-image search links locally for Google Lens, Yandex Images, "
            "TinEye, and Bing Visual Search from a validated public http(s) image URL. "
            "Pure URL generation; no network calls and nothing is uploaded."
        ),
        _schema(
            {
                "image_url": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 2048,
                    "description": "Public http(s) image URL to build reverse-search links for.",
                }
            },
            ["image_url"],
        ),
        LOCAL_ANNOTATIONS,
    ),
    _tool(
        "photo_metadata",
        (
            "Fetch a public image URL with SSRF-safe public-address checks, bounded size, "
            "hard timeout, and no redirects, then extract format, dimensions, SHA-256, and "
            "EXIF/GPS/camera/date/software metadata locally. Supports JPEG, PNG, GIF, WebP, "
            "and TIFF headers; never executes scripts."
        ),
        _schema(
            {
                "image_url": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 2048,
                    "description": "Public http(s) image URL to fetch metadata for.",
                }
            },
            ["image_url"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "sanctions_screen",
        (
            "Screen a name against a locally supplied OpenSanctions targets.simple.csv "
            "dataset (opt-in; nothing is bundled or downloaded). Returns scored "
            "name-similarity leads in weak/strong bands with schema/country/program "
            "metadata and the CC-BY-NC 4.0 license notice; never returns a boolean "
            "verdict. Set SCOUT_OPENSANCTIONS_CSV to the local CSV path."
        ),
        _schema(
            {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 500,
                    "description": "Person or organization name to screen.",
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum scored hits to return (default 10, max 50).",
                },
            },
            ["name"],
        ),
        LOCAL_ANNOTATIONS,
    ),
    _tool(
        "aleph_search",
        (
            "Search OCCRP Aleph public collections for Company/Organization/LegalEntity/"
            "Person records. Returns normalized public hits with collection attribution, "
            "Person-record disclaimers, and a license/terms notice; restricted collections "
            "are skipped. Uses ALEPH_API_KEY."
        ),
        _schema(
            {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 300,
                    "description": "Search query (name, company, or keywords).",
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum normalized public hits to return (default 10).",
                },
            },
            ["query"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "onchain_lookup",
        (
            "Opt-in read-only Ethereum mainnet lookup for a 0x-prefixed address or ENS "
            "name: ENS resolution via ETH_RPC_URL, Etherscan v2 recent transactions and "
            "balance via ETHERSCAN_API_KEY, Chainalysis sanctions-oracle eth_call, local "
            "OpenSanctions CryptoWallet CSV screening, local labels, and bounded one-hop "
            "counterparty exposure. Hidden unless --allow-onchain or "
            "SCOUT_OSINT_ALLOW_ONCHAIN=1 is enabled. Membership/exposure facts only, "
            "never a taint or clustering verdict."
        ),
        _schema(
            {
                "target": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "0x-prefixed 40-hex EVM address or ENS name (e.g. vitalik.eth).",
                }
            },
            ["target"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "website_profile",
        (
            "Fetch a public http(s) website (bare domains default to https://) with "
            "SSRF-safe bounded fetching and return title, description, content type, "
            "filtered social links, bounded contact emails, internal/external link counts, "
            "and script-source hints. No scripts are executed."
        ),
        _schema(
            {
                "url": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 2048,
                    "description": "Public http(s) URL or bare domain to profile.",
                }
            },
            ["url"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "security_posture",
        (
            "Run passive HTTPS posture checks for a domain: response status and final "
            "URL, presence of HSTS/CSP/X-Content-Type-Options/X-Frame-Options/"
            "Referrer-Policy/Permissions-Policy/COOP, bounded Server header, optional TLS "
            "probe, and /.well-known/security.txt parsing. No port scanning or exploit "
            "checks."
        ),
        _schema(
            {
                "domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Target domain (e.g. example.com).",
                }
            },
            ["domain"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
    _tool(
        "phone_intel_offline",
        (
            "Parse and plausibility-check an international phone number entirely offline: "
            "normalize separators, detect country calling code by longest prefix, split "
            "national number, and check E.164-style 7-15 digit length. Does not verify "
            "assignment, carrier, or line type."
        ),
        _schema(
            {
                "phone": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 80,
                    "description": "Phone number in international format (e.g. +14155552671).",
                }
            },
            ["phone"],
        ),
        LOCAL_ANNOTATIONS,
    ),
    _tool(
        "rss_feed",
        (
            "Fetch a public RSS 2.0 or Atom feed with SSRF-safe bounded HTTP (10s timeout, "
            "2MB cap) and parse title/items safely with DTD/entity declarations rejected. "
            "Returns bounded feed items with only http(s) links."
        ),
        _schema(
            {
                "url": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 2048,
                    "description": "Public http(s) RSS or Atom feed URL.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 20,
                    "description": "Maximum feed items to return (default 10, max 20).",
                },
            },
            ["url"],
        ),
        PASSIVE_NETWORK_ANNOTATIONS,
    ),
]


def _tool_result(payload: object, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
        "isError": is_error,
    }


def _visible_tools() -> list[dict[str, Any]]:
    active_allowed = _active_enabled()
    onchain_allowed = _onchain_enabled()
    visible: list[dict[str, Any]] = []
    for tool in TOOLS:
        name = tool["name"]
        if name in ACTIVE_TOOL_NAMES and not active_allowed:
            continue
        if name in ONCHAIN_TOOL_NAMES and not onchain_allowed:
            continue
        visible.append(tool)
    return visible


def _disabled_payload(name: str) -> dict[str, Any]:
    if name in ONCHAIN_TOOL_NAMES:
        how_to_enable = (
            "Enable with --allow-onchain in the MCP server args or "
            f"{ALLOW_ONCHAIN_ENV}=1 in the MCP server env. On-chain lookups make "
            "third-party RPC/Etherscan requests and are opt-in and off by default."
        )
        return {
            "error": f"tool {name} is disabled in passive mode; {how_to_enable}",
            "status": "disabled_in_passive_mode",
            "tool": name,
            "noise": "onchain/opt-in",
            "reason": TOOL_NOTES.get(name, "opt-in on-chain tool"),
            "how_to_enable": how_to_enable,
        }
    how_to_enable = (
        f"Enable with --allow-active in the MCP server args or {ALLOW_ACTIVE_ENV}=1 in the "
        "MCP server env. Active tools are noisy and may leave traces in third-party and "
        "target logs; in Scout runs they still require analyst approval in restricted mode."
    )
    reason = TOOL_NOTES.get(name, "non-passive tool")
    return {
        "error": f"tool {name} is disabled in passive mode; {how_to_enable}",
        "status": "disabled_in_passive_mode",
        "tool": name,
        "noise": "active/high",
        "reason": reason,
        "how_to_enable": how_to_enable,
    }


def _required_string(arguments: dict[str, Any], key: str) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing or invalid required argument: {key}")
    return value.strip()


def _optional_kind(arguments: dict[str, Any]) -> str:
    value = arguments.get("kind")
    if value is None:
        return "auto"
    if not isinstance(value, str) or not value.strip():
        raise ValueError("kind must be a string")
    return value.strip().lower()


def _max_results_arg(arguments: dict[str, Any], *, default: int = 5, maximum: int = 10) -> int:
    raw = arguments.get("max_results", default)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"max_results must be an integer between 1 and {maximum}")
    if not 1 <= raw <= maximum:
        raise ValueError(f"max_results must be between 1 and {maximum}")
    return raw


def _optional_string_arg(arguments: dict[str, Any], key: str, default: str) -> str:
    value = arguments.get(key)
    if value is None:
        return default
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a non-empty string")
    return value.strip()


def _limit_arg(arguments: dict[str, Any], *, default: int = 10, maximum: int = 20) -> int:
    raw = arguments.get("limit", default)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"limit must be an integer between 1 and {maximum}")
    if not 1 <= raw <= maximum:
        raise ValueError(f"limit must be between 1 and {maximum}")
    return raw


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name in ACTIVE_TOOL_NAMES and not _active_enabled():
        return _tool_result(_disabled_payload(name), is_error=True)
    if name in ONCHAIN_TOOL_NAMES and not _onchain_enabled():
        return _tool_result(_disabled_payload(name), is_error=True)
    try:
        if name == "holehe_check":
            email = _required_string(arguments, "email")
            return _tool_result(holehe_check(email))
        if name == "sherlock_search":
            username = _required_string(arguments, "username")
            return _tool_result(sherlock_search(username))
        if name == "sublist3r_search":
            domain = _required_string(arguments, "domain")
            return _tool_result(sublist3r_search(domain))
        if name == "phoneinfoga_search":
            phone = _required_string(arguments, "phone")
            return _tool_result(phoneinfoga_search(phone))
        if name == "generate_dorks":
            target = _required_string(arguments, "target")
            return _tool_result(generate_dorks(target))
        if name == "whois_lookup":
            domain = _required_string(arguments, "domain")
            return _tool_result(whois_lookup(domain))
        if name == "shodan_host_lookup":
            target = _required_string(arguments, "ip_or_domain")
            return _tool_result(shodan_host_lookup(target))
        if name == "shodan_search":
            query = _required_string(arguments, "query")
            max_results = _max_results_arg(arguments)
            return _tool_result(shodan_search(query, max_results=max_results))
        if name == "virustotal_lookup":
            indicator = _required_string(arguments, "indicator")
            kind = _optional_kind(arguments)
            return _tool_result(virustotal_lookup(indicator, kind=kind))
        if name == "ip2location_lookup":
            ip = _required_string(arguments, "ip")
            return _tool_result(ip2location_lookup(ip))
        if name == "ipinfo_lookup":
            ip = _required_string(arguments, "ip")
            return _tool_result(ipinfo_lookup(ip))
        if name == "paste_search":
            query = _required_string(arguments, "query")
            return _tool_result(paste_search(query))
        if name == "github_lookup":
            query = _required_string(arguments, "query")
            return _tool_result(github_lookup(query))
        if name == "breach_lookup":
            email = _required_string(arguments, "email")
            return _tool_result(breach_lookup(email))
        if name == "abuseipdb_lookup":
            ip = _required_string(arguments, "ip")
            return _tool_result(abuseipdb_lookup(ip))
        if name == "censys_lookup":
            target = _required_string(arguments, "target")
            return _tool_result(censys_lookup(target))
        if name == "urlscan_lookup":
            target = _required_string(arguments, "target")
            kind = _optional_kind(arguments)
            max_results = _max_results_arg(arguments, default=10, maximum=50)
            return _tool_result(urlscan_lookup(target, kind=kind, max_results=max_results))
        if name == "gdelt_search":
            query = _required_string(arguments, "query")
            max_results = _max_results_arg(arguments, default=10, maximum=25)
            timespan = _optional_string_arg(arguments, "timespan", "3months")
            return _tool_result(gdelt_search(query, max_results=max_results, timespan=timespan))
        if name == "reverse_image_links":
            image_url = _required_string(arguments, "image_url")
            return _tool_result(reverse_image_links(image_url))
        if name == "photo_metadata":
            image_url = _required_string(arguments, "image_url")
            return _tool_result(photo_metadata(image_url))
        if name == "sanctions_screen":
            target_name = _required_string(arguments, "name")
            max_results = _max_results_arg(arguments, default=10, maximum=50)
            return _tool_result(sanctions_screen(target_name, max_results=max_results))
        if name == "aleph_search":
            query = _required_string(arguments, "query")
            max_results = _max_results_arg(arguments, default=10, maximum=50)
            return _tool_result(aleph_search(query, max_results=max_results))
        if name == "onchain_lookup":
            target = _required_string(arguments, "target")
            return _tool_result(onchain_lookup(target))
        if name == "website_profile":
            url = _required_string(arguments, "url")
            return _tool_result(website_profile(url))
        if name == "security_posture":
            domain = _required_string(arguments, "domain")
            return _tool_result(security_posture(domain))
        if name == "phone_intel_offline":
            phone = _required_string(arguments, "phone")
            return _tool_result(phone_intel_offline(phone))
        if name == "rss_feed":
            url = _required_string(arguments, "url")
            limit = _limit_arg(arguments, default=10, maximum=20)
            return _tool_result(rss_feed(url, limit=limit))
        return _tool_result({"error": f"unknown tool: {name}"}, is_error=True)
    except Exception as exc:
        return _tool_result({"error": str(exc) or exc.__class__.__name__}, is_error=True)


def handle_message(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    request_id = message.get("id")
    if method in {"notifications/initialized", "notifications/cancelled"}:
        return None
    if method == "initialize":
        raw_params = message.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
        result: Any = {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "scout-osint-mcp", "version": __version__},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": _visible_tools()}
    elif method == "tools/call":
        raw_params = message.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        result = _call_tool(name, arguments)
    else:
        if request_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }
    if request_id is None:
        return None
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="scout-osint-mcp",
        description="Scout OSINT ecosystem MCP server (stdio).",
    )
    parser.add_argument(
        "--allow-active",
        action="store_true",
        help=(
            "Also list/call tools that touch third-party target sites or are noisy "
            "(Holehe, Sherlock, Sublist3r, PhoneInfoga). Off by default: the server lists "
            f"passive tools only. Same as {ALLOW_ACTIVE_ENV}=1."
        ),
    )
    parser.add_argument(
        "--allow-onchain",
        action="store_true",
        help=(
            "Also list/call the opt-in on-chain Ethereum lookup tool (onchain_lookup). "
            f"Off by default. Same as {ALLOW_ONCHAIN_ENV}=1."
        ),
    )
    args = parser.parse_args(argv)
    if args.allow_active:
        os.environ[ALLOW_ACTIVE_ENV] = "1"
    if args.allow_onchain:
        os.environ[ALLOW_ONCHAIN_ENV] = "1"
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict):
            continue
        response = handle_message(message)
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
