"""Safe URL risk assessment helpers for policy and approval enforcement."""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Iterable, Mapping
from typing import Any, Literal
from urllib.parse import parse_qsl, unquote, urlsplit

from ..domain.base import ScoutModel
from ..domain.tools import ToolManifest

RiskLevel = Literal["safe", "suspicious", "blocked"]

SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "rebrand.ly",
        "tiny.cc",
        "lnkd.in",
        "t.ly",
        "ctr.sh",
    }
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "zip",
        "mov",
        "top",
        "xyz",
        "click",
        "link",
        "country",
        "gq",
        "tk",
        "ml",
        "cf",
        "work",
        "loan",
        "support",
        "rest",
        "fit",
        "icu",
        "cam",
        "buzz",
        "monster",
        "quest",
    }
)

DANGEROUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".scr",
        ".js",
        ".vbs",
        ".vbe",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".hta",
        ".lnk",
        ".jar",
        ".msi",
        ".com",
        ".pif",
        ".cpl",
        ".reg",
        ".ws",
        ".wsf",
        ".iso",
        ".img",
        ".zip",
        ".rar",
        ".7z",
        ".cab",
        ".apk",
        ".dmg",
        ".deb",
        ".appimage",
        ".docm",
        ".xlsm",
        ".pptm",
        ".dotm",
        ".xlam",
    }
)

_DANGEROUS_EXT_ORDER: tuple[str, ...] = tuple(sorted(DANGEROUS_EXTENSIONS, key=len, reverse=True))

DEFAULT_TRUSTED_DOMAINS: frozenset[str] = frozenset(
    {
        "wikipedia.org",
        "wikidata.org",
        "github.com",
        "githubusercontent.com",
    }
)

URL_PATTERN = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
MAX_URL_LENGTH = 220
_INTERNAL_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home", ".lan")
_URL_LIKE_KEYS = frozenset({"url", "uri", "href", "link", "target_url"})
_SCHEME_LESS_TOOL_TOKENS = ("fetch", "open_url", "browse")
_DECIMAL_LABEL_RE = re.compile(r"^[0-9]+$")
_HEX_LABEL_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _parse_legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse non-canonical inet_aton-style IPv4 literals (decimal/hex/octal)."""

    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values: list[int] = []
    for part in parts:
        if not part:
            return None
        if _HEX_LABEL_RE.fullmatch(part):
            values.append(int(part, 16))
        elif len(part) > 1 and part.startswith("0"):
            if not all(ch in "01234567" for ch in part):
                return None
            values.append(int(part, 8))
        elif _DECIMAL_LABEL_RE.fullmatch(part):
            values.append(int(part, 10))
        else:
            return None
    if len(values) == 1:
        number = values[0]
    elif len(values) == 2:
        if values[0] > 0xFF or values[1] > 0xFFFFFF:
            return None
        number = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if values[0] > 0xFF or values[1] > 0xFF or values[2] > 0xFFFF:
            return None
        number = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        if any(value > 0xFF for value in values):
            return None
        number = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]
    if number > 0xFFFFFFFF:
        return None
    return ipaddress.IPv4Address(number)


def _parse_host_ip(host: str) -> tuple[IPAddress | None, bool]:
    """Return (parsed IP address, non_canonical_literal)."""

    try:
        return ipaddress.ip_address(host), False
    except ValueError:
        legacy = _parse_legacy_ipv4(host)
        if legacy is not None:
            return legacy, True
    return None, False


class UrlAssessment(ScoutModel):
    """Risk assessment for a single URL found in tool arguments."""

    url: str
    host: str | None
    scheme: str
    risk_level: RiskLevel
    suspicious: bool
    trusted: bool
    reasons: list[str]


def _normalize_domains(domains: Iterable[str]) -> set[str]:
    normalized: set[str] = set()
    for domain in domains:
        cleaned = domain.strip().lower().strip(".")
        if cleaned:
            normalized.add(cleaned)
    return normalized


def trusted_domains_from_env() -> set[str]:
    """Read normalized trusted URL domains from ``SCOUT_TRUSTED_URL_DOMAINS``."""

    raw = os.environ.get("SCOUT_TRUSTED_URL_DOMAINS")
    if raw is None or not raw.strip():
        return set(DEFAULT_TRUSTED_DOMAINS)
    return _normalize_domains(raw.split(","))


def _is_trusted_host(host: str, trusted_domains: set[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in trusted_domains)


def _matching_dangerous_extension(segment: str) -> str | None:
    for extension in _DANGEROUS_EXT_ORDER:
        if segment.endswith(extension):
            return extension
    return None


def _normalize_host(hostname: str) -> tuple[str, bool]:
    """Return (normalized host, idna_failed)."""

    lowered = hostname.strip().rstrip(".").lower()
    if not lowered:
        return "", False
    if any(ord(char) > 127 for char in lowered):
        try:
            lowered = lowered.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return lowered, True
    return lowered, False


def _blocked_assessment(
    url: str,
    scheme: str,
    reasons: list[str],
    *,
    host: str | None = None,
) -> UrlAssessment:
    return UrlAssessment(
        url=url,
        host=host,
        scheme=scheme,
        risk_level="blocked",
        suspicious=True,
        trusted=False,
        reasons=reasons,
    )


def assess_url(url: str, *, trusted_domains: set[str] | None = None) -> UrlAssessment:
    """Assess a URL for suspicious or blocked characteristics without fetching it."""

    stripped = url.strip()
    domains = (
        _normalize_domains(trusted_domains)
        if trusted_domains is not None
        else trusted_domains_from_env()
    )
    has_bad_chars = any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in stripped)

    try:
        parts = urlsplit(stripped)
    except ValueError:
        reasons = ["malformed URL"]
        if has_bad_chars:
            reasons.insert(0, "URL contains whitespace or control characters")
        return _blocked_assessment(stripped, "", reasons)

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        reasons = ["unsupported scheme"]
        if has_bad_chars:
            reasons.insert(0, "URL contains whitespace or control characters")
        return _blocked_assessment(stripped, scheme, reasons)

    blocked: list[str] = []
    suspicious: list[str] = []
    if has_bad_chars:
        blocked.append("URL contains whitespace or control characters")

    raw_hostname = parts.hostname
    if not raw_hostname:
        blocked.append("missing host")
        return _blocked_assessment(stripped, scheme, blocked)

    if "%" in raw_hostname:
        blocked.append("percent-encoded host")

    host, idna_failed = _normalize_host(raw_hostname)
    if not host:
        blocked.append("missing host")
        return _blocked_assessment(stripped, scheme, blocked)
    if idna_failed:
        blocked.append("invalid hostname")

    ip_address, noncanonical_ip = _parse_host_ip(host)
    if ip_address is not None:
        suspicious.append("raw IP address host")
        if noncanonical_ip:
            suspicious.append("non-canonical IP literal")
        candidate = ip_address
        if isinstance(candidate, ipaddress.IPv6Address) and candidate.ipv4_mapped is not None:
            candidate = candidate.ipv4_mapped
        if candidate.is_loopback or candidate.is_link_local or candidate.is_unspecified:
            blocked.append("private or loopback IP address")

    if host == "localhost" or host.endswith(_INTERNAL_HOST_SUFFIXES):
        blocked.append("internal hostname")

    if parts.username is not None or "@" in parts.netloc:
        suspicious.append("userinfo in URL")

    try:
        port = parts.port
    except ValueError:
        blocked.append("invalid port")
        port = None
    if port is not None and port not in (80, 443):
        suspicious.append(f"non-standard port: {port}")

    labels = [label for label in host.split(".") if label]
    if any("xn--" in label for label in labels):
        suspicious.append("punycode/IDN host")

    if host in SHORTENER_DOMAINS or any(
        host.endswith("." + shortener) for shortener in SHORTENER_DOMAINS
    ):
        suspicious.append("URL shortener domain")

    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        suspicious.append(f"suspicious TLD: .{tld}")

    dangerous_found: list[str] = []
    path = unquote(parts.path).lower()
    for segment in path.split("/"):
        if not segment:
            continue
        extension = _matching_dangerous_extension(segment)
        if extension is not None and extension not in dangerous_found:
            dangerous_found.append(extension)
    for query_key, query_value in parse_qsl(parts.query, keep_blank_values=True):
        for query_part in (query_key, query_value):
            cleaned = unquote(query_part).strip().lower()
            if not cleaned:
                continue
            token = cleaned.rsplit("/", 1)[-1]
            extension = _matching_dangerous_extension(token) or _matching_dangerous_extension(
                cleaned
            )
            if extension is not None and extension not in dangerous_found:
                dangerous_found.append(extension)
    for extension in dangerous_found:
        suspicious.append(f"dangerous file extension: {extension}")

    if len(stripped) > MAX_URL_LENGTH:
        suspicious.append("very long URL")

    if len(labels) > 5 or len(host) > 63:
        suspicious.append("many subdomains/host length")

    trusted = _is_trusted_host(host, domains)
    reasons = [*blocked, *suspicious]
    if blocked:
        risk_level: RiskLevel = "blocked"
    elif suspicious:
        risk_level = "suspicious"
    else:
        risk_level = "safe"
    return UrlAssessment(
        url=stripped,
        host=host,
        scheme=scheme,
        risk_level=risk_level,
        suspicious=bool(blocked or suspicious),
        trusted=trusted,
        reasons=reasons,
    )


def extract_urls_from_arguments(arguments: Any) -> list[str]:
    """Recursively extract HTTP(S) URLs from nested tool arguments, preserving order."""

    urls: list[str] = []
    seen: set[str] = set()

    def collect_text(text: str) -> None:
        for match in URL_PATTERN.findall(text):
            cleaned = match.rstrip(".,;!")
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                urls.append(cleaned)

    def visit(value: Any) -> None:
        if isinstance(value, str):
            collect_text(value)
        elif isinstance(value, Mapping):
            for key, item in value.items():
                if isinstance(key, str):
                    collect_text(key)
                visit(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                visit(item)

    visit(arguments)
    return urls


def _iter_url_like_arguments(value: Any) -> Iterable[tuple[str, Any]]:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str):
                yield key.lower(), item
            if isinstance(item, (Mapping, list, tuple)):
                yield from _iter_url_like_arguments(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_url_like_arguments(item)


def assess_tool_call_risk(
    manifest: ToolManifest | None,
    arguments: dict[str, Any],
    *,
    trusted_domains: set[str] | None = None,
) -> list[str]:
    """Return human-readable risk reasons for URLs and URL-like args in a tool call."""

    reasons: list[str] = []
    seen: set[str] = set()

    def add(reason: str) -> None:
        if reason not in seen:
            seen.add(reason)
            reasons.append(reason)

    for url in extract_urls_from_arguments(arguments):
        assessment = assess_url(url, trusted_domains=trusted_domains)
        if assessment.suspicious:
            for reason in assessment.reasons:
                add(f"{url}: {reason}")

    if manifest is not None:
        tool_name = manifest.name.lower()
        if any(token in tool_name for token in _SCHEME_LESS_TOOL_TOKENS):
            for key, value in _iter_url_like_arguments(arguments):
                if key not in {"url", "uri"} or not isinstance(value, str):
                    continue
                stripped = value.strip()
                if stripped and "://" not in stripped:
                    add(f"{stripped}: scheme-less URL")

    return reasons
