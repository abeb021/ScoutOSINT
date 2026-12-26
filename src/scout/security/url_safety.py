"""Safe URL risk assessment helpers for policy and approval enforcement."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import threading
from collections.abc import Callable, Iterable, Mapping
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
type HostResolver = Callable[[str], list[str]]

DEFAULT_ALLOWED_PORTS: frozenset[int] = frozenset({80, 443})
DEFAULT_DNS_TIMEOUT = 4.0
MAX_RESOLVED_ADDRESSES = 16

_PROVIDER_LOOPBACK_HOSTNAMES = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
)
_PROVIDER_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".home", ".lan", ".localdomain")


def normalize_allowed_ports(allowed_ports: Iterable[int] | None = None) -> frozenset[int]:
    """Validate and normalize an explicit outbound HTTP port allowlist."""

    if allowed_ports is None:
        return DEFAULT_ALLOWED_PORTS
    if isinstance(allowed_ports, (str, bytes)):
        raise ValueError("allowed_ports must be an iterable of integers between 1 and 65535")
    try:
        items = list(allowed_ports)
    except TypeError as exc:
        raise ValueError(
            "allowed_ports must be an iterable of integers between 1 and 65535"
        ) from exc
    if not items:
        raise ValueError("allowed_ports must not be empty")
    resolved: set[int] = set()
    for port in items:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("allowed_ports must contain integers between 1 and 65535")
        resolved.add(port)
    return frozenset(resolved)


def validate_allowed_port(
    port: int,
    *,
    allowed_ports: Iterable[int] | None = None,
    field: str = "URL",
) -> int:
    """Require an effective TCP port to be in the allowed-port policy."""

    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"{field} port must be between 1 and 65535")
    resolved = normalize_allowed_ports(allowed_ports)
    if port not in resolved:
        allowed = ", ".join(str(item) for item in sorted(resolved))
        raise ValueError(f"{field} port is not allowed: {port} (allowed ports: {allowed})")
    return port


def validate_url_port(
    scheme: str,
    port: int | None,
    *,
    allowed_ports: Iterable[int] | None = None,
    field: str = "URL",
) -> int:
    """Validate a URL's explicit or scheme-default port against the shared policy."""

    effective = port if port is not None else (443 if scheme.lower() == "https" else 80)
    return validate_allowed_port(effective, allowed_ports=allowed_ports, field=field)


def _unmap_ip(address: IPAddress) -> IPAddress:
    candidate = address
    if isinstance(candidate, ipaddress.IPv6Address) and candidate.ipv4_mapped is not None:
        candidate = candidate.ipv4_mapped
    return candidate


def is_public_ip(address: IPAddress) -> bool:
    """Return True only for globally routable unicast addresses."""

    candidate = _unmap_ip(address)
    return bool(
        candidate.is_global
        and not candidate.is_private
        and not candidate.is_loopback
        and not candidate.is_link_local
        and not candidate.is_multicast
        and not candidate.is_reserved
        and not candidate.is_unspecified
        and not getattr(candidate, "is_site_local", False)
        and not getattr(candidate, "is_shared", False)
    )


def _default_host_resolver(hostname: str, *, timeout: float = DEFAULT_DNS_TIMEOUT) -> list[str]:
    result: dict[str, Any] = {}

    def resolve() -> None:
        try:
            result["infos"] = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except Exception as exc:  # pragma: no cover - depends on host resolver
            result["error"] = exc

    worker = threading.Thread(target=resolve, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise ValueError(f"DNS resolution timed out for {hostname} after {timeout:g}s")
    if "error" in result:
        raise ValueError(f"DNS resolution failed for {hostname}: {result['error']}")
    infos = result.get("infos") or []
    addresses: list[str] = []
    for info in infos:
        if not isinstance(info, tuple) or len(info) < 5:
            continue
        sockaddr = info[4]
        if not sockaddr:
            continue
        address = sockaddr[0]
        if isinstance(address, str) and address not in addresses:
            addresses.append(address)
    if not addresses:
        raise ValueError(f"DNS resolution returned no addresses for {hostname}")
    return addresses


def validate_provider_base_url(value: str, *, field: str = "base_url") -> str:
    """Validate an operator-configured provider/embedding base URL.

    Only http(s) URLs without embedded credentials are accepted. Explicit
    loopback hosts (localhost / 127.0.0.0/8 / ::1 / IPv4-mapped loopback) and
    public addresses are allowed so local Ollama/vLLM endpoints and remote
    providers keep working. Private, link-local, reserved, internal-suffix, and
    non-canonical numeric IP targets are rejected. Hostnames are also resolved
    and checked at connect time by :func:`provider_connection_validator`.
    """

    if not isinstance(value, str):
        raise ValueError(f"{field} must be an absolute http or https URL")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field} must be an absolute http or https URL")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(f"{field} must not contain whitespace or control characters")
    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field} is invalid: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"{field} must be an absolute http or https URL")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"{field} must not contain embedded credentials")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"{field} port must be between 1 and 65535")

    host = parsed.hostname.strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"{field} is missing a hostname")
    if "%" in host:
        raise ValueError(f"{field} must not contain a percent-encoded hostname")
    if any(ord(ch) > 127 for ch in host):
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise ValueError(f"{field} has an invalid internationalized hostname") from exc

    literal, noncanonical = _parse_host_ip(host)
    if literal is not None:
        if noncanonical:
            raise ValueError(f"{field} must not use non-canonical numeric IP literals")
        candidate = _unmap_ip(literal)
        if not candidate.is_loopback and not is_public_ip(candidate):
            raise ValueError(
                f"{field} must not target a private, local, or non-public IP address; "
                "use localhost/loopback for local servers"
            )
        return cleaned

    if host in _PROVIDER_LOOPBACK_HOSTNAMES or host.endswith(".localhost"):
        return cleaned
    if host in {"local", "internal"} or host.endswith(_PROVIDER_BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"{field} must not target a local or internal hostname")
    if "." not in host:
        raise ValueError(f"{field} host must be a fully qualified domain name or localhost")
    return cleaned


def resolve_provider_addresses(
    hostname: str,
    *,
    allow_loopback: bool = True,
    resolver: HostResolver | None = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
) -> list[IPAddress]:
    """Resolve a provider hostname, allowing only explicit loopback or public targets.

    Explicit loopback hostnames/IP literals are permitted when
    ``allow_loopback`` is true so local Ollama/vLLM endpoints work. Any other
    hostname whose DNS answers include loopback/private/link-local/reserved
    addresses is rejected before a TCP connection is attempted.
    """

    candidate = hostname.strip().rstrip(".").lower()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if not candidate:
        raise ValueError("hostname must not be empty")
    if "%" in candidate:
        raise ValueError("blocked percent-encoded hostname")
    if any(ord(ch) > 127 for ch in candidate):
        try:
            candidate = candidate.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise ValueError("invalid internationalized hostname") from exc

    literal, noncanonical = _parse_host_ip(candidate)
    if literal is not None:
        if noncanonical:
            raise ValueError("non-canonical numeric IP literals are not allowed")
        address = _unmap_ip(literal)
        if address.is_loopback:
            if not allow_loopback:
                raise ValueError(f"loopback address is not allowed: {address}")
            return [address]
        if not is_public_ip(address):
            raise ValueError(f"refusing non-public address: {address}")
        return [address]

    if candidate in _PROVIDER_LOOPBACK_HOSTNAMES or candidate.endswith(".localhost"):
        if not allow_loopback:
            raise ValueError(f"loopback hostname is not allowed: {candidate}")
        return [
            ipaddress.IPv4Address("127.0.0.1"),
            ipaddress.IPv6Address("::1"),
        ]
    if candidate in {"local", "internal"} or candidate.endswith(_PROVIDER_BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"blocked local/internal hostname: {candidate}")
    if "." not in candidate:
        raise ValueError(f"host {candidate} must be a fully qualified domain name")

    resolve = resolver or (lambda host: _default_host_resolver(host, timeout=timeout))
    raw_addresses = resolve(candidate)
    if not raw_addresses:
        raise ValueError(f"DNS resolution returned no addresses for {candidate}")
    addresses: list[IPAddress] = []
    for raw in raw_addresses:
        text = str(raw).strip()
        if "%" in text:
            text = text.split("%", 1)[0]
        try:
            parsed_address = ipaddress.ip_address(text)
        except ValueError as exc:
            raise ValueError(
                f"resolver returned invalid IP address for {candidate}: {raw!r}"
            ) from exc
        address = _unmap_ip(parsed_address)
        if not is_public_ip(address):
            raise ValueError(f"host {candidate} resolves to non-public address {address}; refusing")
        if address not in addresses:
            addresses.append(address)
    return addresses[:MAX_RESOLVED_ADDRESSES]


def provider_connection_validator(
    *,
    allow_loopback: bool = True,
    resolver: HostResolver | None = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
) -> Callable[[str, int], list[IPAddress]]:
    """Build a connect-time validator for provider/embedding pinned transports."""

    def validate(host: str, port: int) -> list[IPAddress]:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        return resolve_provider_addresses(
            host,
            allow_loopback=allow_loopback,
            resolver=resolver,
            timeout=timeout,
        )

    return validate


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
