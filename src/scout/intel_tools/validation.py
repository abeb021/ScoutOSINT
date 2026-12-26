"""Validation and public-address helpers shared by extended intel tools."""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlsplit

from ..dns_tools.resolver import normalize_domain
from ..security.url_safety import validate_allowed_port, validate_url_port
from .errors import IntelToolError

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type Resolver = Callable[[str], list[str]]

USER_AGENT = "ScoutOSINT/0.2 (+local-research-harness)"
DEFAULT_TIMEOUT = 10.0
DNS_TIMEOUT = 4.0
MAX_URL_LENGTH = 4096
MAX_RESOLVED_ADDRESSES = 16

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "ip6-localhost",
        "ip6-loopback",
        "local",
        "internal",
    }
)
BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".home",
    ".lan",
    ".localdomain",
)

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9_%+][A-Za-z0-9._%+\-]*@"
    r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+$"
)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def bounded_text(value: Any, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = collapse(value)
    if not cleaned:
        return None
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit].rstrip() + "..."


def int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        candidate = value.strip()
        if candidate and re.fullmatch(r"[+-]?\d+", candidate):
            try:
                return int(candidate)
            except ValueError:
                return None
    return None


def float_or_none(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def is_public_ip(address: IPAddress) -> bool:
    """Return True only for globally routable unicast addresses."""

    candidate: IPAddress = address
    if isinstance(candidate, ipaddress.IPv6Address) and candidate.ipv4_mapped is not None:
        candidate = candidate.ipv4_mapped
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


def parse_public_ip(value: str, *, field: str = "ip") -> str:
    candidate = value.strip() if isinstance(value, str) else ""
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise IntelToolError(f"invalid {field}: {value!r}") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if not is_public_ip(address):
        raise IntelToolError(f"{field} must be a public globally routable IP address")
    return str(address)


def normalize_domain_name(
    value: str,
    *,
    field: str = "domain",
    allow_underscores: bool = False,
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IntelToolError(f"{field} must be a non-empty domain name")
    raw = value.strip()
    if len(raw) > 253 or "://" in raw or "/" in raw or any(ch.isspace() for ch in raw):
        raise IntelToolError(f"invalid {field}: {value!r}")
    try:
        normalized = normalize_domain(raw)
    except ValueError as exc:
        raise IntelToolError(f"invalid {field}: {exc}") from exc
    if not allow_underscores and "_" in normalized:
        raise IntelToolError(
            f"invalid {field}: underscores are not allowed (raw {field} such as example.com)"
        )
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        raise IntelToolError(f"invalid {field}: expected a domain name, not an IP address")
    if normalized in BLOCKED_HOSTNAMES or normalized.endswith(BLOCKED_HOST_SUFFIXES):
        raise IntelToolError(f"invalid {field}: local/internal hostnames are not allowed")
    tld = normalized.rsplit(".", 1)[-1]
    if len(tld) < 2 or (not tld.isalpha() and not tld.startswith("xn--")):
        raise IntelToolError(f"invalid {field}: {value!r}")
    return normalized


def normalize_email(value: str) -> str:
    """Validate and return a lower-cased email address for hashing/API queries."""

    if not isinstance(value, str):
        raise IntelToolError("email must be a string")
    candidate = value.strip()
    if not candidate or len(candidate) > 254 or ".." in candidate:
        raise IntelToolError("invalid email address")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise IntelToolError("invalid email address")
    if candidate.count("@") != 1 or _EMAIL_RE.fullmatch(candidate) is None:
        raise IntelToolError("invalid email address")
    local, domain = candidate.split("@", 1)
    if not local or len(local) > 64 or local.startswith(".") or local.endswith("."):
        raise IntelToolError("invalid email address")
    normalized_domain = normalize_domain_name(domain, field="email domain")
    return f"{local}@{normalized_domain}".lower()


def normalize_username(value: str) -> str:
    if not isinstance(value, str):
        raise IntelToolError("username must be a string")
    candidate = value.strip()
    if candidate.startswith("@"):
        candidate = candidate[1:]
    if not candidate or len(candidate) > 64 or _USERNAME_RE.fullmatch(candidate) is None:
        raise IntelToolError(
            "invalid username (use 1-64 letters, digits, '.', '_' or '-', "
            "not starting with '.' or '-')"
        )
    if candidate.startswith(".") or candidate.startswith("-"):
        raise IntelToolError(
            "invalid username (use 1-64 letters, digits, '.', '_' or '-', "
            "not starting with '.' or '-')"
        )
    return candidate


def normalize_evm_address(value: str) -> str:
    if not isinstance(value, str):
        raise IntelToolError("address must be a string")
    candidate = value.strip()
    if _EVM_ADDRESS_RE.fullmatch(candidate) is None:
        raise IntelToolError(
            "invalid EVM address: expected 0x followed by exactly 40 hexadecimal characters"
        )
    return candidate.lower()


def normalize_host(value: str, *, field: str = "host") -> tuple[str, str]:
    """Validate a public hostname or IP literal; return (normalized, kind)."""

    if not isinstance(value, str) or not value.strip():
        raise IntelToolError(f"{field} must be a non-empty domain name or public IP address")
    raw = value.strip()
    if "://" in raw or "/" in raw or any(ch.isspace() for ch in raw):
        raise IntelToolError(f"invalid {field}: expected a hostname or IP address")
    candidate = raw.rstrip(".").lower()
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return normalize_domain_name(candidate, field=field), "domain"
    if not is_public_ip(address):
        raise IntelToolError(f"{field} must be a public globally routable IP address")
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address), "ip"


def validate_public_url(
    value: str,
    *,
    field: str = "url",
    allowed_ports: Iterable[int] | None = None,
) -> tuple[str, str]:
    """Validate an http(s) URL without performing network I/O.

    Returns the trimmed URL and normalized hostname. Hostnames are checked for
    local/internal suffixes, literal private/reserved IPs are rejected, and the
    effective port must be in the allowed-port policy (default 80/443).
    """

    if not isinstance(value, str):
        raise IntelToolError(f"{field} must be a string")
    raw = value.strip()
    if not raw or len(raw) > MAX_URL_LENGTH:
        raise IntelToolError(f"{field} must be an http(s) URL (1-{MAX_URL_LENGTH} characters)")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise IntelToolError(f"{field} must not contain whitespace or control characters")
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise IntelToolError(f"invalid {field}: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise IntelToolError(f"invalid {field}: only http and https URLs are allowed")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise IntelToolError(f"{field} must not include userinfo credentials")
    if port == 0:
        raise IntelToolError(f"invalid {field}: port must be between 1 and 65535")
    try:
        validate_url_port(parsed.scheme, port, allowed_ports=allowed_ports, field=field)
    except ValueError as exc:
        raise IntelToolError(f"invalid {field}: {exc}") from exc
    hostname = parsed.hostname
    if not hostname:
        raise IntelToolError(f"invalid {field}: missing hostname")
    hostname = hostname.strip().rstrip(".").lower()
    if "%" in hostname:
        raise IntelToolError(f"invalid {field}: percent-encoded hostnames are blocked")
    if any(ord(ch) > 127 for ch in hostname):
        try:
            hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise IntelToolError(f"invalid {field}: invalid internationalized hostname") from exc
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_HOST_SUFFIXES):
        raise IntelToolError(f"blocked local/internal hostname in {field}: {hostname}")
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        if not is_public_ip(literal):
            raise IntelToolError(f"{field} must point to a public IP address")
        return raw, hostname
    normalized = normalize_domain_name(hostname, field=f"{field} host")
    return raw, normalized


def default_resolver(hostname: str, *, timeout: float = DNS_TIMEOUT) -> list[str]:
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
        raise IntelToolError(f"DNS resolution timed out for {hostname} after {timeout:g}s")
    if "error" in result:
        raise IntelToolError(f"DNS resolution failed for {hostname}: {result['error']}")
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
        raise IntelToolError(f"DNS resolution returned no addresses for {hostname}")
    return addresses


def resolve_public_addresses(
    hostname: str,
    *,
    resolver: Resolver | None = None,
    timeout: float = DNS_TIMEOUT,
) -> list[IPAddress]:
    """Resolve a hostname (or parse an IP literal) and require all results public."""

    candidate = hostname.strip().rstrip(".").lower()
    if not candidate:
        raise IntelToolError("hostname must not be empty")
    try:
        literal = ipaddress.ip_address(candidate)
    except ValueError:
        literal = None
    if literal is not None:
        if not is_public_ip(literal):
            raise IntelToolError(f"refusing non-public address: {literal}")
        if isinstance(literal, ipaddress.IPv6Address) and literal.ipv4_mapped is not None:
            literal = literal.ipv4_mapped
        return [literal]

    if candidate in BLOCKED_HOSTNAMES or candidate.endswith(BLOCKED_HOST_SUFFIXES):
        raise IntelToolError(f"blocked local/internal hostname: {candidate}")
    normalized = normalize_domain_name(candidate, field="host")
    resolve = resolver or (lambda host: default_resolver(host, timeout=min(timeout, DNS_TIMEOUT)))
    try:
        raw_addresses = resolve(normalized)
    except IntelToolError:
        raise
    except OSError as exc:
        raise IntelToolError(f"DNS resolution failed for {normalized}: {exc}") from exc
    except Exception as exc:
        raise IntelToolError(f"DNS resolution failed for {normalized}: {exc}") from exc
    if not raw_addresses:
        raise IntelToolError(f"DNS resolution returned no addresses for {normalized}")
    addresses: list[IPAddress] = []
    for raw in raw_addresses:
        text = str(raw).strip()
        if "%" in text:
            text = text.split("%", 1)[0]
        try:
            address = ipaddress.ip_address(text)
        except ValueError as exc:
            raise IntelToolError(
                f"resolver returned invalid IP address for {normalized}: {raw}"
            ) from exc
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if not is_public_ip(address):
            raise IntelToolError(
                f"host {normalized} resolves to non-public address {address}; refusing"
            )
        if address not in addresses:
            addresses.append(address)
    return addresses[:MAX_RESOLVED_ADDRESSES]


def validate_public_connection(
    host: str,
    port: int,
    *,
    resolver: Resolver | None = None,
    timeout: float = DNS_TIMEOUT,
    allowed_ports: Iterable[int] | None = None,
) -> list[IPAddress]:
    """Connect-time validation for pinned public HTTP transports."""

    try:
        validate_allowed_port(port, allowed_ports=allowed_ports, field="URL")
    except ValueError as exc:
        raise IntelToolError(str(exc)) from exc
    return resolve_public_addresses(host, resolver=resolver, timeout=timeout)


def public_connection_validator(
    *,
    resolver: Resolver | None = None,
    timeout: float = DNS_TIMEOUT,
    allowed_ports: Iterable[int] | None = None,
) -> Callable[[str, int], list[IPAddress]]:
    """Build a shape-compatible ``validate(host, port)`` pinned-transport callback."""

    def validate(host: str, port: int) -> list[IPAddress]:
        return validate_public_connection(
            host,
            port,
            resolver=resolver,
            timeout=timeout,
            allowed_ports=allowed_ports,
        )

    return validate
