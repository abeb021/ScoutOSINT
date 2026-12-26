"""Bounded public-URL HTTP helpers shared by passive OSINT tools.

Every request validates the URL scheme/hostname, rejects private/local literal
addresses, optionally resolves and validates DNS answers, follows a bounded
number of manually validated redirects, enforces a total deadline, and caps the
response body size. When no injected ``httpx.Client`` is provided the request
uses :class:`scout.security.pinned_http.PinnedHTTPTransport` so the validated
public address is the address actually connected to.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from ..dns_tools import USER_AGENT
from ..security.pinned_http import PinnedHTTPTransport
from ..security.url_safety import validate_allowed_port, validate_url_port
from .errors import OsintToolError

DEFAULT_TIMEOUT = 10.0
DNS_TIMEOUT = 4.0
CONNECT_TIMEOUT = 5.0
MAX_RESPONSE_BYTES = 2_000_000
MAX_REDIRECTS = 5
MAX_URL_LENGTH = 4096
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_BLOCKED_HOSTNAMES = {
    "localhost",
    "local",
    "internal",
    "ip6-localhost",
    "ip6-loopback",
    "localhost.localdomain",
}
_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home",
    ".lan",
    ".localdomain",
)
_DEFAULT_REQUEST_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5",
    "Accept-Language": "en-US,en;q=0.8",
}

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str], list[str]]


def collapse_text(value: str) -> str:
    """Collapse runs of whitespace and trim."""

    return re.sub(r"\s+", " ", value).strip()


def parse_ip(value: str) -> IPAddress | None:
    """Parse an IP literal, unwrapping IPv4-mapped IPv6 addresses."""

    candidate = value.strip()
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def is_public_ip(address: IPAddress) -> bool:
    """Return True only for globally routable public addresses."""

    candidate = address
    if isinstance(candidate, ipaddress.IPv6Address) and candidate.ipv4_mapped is not None:
        candidate = candidate.ipv4_mapped
    return bool(
        candidate.is_global
        and not candidate.is_private
        and not candidate.is_loopback
        and not candidate.is_link_local
        and not candidate.is_reserved
        and not candidate.is_multicast
        and not candidate.is_unspecified
    )


def normalize_hostname(hostname: str) -> str:
    """Normalize and validate a URL hostname for public web access."""

    candidate = hostname.strip().rstrip(".").lower()
    if not candidate:
        raise OsintToolError("URL is missing a hostname")
    if "%" in candidate:
        raise OsintToolError(f"blocked percent-encoded hostname: {hostname}")
    if any(ord(ch) > 127 for ch in candidate):
        try:
            candidate = candidate.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise OsintToolError(f"invalid internationalized hostname: {hostname}") from exc
    if candidate in _BLOCKED_HOSTNAMES or candidate.endswith(_BLOCKED_HOST_SUFFIXES):
        raise OsintToolError(f"blocked private/internal hostname: {hostname}")
    return candidate


def default_resolver(hostname: str, *, timeout: float = DNS_TIMEOUT) -> list[str]:
    """Resolve a hostname to addresses with a bounded wall-clock timeout."""

    result: dict[str, Any] = {}

    def resolve() -> None:
        try:
            result["infos"] = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except Exception as exc:  # pragma: no cover - value stored for caller
            result["error"] = exc

    worker = threading.Thread(target=resolve, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise OsintToolError(f"DNS resolution timed out for {hostname} after {timeout:g}s")
    if "error" in result:
        raise OsintToolError(f"DNS resolution failed for {hostname}: {result['error']}")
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
        raise OsintToolError(f"DNS resolution returned no addresses for {hostname}")
    return addresses


def resolve_public_addresses(
    hostname: str,
    *,
    resolver: Resolver | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[IPAddress]:
    """Resolve a hostname and require every answer to be a public address."""

    literal = parse_ip(hostname)
    if literal is not None:
        if not is_public_ip(literal):
            raise OsintToolError(
                f"host {hostname} resolves to a non-public address ({literal}); refusing request"
            )
        return [literal]
    normalized = normalize_hostname(hostname)
    resolve = resolver or (lambda host: default_resolver(host, timeout=min(timeout, DNS_TIMEOUT)))
    try:
        raw_addresses = resolve(normalized)
    except OsintToolError:
        raise
    except OSError as exc:
        raise OsintToolError(f"DNS resolution failed for {normalized}: {exc}") from exc
    except Exception as exc:
        raise OsintToolError(f"DNS resolution failed for {normalized}: {exc}") from exc
    if not raw_addresses:
        raise OsintToolError(f"DNS resolution returned no addresses for {normalized}")
    addresses: list[IPAddress] = []
    for raw in raw_addresses:
        address = parse_ip(str(raw))
        if address is None:
            raise OsintToolError(f"resolver returned invalid IP address for {normalized}: {raw!r}")
        if not is_public_ip(address):
            raise OsintToolError(
                f"host {normalized} resolves to a non-public address ({address}); refusing request"
            )
        addresses.append(address)
    return addresses


def validate_public_url(
    url: str,
    *,
    resolver: Resolver | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    validate_dns: bool = False,
    allowed_ports: Iterable[int] | None = None,
) -> str:
    """Validate a public http(s) URL and optionally resolve its hostname."""

    candidate = url.strip()
    if not candidate:
        raise OsintToolError("URL must not be empty")
    if len(candidate) > MAX_URL_LENGTH:
        raise OsintToolError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise OsintToolError("URL must not contain whitespace or control characters")
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError as exc:
        raise OsintToolError(f"invalid URL: {exc}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise OsintToolError(f"blocked URL scheme: {parsed.scheme or '(none)'}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise OsintToolError("URL must not include userinfo credentials")
    if port == 0:
        raise OsintToolError("URL port must be between 1 and 65535")
    try:
        validate_url_port(scheme, port, allowed_ports=allowed_ports, field="URL")
    except ValueError as exc:
        raise OsintToolError(str(exc)) from exc
    hostname = parsed.hostname
    if not hostname:
        raise OsintToolError("URL is missing a hostname")
    literal = parse_ip(hostname)
    if literal is not None:
        if not is_public_ip(literal):
            raise OsintToolError(
                f"host {hostname} resolves to a non-public address ({literal}); refusing request"
            )
        return candidate
    normalized = normalize_hostname(hostname)
    if validate_dns:
        resolve_public_addresses(normalized, resolver=resolver, timeout=timeout)
    return candidate


def validate_public_connection(
    host: str,
    port: int,
    *,
    resolver: Resolver | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    allowed_ports: Iterable[int] | None = None,
) -> list[IPAddress]:
    """Connect-time validation for pinned public HTTP transports."""

    try:
        validate_allowed_port(port, allowed_ports=allowed_ports, field="URL")
    except ValueError as exc:
        raise OsintToolError(str(exc)) from exc
    return resolve_public_addresses(host, resolver=resolver, timeout=timeout)


def _request_timeout(deadline: float, url: str, timeout: float) -> httpx.Timeout:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise OsintToolError(f"request timed out after {timeout:g}s for {url}")
    return httpx.Timeout(
        remaining,
        connect=min(remaining, CONNECT_TIMEOUT),
        read=remaining,
        write=remaining,
        pool=remaining,
    )


def fetch_public_url(
    url: str,
    *,
    client: httpx.Client | None = None,
    resolver: Resolver | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
    headers: dict[str, str] | None = None,
    strict_max_bytes: bool = True,
    allowed_ports: Iterable[int] | None = None,
) -> dict[str, Any]:
    """Fetch a public http(s) URL with redirect, DNS, deadline, and size bounds."""

    if timeout <= 0:
        raise OsintToolError("timeout must be positive")
    if max_bytes <= 0:
        raise OsintToolError("max_bytes must be positive")
    if max_redirects < 0:
        raise OsintToolError("max_redirects must not be negative")
    validate_dns = client is None or resolver is not None
    requested = url.strip()
    current_url = validate_public_url(
        requested,
        resolver=resolver,
        timeout=timeout,
        validate_dns=validate_dns,
        allowed_ports=allowed_ports,
    )
    request_headers = dict(_DEFAULT_REQUEST_HEADERS)
    if headers:
        request_headers.update(headers)
    deadline = time.monotonic() + timeout
    redirects: list[dict[str, Any]] = []
    owned: httpx.Client | None = None

    def validator(host: str, port: int) -> list[IPAddress]:
        return validate_public_connection(
            host,
            port,
            resolver=resolver,
            timeout=timeout,
            allowed_ports=allowed_ports,
        )

    if client is None:
        owned = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            transport=PinnedHTTPTransport(validator),
            headers={"User-Agent": USER_AGENT},
        )
    http = client if client is not None else owned
    assert http is not None
    try:
        while True:
            req_timeout = _request_timeout(deadline, current_url, timeout)
            try:
                with http.stream(
                    "GET",
                    current_url,
                    headers=request_headers,
                    follow_redirects=False,
                    timeout=req_timeout,
                ) as response:
                    status = response.status_code
                    response_headers = {
                        key.lower(): value for key, value in response.headers.items()
                    }
                    if status in _REDIRECT_STATUSES:
                        location = response_headers.get("location", "").strip()
                        if not location:
                            raise OsintToolError(
                                f"redirect response {status} missing Location header"
                            )
                        if len(redirects) >= max_redirects:
                            raise OsintToolError(f"too many redirects (maximum {max_redirects})")
                        next_url = urljoin(current_url, location)
                        next_url = validate_public_url(
                            next_url,
                            resolver=resolver,
                            timeout=timeout,
                            validate_dns=validate_dns,
                            allowed_ports=allowed_ports,
                        )
                        redirects.append(
                            {
                                "url": current_url,
                                "status_code": status,
                                "location": next_url,
                            }
                        )
                        current_url = next_url
                        continue
                    chunks: list[bytes] = []
                    total = 0
                    truncated = False
                    for chunk in response.iter_bytes():
                        if not chunk:
                            continue
                        if total + len(chunk) > max_bytes:
                            if strict_max_bytes:
                                raise OsintToolError(f"response exceeded {max_bytes} byte limit")
                            remaining_bytes = max(max_bytes - total, 0)
                            if remaining_bytes:
                                chunks.append(chunk[:remaining_bytes])
                                total += remaining_bytes
                            truncated = True
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    return {
                        "url": requested,
                        "final_url": current_url,
                        "status_code": status,
                        "headers": response_headers,
                        "body": b"".join(chunks),
                        "redirects": redirects,
                        "truncated": truncated,
                        "byte_length": total,
                    }
            except OsintToolError:
                raise
            except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
                raise OsintToolError(f"request failed for {current_url}: {exc}") from exc
    finally:
        if owned is not None:
            owned.close()
