"""Bounded public-web page fetcher with SSRF-oriented address validation."""

from __future__ import annotations

import codecs
import ipaddress
import math
import os
import re
import socket
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from copy import deepcopy
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any, Literal, Self
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from ..security.pinned_http import PinnedHTTPTransport


class WebToolError(Exception):
    """Raised when a public-web fetch cannot be performed safely or successfully."""

    def __init__(
        self,
        message: str,
        *,
        provider_errors: list[dict[str, str]] | None = None,
    ) -> None:
        super().__init__(message)
        self.provider_errors: list[dict[str, str]] = provider_errors or []


USER_AGENT = "ScoutOSINT/0.2 (+local-research-harness)"
LANE_DIRECT: Literal["direct"] = "direct"
LANE_CRAWL: Literal["crawl"] = "crawl"
FetchLane = Literal["direct", "crawl"]
DEFAULT_MIN_INTERVAL_SECONDS = 0.2
DEFAULT_CACHE_TTL_SECONDS = 60.0
DEFAULT_CACHE_MAX_ENTRIES = 128
DEFAULT_ROBOTS_MAX_ENTRIES = 64
MAX_ROBOTS_BYTES = 100_000
ROBOTS_TIMEOUT = 3.0
MAX_ROBOTS_REDIRECTS = 3
MAX_REDIRECTS = 5
MAX_TEXT_CHARS = 25_000
MAX_LINKS = 60
DEFAULT_TIMEOUT = 10.0
DNS_TIMEOUT = 4.0
CONNECT_TIMEOUT = 5.0
DEFAULT_MAX_BYTES = 2_000_000
MAX_SCRIPT_BYTES = 400_000
MAX_SPA_SCRIPTS = 2
MAX_URL_LENGTH = 4096
DEFAULT_ALLOWED_PORTS: frozenset[int] = frozenset({80, 443})
_BLOCKED_HOSTNAMES = {"localhost", "local", "internal", "ip6-localhost", "ip6-loopback"}
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home", ".lan", ".localdomain")

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_SKIP_TEXT_TAGS = {"script", "style", "noscript", "template", "svg"}
_BLOCK_TAGS = {
    "address",
    "article",
    "aside",
    "blockquote",
    "br",
    "dd",
    "div",
    "dl",
    "dt",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "td",
    "th",
    "tr",
    "ul",
}
_REQUEST_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5",
    "Accept-Language": "en-US,en;q=0.8",
}

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
RobotsFetcher = Callable[[str], str | bytes | None]


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if not math.isfinite(value) or value < 0:
        return default
    return value


def _robots_pattern_matches(pattern: str, path: str) -> bool:
    if not pattern:
        return False
    anchored_end = pattern.endswith("$")
    body = pattern[:-1] if anchored_end else pattern
    parts: list[str] = []
    for piece in re.split(r"(\*)", body):
        if piece == "*":
            parts.append(".*")
        elif piece:
            parts.append(re.escape(piece))
    regex = "^" + "".join(parts) + ("$" if anchored_end else "")
    return re.match(regex, path) is not None


class _RobotsPolicy:
    def __init__(self, rules: list[tuple[bool, str]]) -> None:
        self._rules = rules

    @classmethod
    def allow_all(cls) -> _RobotsPolicy:
        return cls([])

    def allows(self, path: str) -> bool:
        if not self._rules:
            return True
        best_length = -1
        best_allow = True
        for allow, pattern in self._rules:
            if not pattern or not _robots_pattern_matches(pattern, path):
                continue
            length = len(pattern)
            if length > best_length or (length == best_length and allow and not best_allow):
                best_length = length
                best_allow = allow
        return True if best_length < 0 else best_allow


def _parse_robots_txt(text: str, *, user_agent: str = USER_AGENT) -> _RobotsPolicy:
    groups: list[tuple[list[str], list[tuple[bool, str]]]] = []
    current_agents: list[str] = []
    current_rules: list[tuple[bool, str]] = []
    saw_rule = False

    def flush() -> None:
        nonlocal current_agents, current_rules, saw_rule
        if current_agents:
            groups.append((current_agents, current_rules))
        current_agents = []
        current_rules = []
        saw_rule = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, value = line.split(":", 1)
        field_name = field.strip().lower()
        field_value = value.strip()
        if field_name == "user-agent":
            if not field_value:
                continue
            if current_agents and saw_rule:
                flush()
            current_agents.append(field_value.lower())
        elif field_name in {"allow", "disallow"}:
            if not current_agents:
                continue
            saw_rule = True
            if not field_value:
                continue
            current_rules.append((field_name == "allow", field_value))
    flush()

    token = user_agent.split("/", 1)[0].strip().lower()
    full_user_agent = user_agent.lower()
    specific: list[tuple[int, list[tuple[bool, str]]]] = []
    wildcard_rules: list[tuple[bool, str]] = []
    for agents, rules in groups:
        matched_length: int | None = None
        for agent in agents:
            if agent == "*":
                wildcard_rules.extend(rules)
                continue
            if agent == token or agent in full_user_agent:
                matched_length = max(matched_length or 0, len(agent))
        if matched_length is not None:
            specific.append((matched_length, rules))
    if specific:
        best_match = max(length for length, _ in specific)
        selected: list[tuple[bool, str]] = []
        for length, rules in specific:
            if length == best_match:
                selected.extend(rules)
        return _RobotsPolicy(selected)
    return _RobotsPolicy(wildcard_rules)


class _HostRateLimiter:
    def __init__(self, min_interval: float) -> None:
        self.min_interval = min_interval
        self._lock = threading.Lock()
        self._next_allowed: dict[str, float] = {}

    def wait(self, url: str, *, deadline: float, timeout: float) -> None:
        if self.min_interval <= 0:
            return
        host_key = urlsplit(url).netloc.lower()
        with self._lock:
            now = time.monotonic()
            next_at = self._next_allowed.get(host_key, 0.0)
            if next_at <= now:
                self._next_allowed[host_key] = now + self.min_interval
                return
            delay = next_at - now
            if now + delay >= deadline:
                raise WebToolError(f"fetch timed out after {timeout:g}s for {url}")
            self._next_allowed[host_key] = next_at + self.min_interval
        if delay > 0:
            time.sleep(delay)


def _normalize_cache_url(url: str) -> str:
    candidate = url.strip()
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return candidate
    if not parsed.scheme or not parsed.netloc:
        return candidate
    return urlunsplit(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            parsed.path,
            parsed.query,
            parsed.fragment,
        )
    )


def _collapse(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def _parse_ip(value: str) -> IPAddress | None:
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


def _is_blocked_ip(address: IPAddress) -> bool:
    return bool(
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
        or not address.is_global
    )


def _default_resolver(hostname: str, *, timeout: float = DNS_TIMEOUT) -> list[str]:
    result: dict[str, Any] = {}

    def resolve() -> None:
        try:
            result["infos"] = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except Exception as exc:
            result["error"] = exc

    worker = threading.Thread(target=resolve, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise WebToolError(f"DNS resolution timed out for {hostname} after {timeout:g}s")
    if "error" in result:
        error = result["error"]
        if isinstance(error, OSError):
            raise WebToolError(f"DNS resolution failed for {hostname}: {error}") from error
        raise WebToolError(f"DNS resolution failed for {hostname}: {error}")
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
    return addresses


def _decode_js_literal(raw: str) -> str:
    value = raw.replace("\\n", " ").replace("\\t", " ").replace("\\r", " ")
    value = value.replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\")
    return re.sub(r"\s+", " ", value).strip()


def _extract_script_hints(script: str) -> tuple[list[str], list[str]]:
    """Extract public URLs and readable string literals from a JS bundle."""
    urls: list[str] = []
    seen_urls: set[str] = set()
    boilerplate = re.compile(
        r"(w3\.org|reactjs\.org|react\.dev|reactjs|github\.com/facebook|"
        r"mozilla\.org|schema\.org|json-schema\.org|unpkg\.com|npmjs\.com)",
        re.IGNORECASE,
    )
    for match in re.finditer(r"https?://[^\s\"'`<>)\\]+", script):
        candidate = match.group(0).rstrip(".,;:!?)]}\"'`")
        if not candidate or boilerplate.search(candidate):
            continue
        if "${" in candidate or "{" in candidate or "}" in candidate:
            continue
        if candidate not in seen_urls:
            seen_urls.add(candidate)
            urls.append(candidate)

    strings: list[str] = []
    seen_strings: set[str] = set()
    bad = re.compile(
        r"(function|return|var |let |const |==|=>|document|window|react|module|exports|"
        r"prototype|stylesheet|http-equiv|keydown|keyup|focusout|selection|"
        r"dangerously|innerHTML|forceFrameRate|use strict|\{\}|\(\)|\[object|"
        r"@media|xmlns|w3\.org|css|style|class|agent|querySelector|addEventListener)",
        re.IGNORECASE,
    )
    string_re = re.compile(
        r'"((?:[^"\\]|\\.){2,200})"|\'((?:[^\'\\]|\\.){2,200})\'|`((?:[^`\\]|\\.){2,200})`'
    )
    for match in string_re.finditer(script):
        raw = next((group for group in match.groups() if group is not None), "")
        if not raw:
            continue
        text = _decode_js_literal(raw)
        if not (2 <= len(text) <= 100) or text in seen_strings:
            continue
        if not text[0].isalpha():
            continue
        if bad.search(text) or not re.search(r"[A-Za-z\u0400-\u04ff]{2}", text):
            continue
        if re.search(r"[{}();=<>|\\:]", text):
            continue
        if not re.search(r"\s", text):
            continue
        tokens = text.split()
        if len(tokens) < 2:
            continue
        if any("-" in token or "_" in token for token in tokens):
            continue
        alpha = sum(ch.isalpha() or ch.isspace() for ch in text)
        if alpha / len(text) < 0.6:
            continue
        seen_strings.add(text)
        strings.append(text)
        if len(strings) >= 40:
            break
    return urls, strings


def _decode_body(body: bytes, content_type: str, charset_encoding: str | None) -> str:
    encoding = charset_encoding
    if not encoding:
        match = re.search(r"charset\s*=\s*[\"']?([A-Za-z0-9._-]+)", content_type, re.I)
        if match:
            encoding = match.group(1)
    if not encoding:
        encoding = "utf-8"
    try:
        codecs.lookup(encoding)
    except LookupError:
        encoding = "utf-8"
    text = body.decode(encoding, errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


class _DocumentParser(HTMLParser):
    """Extract title, meta description, visible text, and absolute links."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._title_parts: list[str] = []
        self._description = ""
        self._og_description = ""
        self._text_parts: list[str] = []
        self._links: list[str] = []
        self._script_srcs: list[str] = []
        self._seen_links: set[str] = set()
        self._in_head = False
        self._in_title = False
        self._skip_depth = 0
        self.links_truncated = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {name.lower(): (value or "") for name, value in attrs}
        if tag == "head":
            self._in_head = True
            return
        if tag == "body":
            self._in_head = False
        if tag == "title":
            self._in_title = True
            return
        if tag == "script":
            src = attr_map.get("src", "").strip()
            if src:
                absolute = urljoin(self.base_url, src)
                try:
                    parsed = urlsplit(absolute)
                except ValueError:
                    parsed = None
                if (
                    parsed is not None
                    and parsed.scheme.lower() in {"http", "https"}
                    and parsed.netloc.lower() == urlsplit(self.base_url).netloc.lower()
                    and absolute not in self._script_srcs
                    and len(self._script_srcs) < MAX_SPA_SCRIPTS
                ):
                    self._script_srcs.append(absolute)
        if tag in _SKIP_TEXT_TAGS:
            self._skip_depth += 1
            return
        if tag == "meta":
            name = attr_map.get("name", "").strip().lower()
            prop = attr_map.get("property", "").strip().lower()
            content = attr_map.get("content", "")
            if name == "description" and not self._description:
                self._description = _collapse(content)
            elif prop == "og:description" and not self._og_description:
                self._og_description = _collapse(content)
            return
        if tag == "a":
            self._record_link(attr_map.get("href", ""))
        if not self._in_head and self._skip_depth == 0 and tag in _BLOCK_TAGS:
            self._text_parts.append(" ")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {name.lower(): (value or "") for name, value in attrs}
        if tag == "meta":
            name = attr_map.get("name", "").strip().lower()
            prop = attr_map.get("property", "").strip().lower()
            content = attr_map.get("content", "")
            if name == "description" and not self._description:
                self._description = _collapse(content)
            elif prop == "og:description" and not self._og_description:
                self._og_description = _collapse(content)
        elif tag == "a":
            self._record_link(attr_map.get("href", ""))
        if not self._in_head and self._skip_depth == 0 and tag in _BLOCK_TAGS:
            self._text_parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "head":
            self._in_head = False
            return
        if tag == "title":
            self._in_title = False
            return
        if tag in _SKIP_TEXT_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if not self._in_head and self._skip_depth == 0 and tag in _BLOCK_TAGS:
            self._text_parts.append(" ")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
            return
        if not self._in_head and self._skip_depth == 0:
            self._text_parts.append(data)

    def _record_link(self, href: str) -> None:
        raw = href.strip()
        if not raw or raw.startswith("#"):
            return
        absolute = urljoin(self.base_url, raw)
        try:
            parsed = urlsplit(absolute)
        except ValueError:
            return
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return
        if absolute in self._seen_links:
            return
        if len(self._links) >= MAX_LINKS:
            self.links_truncated = True
            return
        self._seen_links.add(absolute)
        self._links.append(absolute)

    @property
    def title(self) -> str:
        return _collapse("".join(self._title_parts))

    @property
    def description(self) -> str:
        return self._description or self._og_description

    @property
    def text(self) -> str:
        return _collapse(" ".join(self._text_parts))

    @property
    def links(self) -> list[str]:
        return list(self._links)

    @property
    def script_srcs(self) -> list[str]:
        return list(self._script_srcs)


class WebFetcher:
    """Fetch public http(s) pages with manual redirect validation and size limits."""

    def __init__(
        self,
        client: httpx.Client | None = None,
        resolver: Callable[[str], list[str]] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_bytes: int = DEFAULT_MAX_BYTES,
        *,
        min_interval: float | None = None,
        cache_ttl: float | None = None,
        cache_max_entries: int = DEFAULT_CACHE_MAX_ENTRIES,
        respect_robots: bool = True,
        robots_fetcher: RobotsFetcher | None = None,
        allowed_ports: Iterable[int] | None = None,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if cache_max_entries <= 0:
            raise ValueError("cache_max_entries must be positive")
        if allowed_ports is None:
            resolved_ports = set(DEFAULT_ALLOWED_PORTS)
        else:
            resolved_ports = set()
            for port in allowed_ports:
                if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                    raise ValueError("allowed_ports must contain integers between 1 and 65535")
                resolved_ports.add(port)
            if not resolved_ports:
                raise ValueError("allowed_ports must not be empty")
        self.allowed_ports = frozenset(resolved_ports)
        resolved_min_interval = (
            _env_float("SCOUT_FETCH_MIN_INTERVAL_SECONDS", DEFAULT_MIN_INTERVAL_SECONDS)
            if min_interval is None
            else float(min_interval)
        )
        if not math.isfinite(resolved_min_interval) or resolved_min_interval < 0:
            raise ValueError("min_interval must be a finite non-negative number")
        resolved_cache_ttl = (
            _env_float("SCOUT_FETCH_CACHE_TTL_SECONDS", DEFAULT_CACHE_TTL_SECONDS)
            if cache_ttl is None
            else float(cache_ttl)
        )
        if not math.isfinite(resolved_cache_ttl) or resolved_cache_ttl < 0:
            raise ValueError("cache_ttl must be a finite non-negative number")
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.min_interval = resolved_min_interval
        self.cache_ttl = resolved_cache_ttl
        self.respect_robots = respect_robots
        self._robots_fetcher = robots_fetcher
        self._client = client
        self._resolver = resolver or (
            lambda host: _default_resolver(host, timeout=min(timeout, DNS_TIMEOUT))
        )
        self._rate_limiter = _HostRateLimiter(resolved_min_interval)
        self._cache_lock = threading.Lock()
        self._cache_max_entries = cache_max_entries
        self._cache: OrderedDict[tuple[str, str], tuple[float, dict[str, Any]]] = OrderedDict()
        self._robots_lock = threading.Lock()
        self._robots_cache: OrderedDict[tuple[str, str], _RobotsPolicy] = OrderedDict()
        self._robots_inflight: dict[tuple[str, str], threading.Event] = {}
        self._owned_client: httpx.Client | None = None
        if client is None:
            self._owned_client = httpx.Client(
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
                transport=PinnedHTTPTransport(self._validate_connection_target),
                headers={"User-Agent": USER_AGENT},
            )

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def clear_cache(self) -> None:
        with self._cache_lock:
            self._cache.clear()

    def close(self) -> None:
        self.clear_cache()
        with self._robots_lock:
            self._robots_cache.clear()
            self._robots_inflight.clear()
        if self._owned_client is not None:
            self._owned_client.close()
            self._owned_client = None
            self._client = None

    def _cache_get(self, lane: str, url: str) -> dict[str, Any] | None:
        if self.cache_ttl <= 0:
            return None
        key = (lane, _normalize_cache_url(url))
        with self._cache_lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            expires_at, result = entry
            if time.monotonic() >= expires_at:
                del self._cache[key]
                return None
            self._cache.move_to_end(key)
            return deepcopy(result)

    def _cache_put(self, lane: str, url: str, result: dict[str, Any]) -> None:
        if self.cache_ttl <= 0:
            return
        key = (lane, _normalize_cache_url(url))
        expires_at = time.monotonic() + self.cache_ttl
        with self._cache_lock:
            self._cache[key] = (expires_at, deepcopy(result))
            self._cache.move_to_end(key)
            while len(self._cache) > self._cache_max_entries:
                self._cache.popitem(last=False)

    def _get_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        if self._owned_client is None:
            self._owned_client = httpx.Client(
                timeout=self.timeout,
                follow_redirects=False,
                trust_env=False,
                transport=PinnedHTTPTransport(self._validate_connection_target),
                headers={"User-Agent": USER_AGENT},
            )
        return self._owned_client

    def _resolve_addresses(self, hostname: str) -> list[IPAddress]:
        literal = _parse_ip(hostname)
        if literal is not None:
            return [literal]
        try:
            raw_addresses = self._resolver(hostname)
        except WebToolError:
            raise
        except OSError as exc:
            raise WebToolError(f"DNS resolution failed for {hostname}: {exc}") from exc
        except Exception as exc:
            raise WebToolError(f"DNS resolution failed for {hostname}: {exc}") from exc
        if not raw_addresses:
            raise WebToolError(f"DNS resolution returned no addresses for {hostname}")
        addresses: list[IPAddress] = []
        for raw in raw_addresses:
            address = _parse_ip(raw)
            if address is None:
                raise WebToolError(f"resolver returned invalid IP address for {hostname}: {raw}")
            addresses.append(address)
        return addresses

    @staticmethod
    def _normalize_hostname(hostname: str) -> str:
        candidate = hostname.strip().rstrip(".").lower()
        if not candidate:
            raise WebToolError("URL is missing a hostname")
        if "%" in candidate:
            raise WebToolError(f"blocked percent-encoded hostname: {hostname}")
        if any(ord(ch) > 127 for ch in candidate):
            try:
                candidate = candidate.encode("idna").decode("ascii").lower().rstrip(".")
            except UnicodeError as exc:
                raise WebToolError(f"invalid internationalized hostname: {hostname}") from exc
        if candidate in _BLOCKED_HOSTNAMES or candidate.endswith(_BLOCKED_HOST_SUFFIXES):
            raise WebToolError(f"blocked private/internal hostname: {hostname}")
        return candidate

    def _resolve_validated_host(self, hostname: str) -> list[IPAddress]:
        normalized_host = self._normalize_hostname(hostname)
        addresses = self._resolve_addresses(normalized_host)
        for address in addresses:
            if _is_blocked_ip(address):
                raise WebToolError(f"blocked non-public address for {hostname}: {address}")
        return addresses

    def _validate_connection_target(self, host: str, port: int) -> list[IPAddress]:
        if port not in self.allowed_ports:
            allowed = ", ".join(str(item) for item in sorted(self.allowed_ports))
            raise WebToolError(f"blocked URL port: {port} (allowed ports: {allowed})")
        return self._resolve_validated_host(host)

    def _validate_url(self, url: str) -> str:
        candidate = url.strip()
        if not candidate:
            raise WebToolError("URL must not be empty")
        if len(candidate) > MAX_URL_LENGTH:
            raise WebToolError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters")
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
            raise WebToolError("URL must not contain whitespace or control characters")
        try:
            parsed = urlsplit(candidate)
            # Accessing .port validates malformed/out-of-range ports.
            port = parsed.port
        except ValueError as exc:
            raise WebToolError(f"invalid URL: {exc}") from exc
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise WebToolError(f"blocked URL scheme: {parsed.scheme or '(none)'}")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise WebToolError("URL must not include userinfo credentials")
        if port == 0:
            raise WebToolError("URL port must be between 1 and 65535")
        if port is not None and port not in self.allowed_ports:
            allowed = ", ".join(str(item) for item in sorted(self.allowed_ports))
            raise WebToolError(f"blocked URL port: {port} (allowed ports: {allowed})")
        hostname = parsed.hostname
        if not hostname:
            raise WebToolError("URL is missing a hostname")
        normalized_host = self._normalize_hostname(hostname)
        self._resolve_validated_host(normalized_host)
        return candidate

    def _read_limited(
        self,
        chunks: Iterable[bytes],
        *,
        max_bytes: int | None = None,
        deadline: float | None = None,
        url: str = "",
    ) -> tuple[bytes, bool]:
        limit = self.max_bytes if max_bytes is None else max_bytes
        data = bytearray()
        truncated = False
        for chunk in chunks:
            if deadline is not None and time.monotonic() >= deadline:
                raise WebToolError(f"fetch timed out after {self.timeout:g}s for {url}")
            if not chunk:
                continue
            if len(data) + len(chunk) > limit:
                remaining = max(limit - len(data), 0)
                data.extend(chunk[:remaining])
                truncated = True
                break
            data.extend(chunk)
        return bytes(data), truncated

    def _request_timeout(self, deadline: float, url: str) -> httpx.Timeout:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WebToolError(f"fetch timed out after {self.timeout:g}s for {url}")
        return httpx.Timeout(
            remaining,
            connect=min(remaining, CONNECT_TIMEOUT),
            read=remaining,
            write=remaining,
            pool=remaining,
        )

    def _load_robots_policy(
        self,
        scheme: str,
        netloc: str,
        client: httpx.Client,
        deadline: float,
    ) -> _RobotsPolicy:
        robots_url = f"{scheme}://{netloc}/robots.txt"
        if self._robots_fetcher is not None:
            try:
                raw = self._robots_fetcher(robots_url)
            except Exception:
                return _RobotsPolicy.allow_all()
            if raw is None:
                return _RobotsPolicy.allow_all()
            if isinstance(raw, bytes):
                text = raw.decode("utf-8", errors="replace")
            else:
                text = str(raw)
            return _parse_robots_txt(text)

        robots_budget = min(self.timeout, ROBOTS_TIMEOUT)
        robot_deadline = min(deadline, time.monotonic() + robots_budget)
        try:
            current_url = self._validate_url(robots_url)
            redirects = 0
            while True:
                self._rate_limiter.wait(
                    current_url,
                    deadline=robot_deadline,
                    timeout=robots_budget,
                )
                timeout = self._request_timeout(robot_deadline, current_url)
                with client.stream(
                    "GET",
                    current_url,
                    headers=_REQUEST_HEADERS,
                    follow_redirects=False,
                    timeout=timeout,
                ) as response:
                    status_code = response.status_code
                    if status_code in _REDIRECT_STATUSES:
                        location = response.headers.get("location")
                        if not location or redirects >= MAX_ROBOTS_REDIRECTS:
                            return _RobotsPolicy.allow_all()
                        current_url = self._validate_url(urljoin(current_url, location))
                        redirects += 1
                        continue
                    if status_code != 200:
                        return _RobotsPolicy.allow_all()
                    payload, _ = self._read_limited(
                        response.iter_bytes(),
                        max_bytes=min(self.max_bytes, MAX_ROBOTS_BYTES),
                        deadline=robot_deadline,
                        url=current_url,
                    )
                    charset = response.charset_encoding
                    content_type = response.headers.get("content-type", "")
                    return _parse_robots_txt(_decode_body(payload, content_type, charset))
        except (WebToolError, httpx.HTTPError, httpx.InvalidURL, OSError):
            return _RobotsPolicy.allow_all()

    def _get_robots_policy(
        self,
        scheme: str,
        netloc: str,
        client: httpx.Client,
        deadline: float,
    ) -> _RobotsPolicy:
        key = (scheme, netloc)
        with self._robots_lock:
            cached = self._robots_cache.get(key)
            if cached is not None:
                self._robots_cache.move_to_end(key)
                return cached
            inflight = self._robots_inflight.get(key)
            if inflight is None:
                event = threading.Event()
                self._robots_inflight[key] = event
                owner = True
            else:
                event = inflight
                owner = False
        if not owner:
            event.wait(timeout=max(ROBOTS_TIMEOUT, 0.1) + 1.0)
            with self._robots_lock:
                cached = self._robots_cache.get(key)
                if cached is not None:
                    self._robots_cache.move_to_end(key)
                    return cached
            return _RobotsPolicy.allow_all()

        policy = _RobotsPolicy.allow_all()
        try:
            policy = self._load_robots_policy(scheme, netloc, client, deadline)
        except Exception:
            policy = _RobotsPolicy.allow_all()
        finally:
            with self._robots_lock:
                self._robots_cache[key] = policy
                self._robots_cache.move_to_end(key)
                while len(self._robots_cache) > DEFAULT_ROBOTS_MAX_ENTRIES:
                    self._robots_cache.popitem(last=False)
                self._robots_inflight.pop(key, None)
                event.set()
        return policy

    def _ensure_robots_allows(
        self,
        url: str,
        client: httpx.Client,
        deadline: float,
    ) -> None:
        if not self.respect_robots:
            return
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        policy = self._get_robots_policy(scheme, netloc, client, deadline)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        if not policy.allows(path):
            raise WebToolError(f"blocked by robots.txt: {url}")

    def _prepare_request(
        self,
        url: str,
        *,
        lane: FetchLane,
        client: httpx.Client,
        deadline: float,
    ) -> None:
        if lane == LANE_CRAWL:
            self._ensure_robots_allows(url, client, deadline)
        self._rate_limiter.wait(url, deadline=deadline, timeout=self.timeout)

    def _fetch_script(
        self,
        url: str,
        client: httpx.Client,
        deadline: float,
        *,
        lane: FetchLane,
    ) -> str:
        script_url = self._validate_url(url)
        self._prepare_request(script_url, lane=lane, client=client, deadline=deadline)
        timeout = self._request_timeout(deadline, script_url)
        try:
            with client.stream(
                "GET",
                script_url,
                headers=_REQUEST_HEADERS,
                follow_redirects=False,
                timeout=timeout,
            ) as response:
                if response.status_code != 200:
                    raise WebToolError(f"HTTP error {response.status_code} fetching {script_url}")
                payload, _ = self._read_limited(
                    response.iter_bytes(),
                    max_bytes=min(self.max_bytes, MAX_SCRIPT_BYTES),
                    deadline=deadline,
                    url=script_url,
                )
                charset = response.charset_encoding
                content_type = response.headers.get("content-type", "")
                return _decode_body(payload, content_type, charset)
        except WebToolError:
            raise
        except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
            raise WebToolError(f"fetch failed for {script_url}: {exc}") from exc

    def fetch(self, url: str, *, lane: FetchLane = LANE_DIRECT) -> dict[str, Any]:
        if lane not in {LANE_DIRECT, LANE_CRAWL}:
            raise ValueError(f"unsupported fetch lane: {lane}")
        cached = self._cache_get(lane, url)
        if cached is not None:
            return cached
        deadline = time.monotonic() + self.timeout
        current_url = self._validate_url(url)
        requested_url = url.strip()
        client = self._get_client()
        redirects = 0
        status_code = 0
        content_type = ""
        charset_encoding: str | None = None
        body = b""
        byte_truncated = False

        while True:
            self._prepare_request(current_url, lane=lane, client=client, deadline=deadline)
            try:
                timeout = self._request_timeout(deadline, current_url)
                with client.stream(
                    "GET",
                    current_url,
                    headers=_REQUEST_HEADERS,
                    follow_redirects=False,
                    timeout=timeout,
                ) as response:
                    status_code = response.status_code
                    if status_code in _REDIRECT_STATUSES:
                        location = response.headers.get("location")
                        if not location:
                            raise WebToolError(
                                f"redirect response {status_code} missing Location header"
                            )
                        if redirects >= MAX_REDIRECTS:
                            raise WebToolError(f"too many redirects (maximum {MAX_REDIRECTS})")
                        next_url = urljoin(current_url, location)
                        current_url = self._validate_url(next_url)
                        redirects += 1
                        continue
                    if status_code >= 400:
                        raise WebToolError(f"HTTP error {status_code} fetching {current_url}")
                    if status_code < 200 or status_code >= 300:
                        raise WebToolError(
                            f"unexpected HTTP status {status_code} fetching {current_url}"
                        )
                    content_type = response.headers.get("content-type", "")
                    charset_encoding = response.charset_encoding
                    body, byte_truncated = self._read_limited(
                        response.iter_bytes(),
                        deadline=deadline,
                        url=current_url,
                    )
                    break
            except WebToolError:
                raise
            except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
                raise WebToolError(f"fetch failed for {current_url}: {exc}") from exc

        decoded = _decode_body(body, content_type, charset_encoding)
        parser = _DocumentParser(current_url)
        try:
            parser.feed(decoded)
            parser.close()
        except Exception as exc:  # pragma: no cover - HTMLParser is very permissive
            raise WebToolError(f"failed to parse HTML from {current_url}: {exc}") from exc

        text = parser.text
        links = parser.links
        script_sources: list[str] = []
        script_strings: list[str] = []
        script_urls: list[str] = []
        if not text and parser.script_srcs:
            for script_url in parser.script_srcs:
                try:
                    script = self._fetch_script(script_url, client, deadline, lane=lane)
                except WebToolError:
                    continue
                script_sources.append(script_url)
                urls, strings = _extract_script_hints(script)
                script_urls.extend(urls)
                script_strings.extend(strings)
                if len(script_strings) >= 60:
                    break
            for item in script_urls:
                if item not in links and len(links) < MAX_LINKS:
                    links.append(item)
        if not text:
            fallback_parts = [part for part in [parser.title, parser.description] if part]
            if script_strings:
                fallback_parts.extend(script_strings[:40])
            text = _collapse("; ".join(fallback_parts))
        text_truncated = False
        if len(text) > MAX_TEXT_CHARS:
            text = text[:MAX_TEXT_CHARS].rstrip()
            text_truncated = True

        result: dict[str, Any] = {
            "url": requested_url,
            "final_url": current_url,
            "status_code": status_code,
            "content_type": content_type,
            "title": parser.title,
            "description": parser.description,
            "text": text,
            "links": links,
            "fetched_at": datetime.now(UTC).isoformat(),
            "truncated": bool(byte_truncated or text_truncated or parser.links_truncated),
            "byte_length": len(body),
        }
        if script_sources:
            result["script_sources"] = script_sources
            result["extracted_from_scripts"] = True
        elif not parser.text and parser.script_srcs:
            result["notes"] = "No static page text; JavaScript bundles could not be read."
        self._cache_put(lane, requested_url, result)
        return result
