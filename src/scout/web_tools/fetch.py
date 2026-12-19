"""Bounded public-web page fetcher with SSRF-oriented address validation."""

from __future__ import annotations

import codecs
import ipaddress
import re
import socket
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any, Self
from urllib.parse import urljoin, urlsplit

import httpx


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
MAX_REDIRECTS = 5
MAX_TEXT_CHARS = 25_000
MAX_LINKS = 60
DEFAULT_TIMEOUT = 15.0
DEFAULT_MAX_BYTES = 2_000_000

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


def _default_resolver(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise WebToolError(f"DNS resolution failed for {hostname}: {exc}") from exc
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        address = sockaddr[0]
        if isinstance(address, str) and address not in addresses:
            addresses.append(address)
    return addresses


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


class WebFetcher:
    """Fetch public http(s) pages with manual redirect validation and size limits."""

    def __init__(
        self,
        client: httpx.Client | None = None,
        resolver: Callable[[str], list[str]] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.timeout = timeout
        self.max_bytes = max_bytes
        self._client = client
        self._resolver = resolver or _default_resolver
        self._owned_client: httpx.Client | None = None
        if client is None:
            self._owned_client = httpx.Client(
                timeout=timeout,
                follow_redirects=False,
                headers={"User-Agent": USER_AGENT},
            )

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._owned_client is not None:
            self._owned_client.close()
            self._owned_client = None
            self._client = None

    def _get_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        if self._owned_client is None:
            self._owned_client = httpx.Client(
                timeout=self.timeout,
                follow_redirects=False,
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

    def _validate_url(self, url: str) -> str:
        candidate = url.strip()
        if not candidate:
            raise WebToolError("URL must not be empty")
        try:
            parsed = urlsplit(candidate)
            # Accessing .port validates malformed/out-of-range ports.
            _ = parsed.port
        except ValueError as exc:
            raise WebToolError(f"invalid URL: {exc}") from exc
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise WebToolError(f"blocked URL scheme: {parsed.scheme or '(none)'}")
        hostname = parsed.hostname
        if not hostname:
            raise WebToolError("URL is missing a hostname")
        normalized_host = hostname.rstrip(".").lower()
        if normalized_host in {"localhost", "local", "internal"} or normalized_host.endswith(
            (".localhost", ".local", ".internal")
        ):
            raise WebToolError(f"blocked private/internal hostname: {hostname}")
        addresses = self._resolve_addresses(normalized_host)
        for address in addresses:
            if _is_blocked_ip(address):
                raise WebToolError(f"blocked non-public address for {hostname}: {address}")
        return candidate

    def _read_limited(self, chunks: Iterable[bytes]) -> tuple[bytes, bool]:
        data = bytearray()
        truncated = False
        for chunk in chunks:
            if not chunk:
                continue
            if len(data) + len(chunk) > self.max_bytes:
                remaining = max(self.max_bytes - len(data), 0)
                data.extend(chunk[:remaining])
                truncated = True
                break
            data.extend(chunk)
        return bytes(data), truncated

    def fetch(self, url: str) -> dict[str, Any]:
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
            try:
                with client.stream(
                    "GET",
                    current_url,
                    headers=_REQUEST_HEADERS,
                    follow_redirects=False,
                    timeout=self.timeout,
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
                    body, byte_truncated = self._read_limited(response.iter_bytes())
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
        text_truncated = False
        if len(text) > MAX_TEXT_CHARS:
            text = text[:MAX_TEXT_CHARS].rstrip()
            text_truncated = True

        return {
            "url": requested_url,
            "final_url": current_url,
            "status_code": status_code,
            "content_type": content_type,
            "title": parser.title,
            "description": parser.description,
            "text": text,
            "links": parser.links,
            "fetched_at": datetime.now(UTC).isoformat(),
            "truncated": bool(byte_truncated or text_truncated or parser.links_truncated),
            "byte_length": len(body),
        }
