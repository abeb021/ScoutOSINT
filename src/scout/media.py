"""Authenticated local proxy/cache for remote identity photos and avatars.

Remote third-party image URLs are fetched server-side with SSRF protections
(http/https public hosts only, DNS resolved and checked against private,
loopback, link-local, reserved and multicast ranges, redirect targets
revalidated on every hop, timeouts, size cap and a strict raster-image content
type/signature allowlist). Responses are cached under
``<data_dir>/media_cache`` with content-addressed objects and a bounded LRU
metadata index so the browser never contacts arbitrary third-party hosts
directly for identity media.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

import httpx

from .domain.research_map import safe_http_url
from .security.pinned_http import PinnedHTTPTransport

ALLOWED_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "image/jpeg",
        "image/png",
        "image/webp",
        "image/gif",
        "image/avif",
    }
)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_ALLOWED_PORTS = frozenset({80, 443})
_BLOCKED_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
    }
)
_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home",
    ".lan",
    ".localdomain",
)

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_CACHE_BYTES = 50 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 8.0
DEFAULT_MAX_REDIRECTS = 3
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class MediaProxyError(ValueError):
    """Raised when a media URL or upstream response is rejected."""


@dataclass(frozen=True)
class MediaResult:
    """Bytes and metadata returned by the media proxy."""

    content: bytes
    content_type: str
    sha256: str
    from_cache: bool
    url: str


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        address = str(sockaddr[0])
        if address not in addresses:
            addresses.append(address)
    return addresses


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = value.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _is_public_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    candidate: ipaddress.IPv4Address | ipaddress.IPv6Address = address
    if isinstance(candidate, ipaddress.IPv6Address) and candidate.ipv4_mapped is not None:
        candidate = candidate.ipv4_mapped
    if (
        candidate.is_private
        or candidate.is_loopback
        or candidate.is_link_local
        or candidate.is_multicast
        or candidate.is_reserved
        or candidate.is_unspecified
    ):
        return False
    return bool(candidate.is_global)


def _sniff_image_type(data: bytes) -> str | None:
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if len(data) >= 12 and data[4:8] == b"ftyp" and data[8:12] in {b"avif", b"avis"}:
        return "image/avif"
    return None


class MediaProxy:
    """SSRF-safe remote image fetcher with an on-disk bounded LRU cache."""

    def __init__(
        self,
        data_dir: str | Path,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_cache_bytes: int = DEFAULT_MAX_CACHE_BYTES,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        client: httpx.Client | None = None,
        resolver: Callable[[str, int], list[str]] | None = None,
    ) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.cache_dir = self.data_dir / "media_cache"
        self.objects_dir = self.cache_dir / "objects"
        self.meta_dir = self.cache_dir / "meta"
        self.max_bytes = max(1, int(max_bytes))
        self.max_cache_bytes = max(1, int(max_cache_bytes))
        self.timeout = float(timeout)
        self.max_redirects = max(0, int(max_redirects))
        self._client = client
        self._resolver = resolver or _default_resolver
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ public

    def fetch(self, url: str) -> MediaResult:
        with self._lock:
            cleaned, _, _ = self._validate_url(url)
            cached = self._cache_read(cleaned)
            if cached is not None:
                return cached
            content, content_type = self._download(cleaned)
            digest = hashlib.sha256(content).hexdigest()
            self._cache_write(cleaned, content, content_type, digest)
            return MediaResult(
                content=content,
                content_type=content_type,
                sha256=digest,
                from_cache=False,
                url=cleaned,
            )

    # -------------------------------------------------------------- validation

    def _resolve_validated_host(
        self, raw_host: str, effective_port: int
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        host = raw_host.strip().rstrip(".").lower()
        if not host:
            raise MediaProxyError("media URL must include a host")
        if "%" in host:
            raise MediaProxyError("media URL host is not allowed")
        if any(ord(ch) > 127 for ch in host):
            try:
                host = host.encode("idna").decode("ascii").lower().rstrip(".")
            except UnicodeError as exc:
                raise MediaProxyError("media URL host is not allowed") from exc
        if host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
            raise MediaProxyError("media URL host is not allowed")
        if effective_port not in _ALLOWED_PORTS:
            raise MediaProxyError("media URL port is not allowed")
        literal_ip = _parse_ip(host)
        addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        if literal_ip is not None:
            addresses.append(literal_ip)
        else:
            try:
                raw_addresses = self._resolver(host, effective_port)
            except OSError as exc:
                raise MediaProxyError(f"media URL host could not be resolved: {exc}") from exc
            for raw in raw_addresses:
                parsed = _parse_ip(str(raw))
                if parsed is not None:
                    addresses.append(parsed)
            if not addresses:
                raise MediaProxyError("media URL host did not resolve to an address")
        for address in addresses:
            if not _is_public_ip(address):
                raise MediaProxyError("media URL must resolve to a public internet address")
        return addresses

    def _validate_connection_target(
        self, host: str, port: int
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        return self._resolve_validated_host(host, port)

    def _validate_url(self, url: str) -> tuple[str, str, int]:
        try:
            cleaned = safe_http_url(url)
        except ValueError as exc:
            raise MediaProxyError(str(exc)) from exc
        if cleaned is None:
            raise MediaProxyError("media url is required")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in unquote(cleaned)):
            raise MediaProxyError("media URL must not contain control characters")
        parts = urlsplit(cleaned)
        raw_host = (parts.hostname or "").strip().rstrip(".").lower()
        if not raw_host:
            raise MediaProxyError("media URL must include a host")
        try:
            port = parts.port
        except ValueError as exc:
            raise MediaProxyError("media URL port is invalid") from exc
        effective_port = (
            port if port is not None else (443 if parts.scheme.lower() == "https" else 80)
        )
        if effective_port not in _ALLOWED_PORTS:
            raise MediaProxyError("media URL port is not allowed")
        host = raw_host
        if any(ord(ch) > 127 for ch in host):
            try:
                host = host.encode("idna").decode("ascii").lower().rstrip(".")
            except UnicodeError as exc:
                raise MediaProxyError("media URL host is not allowed") from exc
        if "%" in host or host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
            raise MediaProxyError("media URL host is not allowed")
        self._resolve_validated_host(host, effective_port)
        return cleaned, host, effective_port

    # ---------------------------------------------------------------- download

    def _download(self, url: str) -> tuple[bytes, str]:
        current = url
        redirects = 0
        client = self._client or httpx.Client(
            timeout=self.timeout,
            follow_redirects=False,
            trust_env=False,
            transport=PinnedHTTPTransport(self._validate_connection_target),
        )
        owns_client = self._client is None
        headers = {
            "Accept": "image/avif,image/webp,image/png,image/jpeg,image/gif;q=0.9,*/*;q=0.1",
            "Accept-Encoding": "identity",
            "User-Agent": "ScoutMediaProxy/0.1",
        }
        try:
            while True:
                current, _, _ = self._validate_url(current)
                try:
                    with client.stream(
                        "GET",
                        current,
                        headers=headers,
                        follow_redirects=False,
                        timeout=self.timeout,
                    ) as response:
                        if response.status_code in _REDIRECT_STATUSES:
                            location = response.headers.get("location", "").strip()
                            if not location:
                                raise MediaProxyError("media redirect is missing a location")
                            redirects += 1
                            if redirects > self.max_redirects:
                                raise MediaProxyError("media redirect limit exceeded")
                            current = urljoin(current, location)
                            continue
                        if response.status_code != 200:
                            raise MediaProxyError(
                                f"media upstream returned HTTP {response.status_code}"
                            )
                        encoding = response.headers.get("content-encoding", "").strip().lower()
                        if encoding and encoding != "identity":
                            raise MediaProxyError("compressed media responses are not allowed")
                        raw_type = response.headers.get("content-type", "")
                        content_type = raw_type.split(";", 1)[0].strip().lower()
                        if content_type == "image/jpg":
                            content_type = "image/jpeg"
                        if content_type not in ALLOWED_MEDIA_TYPES:
                            raise MediaProxyError(
                                f"unsupported media content type: {content_type or 'missing'}"
                            )
                        length_header = response.headers.get("content-length")
                        if length_header:
                            try:
                                declared = int(length_header)
                            except ValueError:
                                declared = 0
                            if declared > self.max_bytes:
                                raise MediaProxyError(
                                    f"media exceeds maximum size of {self.max_bytes} bytes"
                                )
                        if response.is_stream_consumed:
                            content = response.content
                            if len(content) > self.max_bytes:
                                raise MediaProxyError(
                                    f"media exceeds maximum size of {self.max_bytes} bytes"
                                )
                        else:
                            chunks: list[bytes] = []
                            total = 0
                            for chunk in response.iter_raw():
                                if not chunk:
                                    continue
                                total += len(chunk)
                                if total > self.max_bytes:
                                    raise MediaProxyError(
                                        f"media exceeds maximum size of {self.max_bytes} bytes"
                                    )
                                chunks.append(chunk)
                            content = b"".join(chunks)
                        if not content:
                            raise MediaProxyError("media response was empty")
                        sniffed = _sniff_image_type(content)
                        if sniffed is None or sniffed not in ALLOWED_MEDIA_TYPES:
                            raise MediaProxyError("media content is not a supported image")
                        return content, sniffed
                except httpx.HTTPError as exc:
                    raise MediaProxyError(f"media fetch failed: {exc}") from exc
        finally:
            if owns_client:
                client.close()

    # ------------------------------------------------------------------- cache

    def _meta_path(self, url: str) -> Path:
        key = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return self.meta_dir / f"{key}.json"

    def _object_path(self, digest: str) -> Path:
        if not _DIGEST_RE.fullmatch(digest):
            raise MediaProxyError("invalid media cache digest")
        return self.objects_dir / digest

    def _cache_read(self, url: str) -> MediaResult | None:
        meta_path = self._meta_path(url)
        try:
            raw_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(raw_meta, dict):
            return None
        digest = raw_meta.get("sha256")
        content_type = raw_meta.get("content_type")
        if (
            not isinstance(digest, str)
            or not _DIGEST_RE.fullmatch(digest)
            or not isinstance(content_type, str)
        ):
            meta_path.unlink(missing_ok=True)
            return None
        if content_type not in ALLOWED_MEDIA_TYPES:
            return None
        object_path = self._object_path(digest)
        try:
            content = object_path.read_bytes()
        except OSError:
            meta_path.unlink(missing_ok=True)
            return None
        if hashlib.sha256(content).hexdigest() != digest:
            meta_path.unlink(missing_ok=True)
            object_path.unlink(missing_ok=True)
            return None
        raw_meta["last_accessed"] = datetime.now(UTC).isoformat()
        self._atomic_write_text(meta_path, json.dumps(raw_meta, sort_keys=True))
        return MediaResult(
            content=content,
            content_type=content_type,
            sha256=digest,
            from_cache=True,
            url=url,
        )

    def _cache_write(self, url: str, content: bytes, content_type: str, digest: str) -> None:
        if len(content) > self.max_cache_bytes:
            return
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.meta_dir.mkdir(parents=True, exist_ok=True)
        object_path = self._object_path(digest)
        if not object_path.exists():
            self._atomic_write_bytes(object_path, content)
        now = datetime.now(UTC).isoformat()
        meta = {
            "url": url,
            "sha256": digest,
            "content_type": content_type,
            "size": len(content),
            "stored_at": now,
            "last_accessed": now,
        }
        self._atomic_write_text(self._meta_path(url), json.dumps(meta, sort_keys=True))
        self._evict()

    def _evict(self) -> None:
        entries: list[tuple[str, Path, dict[str, object]]] = []
        if not self.meta_dir.exists():
            return
        for meta_path in self.meta_dir.glob("*.json"):
            try:
                raw = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                meta_path.unlink(missing_ok=True)
                continue
            if not isinstance(raw, dict):
                meta_path.unlink(missing_ok=True)
                continue
            last_accessed = raw.get("last_accessed")
            timestamp = str(last_accessed) if last_accessed is not None else ""
            entries.append((timestamp, meta_path, raw))

        def _raw_size(raw: dict[str, object]) -> int:
            value = raw.get("size")
            return value if isinstance(value, int) and value > 0 else 0

        total = sum(_raw_size(entry[2]) for entry in entries)
        if total <= self.max_cache_bytes:
            return
        entries.sort(key=lambda item: item[0])
        while total > self.max_cache_bytes and entries:
            _, meta_path, raw = entries.pop(0)
            size = _raw_size(raw)
            total -= size
            meta_path.unlink(missing_ok=True)
            digest = raw.get("sha256")
            if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
                continue
            still_referenced = any(
                isinstance(item[2].get("sha256"), str)
                and _DIGEST_RE.fullmatch(str(item[2].get("sha256")))
                and item[2].get("sha256") == digest
                for item in entries
            )
            if not still_referenced:
                self._object_path(digest).unlink(missing_ok=True)

    @staticmethod
    def _atomic_write_bytes(path: Path, content: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)
            os.replace(temp_name, path)
        finally:
            try:
                os.unlink(temp_name)
            except OSError:
                pass

    @staticmethod
    def _atomic_write_text(path: Path, text: str) -> None:
        MediaProxy._atomic_write_bytes(path, text.encode("utf-8"))
