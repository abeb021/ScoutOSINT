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
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

import httpx

from .domain.research_map import safe_http_url
from .security.pinned_http import PinnedHTTPTransport
from .security.url_safety import DEFAULT_ALLOWED_PORTS, validate_allowed_port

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
_ALLOWED_PORTS = DEFAULT_ALLOWED_PORTS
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
_DIRTY_FLUSH_THRESHOLD = 64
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


class _Flight:
    """Per-URL single-flight lock plus waiter count for cleanup."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.waiters = 0


@dataclass
class _CacheEntry:
    """In-memory view of an on-disk cache metadata entry."""

    meta_path: Path
    raw: dict[str, object]
    size: int
    digest: str | None
    last_accessed: str
    meta_mtime_ns: int
    meta_size: int
    dirty: bool = False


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
        self._owned_client: httpx.Client | None = None
        self._resolver = resolver or _default_resolver
        self._lock = threading.RLock()
        self._url_flights: dict[str, _Flight] = {}
        self._validation_local = threading.local()
        self._lru: OrderedDict[str, _CacheEntry] = OrderedDict()
        self._dirty_keys: OrderedDict[str, None] = OrderedDict()
        self._dirty_hits = 0
        self._digest_refs: dict[str, int] = {}
        self._verified_objects: dict[str, tuple[int, int, int]] = {}
        self._total_size = 0
        self._index_loaded = False

    # ------------------------------------------------------------------ public

    def fetch(
        self,
        url: str,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
    ) -> MediaResult:
        # Cheap syntactic/blocked-host validation only. Full DNS validation is
        # deferred to the network path so cache hits never resolve hostnames.
        cleaned, _, _ = self._parse_url(url)
        # Cache hits never need the per-URL single-flight lock, so concurrent
        # requests for the same cached media stay fully parallel.
        cached = self._cache_read(cleaned)
        if cached is not None:
            if case_id or evidence_id:
                self.associate(cleaned, case_id=case_id, evidence_id=evidence_id)
            return cached
        with self._url_flight(cleaned):
            cached = self._cache_read(cleaned)
            if cached is not None:
                if case_id or evidence_id:
                    self.associate(cleaned, case_id=case_id, evidence_id=evidence_id)
                return cached
            content, content_type = self._download(cleaned)
            digest = hashlib.sha256(content).hexdigest()
            self._cache_write(
                cleaned,
                content,
                content_type,
                digest,
                case_id=case_id,
                evidence_id=evidence_id,
            )
            return MediaResult(
                content=content,
                content_type=content_type,
                sha256=digest,
                from_cache=False,
                url=cleaned,
            )

    def associate(
        self,
        url: str,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
    ) -> None:
        """Attach retention ownership metadata to a cached URL without refetching."""

        if not case_id and not evidence_id:
            return
        key = self._meta_key(url.strip())
        with self._lock:
            entry = self._lru.get(key)
            if entry is None:
                meta_path = self.meta_dir / f"{key}.json"
                if not meta_path.exists():
                    return
                entry = self._reload_entry_locked(key, meta_path)
                if entry is None:
                    return
            changed = False
            if case_id:
                owners = entry.raw.get("case_ids")
                case_ids = [str(item) for item in owners] if isinstance(owners, list) else []
                if str(case_id) not in case_ids:
                    case_ids.append(str(case_id))
                    entry.raw["case_ids"] = case_ids
                    changed = True
            if evidence_id:
                owners = entry.raw.get("evidence_ids")
                evidence_ids = [str(item) for item in owners] if isinstance(owners, list) else []
                if str(evidence_id) not in evidence_ids:
                    evidence_ids.append(str(evidence_id))
                    entry.raw["evidence_ids"] = evidence_ids
                    changed = True
            if changed:
                self._mark_dirty_locked(key, entry)

    def close(self) -> None:
        """Flush lazy metadata updates and close the internally-owned HTTP client."""
        with self._lock:
            client = self._owned_client
            self._owned_client = None
            self._flush_dirty_locked()
        if client is not None:
            client.close()

    @staticmethod
    def _entry_strings(raw: dict[str, object], field: str) -> set[str]:
        value = raw.get(field)
        if not isinstance(value, list):
            return set()
        return {str(item) for item in value if isinstance(item, str) and item}

    def _purge_matching_locked(
        self,
        predicate: Callable[[str, _CacheEntry], bool],
    ) -> dict[str, int]:
        self._ensure_index_locked()
        entries_removed = 0
        bytes_removed = 0
        for key, entry in list(self._lru.items()):
            if not predicate(key, entry):
                continue
            dropped = self._drop_entry_locked(key, unlink_meta=True, unlink_object=True)
            if dropped is not None:
                entries_removed += 1
                bytes_removed += dropped.size
        objects_removed = 0
        if self.objects_dir.exists():
            referenced = set(self._digest_refs)
            for object_path in self.objects_dir.iterdir():
                if not object_path.is_file() or object_path.name in referenced:
                    continue
                try:
                    object_path.unlink()
                    objects_removed += 1
                except OSError:
                    continue
        if self._verified_objects:
            self._verified_objects = {
                digest: stat
                for digest, stat in self._verified_objects.items()
                if digest in self._digest_refs
            }
        return {
            "entries_removed": entries_removed,
            "objects_removed": objects_removed,
            "bytes_removed": bytes_removed,
        }

    def purge_associated(
        self,
        *,
        case_ids: Iterable[str] = (),
        evidence_ids: Iterable[str] = (),
        urls: Iterable[str] = (),
        exclude_case_ids: Iterable[str] = (),
        exclude_urls: Iterable[str] = (),
    ) -> dict[str, int]:
        """Remove cached media associated with pruned cases, evidence, or URLs.

        Ownership is recorded explicitly (``case_ids`` / ``evidence_ids``) by
        callers that know the originating case/evidence, and evidence
        ``source_url`` values can be matched directly. Entries without an
        association to the requested owners are left untouched, so purging an
        expired case never deletes another active case's cached media. URLs
        and case-owned entries still referenced by remaining cases can also be
        protected explicitly via ``exclude_urls`` / ``exclude_case_ids``.
        """

        wanted_cases = {str(item) for item in case_ids if item}
        wanted_evidence = {str(item) for item in evidence_ids if item}
        wanted_urls = {str(item).strip() for item in urls if isinstance(item, str) and item.strip()}
        excluded_cases = {str(item) for item in exclude_case_ids if item}
        excluded_urls = {
            str(item).strip() for item in exclude_urls if isinstance(item, str) and item.strip()
        }
        if not wanted_cases and not wanted_evidence and not wanted_urls:
            return {"entries_removed": 0, "objects_removed": 0, "bytes_removed": 0}

        def match(_key: str, entry: _CacheEntry) -> bool:
            raw_url = entry.raw.get("url")
            url_value = raw_url.strip() if isinstance(raw_url, str) else ""
            case_owners = self._entry_strings(entry.raw, "case_ids")
            evidence_owners = self._entry_strings(entry.raw, "evidence_ids")
            if wanted_evidence and evidence_owners & wanted_evidence:
                return True
            if wanted_cases and case_owners & wanted_cases:
                if excluded_cases and case_owners & excluded_cases:
                    return False
                return True
            if wanted_urls and url_value in wanted_urls:
                if excluded_cases and case_owners & excluded_cases:
                    return False
                if excluded_urls and url_value in excluded_urls:
                    return False
                return True
            return False

        with self._lock:
            return self._purge_matching_locked(match)

    def purge_expired(
        self,
        cutoff: datetime,
        *,
        exclude_urls: Iterable[str] = (),
        exclude_case_ids: Iterable[str] = (),
    ) -> dict[str, int]:
        """Remove legacy cached media last accessed at or before ``cutoff``.

        Used only as a fallback for unassociated cache entries when retention
        cannot attribute them to a case/evidence. Entries referenced by an
        active case URL or association are excluded; orphaned object files
        without metadata are also removed.
        """

        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=UTC)
        excluded_urls = {
            str(item).strip() for item in exclude_urls if isinstance(item, str) and item.strip()
        }
        excluded_cases = {str(item) for item in exclude_case_ids if item}

        def match(_key: str, entry: _CacheEntry) -> bool:
            raw_url = entry.raw.get("url")
            if isinstance(raw_url, str) and raw_url.strip() in excluded_urls:
                return False
            if excluded_cases and self._entry_strings(entry.raw, "case_ids") & excluded_cases:
                return False
            # Entries with explicit retention ownership are handled only by
            # purge_associated so active cases' owned media cannot age out here.
            if self._entry_strings(entry.raw, "case_ids") or self._entry_strings(
                entry.raw, "evidence_ids"
            ):
                return False
            raw_ts = entry.raw.get("last_accessed") or entry.raw.get("stored_at")
            if isinstance(raw_ts, str):
                try:
                    parsed = datetime.fromisoformat(raw_ts)
                except ValueError:
                    return True
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
                return parsed <= cutoff
            return True

        with self._lock:
            return self._purge_matching_locked(match)

    # ------------------------------------------------------------ concurrency

    @contextmanager
    def _url_flight(self, url: str) -> Iterator[None]:
        with self._lock:
            flight = self._url_flights.get(url)
            if flight is None:
                flight = _Flight()
                self._url_flights[url] = flight
            flight.waiters += 1
        try:
            flight.lock.acquire()
            try:
                yield
            finally:
                flight.lock.release()
        finally:
            with self._lock:
                flight.waiters -= 1
                if flight.waiters <= 0 and self._url_flights.get(url) is flight:
                    del self._url_flights[url]

    def _get_client(self) -> httpx.Client:
        with self._lock:
            if self._client is not None:
                return self._client
            if self._owned_client is None:
                self._owned_client = httpx.Client(
                    timeout=self.timeout,
                    follow_redirects=False,
                    trust_env=False,
                    transport=PinnedHTTPTransport(self._validate_connection_target),
                )
            return self._owned_client

    # -------------------------------------------------------------- validation

    @staticmethod
    def _normalize_host(raw_host: str, effective_port: int) -> str:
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
        try:
            validate_allowed_port(effective_port, allowed_ports=_ALLOWED_PORTS, field="media URL")
        except ValueError as exc:
            raise MediaProxyError(str(exc)) from exc
        return host

    def _resolve_validated_host(
        self, raw_host: str, effective_port: int
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        host = self._normalize_host(raw_host, effective_port)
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

    @staticmethod
    def _connection_key(host: str, port: int) -> tuple[str, int]:
        normalized = host.strip().rstrip(".").lower()
        if any(ord(ch) > 127 for ch in normalized):
            try:
                normalized = normalized.encode("idna").decode("ascii").lower().rstrip(".")
            except UnicodeError:
                pass
        return normalized, port

    def _validate_connection_target(
        self, host: str, port: int
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        # Reuse the preflight resolution for the current hop so a single fetch
        # or redirect resolves each host once, while still connecting only to
        # the validated addresses (no second DNS lookup at connect time).
        hop_cache = getattr(self._validation_local, "hop_cache", None)
        if isinstance(hop_cache, dict):
            cached = hop_cache.get(self._connection_key(host, port))
            if cached is not None:
                addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = cached
                return addresses
        return self._resolve_validated_host(host, port)

    def _parse_url(self, url: str) -> tuple[str, str, int]:
        """Cheap URL syntax, scheme, port and blocked-host validation (no DNS)."""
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
        try:
            validate_allowed_port(effective_port, allowed_ports=_ALLOWED_PORTS, field="media URL")
        except ValueError as exc:
            raise MediaProxyError(str(exc)) from exc
        host = self._normalize_host(raw_host, effective_port)
        literal_ip = _parse_ip(host)
        if literal_ip is not None and not _is_public_ip(literal_ip):
            raise MediaProxyError("media URL must resolve to a public internet address")
        return cleaned, host, effective_port

    def _validate_url(self, url: str) -> tuple[str, str, int]:
        """Full URL + DNS validation (used for network fetches)."""
        cleaned, host, effective_port = self._parse_url(url)
        self._resolve_validated_host(host, effective_port)
        return cleaned, host, effective_port

    # ---------------------------------------------------------------- download

    def _download(self, url: str) -> tuple[bytes, str]:
        current = url
        redirects = 0
        client = self._get_client()
        headers = {
            "Accept": "image/avif,image/webp,image/png,image/jpeg,image/gif;q=0.9,*/*;q=0.1",
            "Accept-Encoding": "identity",
            "User-Agent": "ScoutMediaProxy/0.1",
        }
        while True:
            current, host, effective_port = self._parse_url(current)
            addresses = self._resolve_validated_host(host, effective_port)
            previous_cache = getattr(self._validation_local, "hop_cache", None)
            self._validation_local.hop_cache = {
                self._connection_key(host, effective_port): addresses
            }
            try:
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
                self._validation_local.hop_cache = previous_cache

    # ------------------------------------------------------------------- cache

    @staticmethod
    def _meta_key(url: str) -> str:
        return hashlib.sha256(url.encode("utf-8")).hexdigest()

    def _meta_path(self, url: str) -> Path:
        return self.meta_dir / f"{self._meta_key(url)}.json"

    def _object_path(self, digest: str) -> Path:
        if not _DIGEST_RE.fullmatch(digest):
            raise MediaProxyError("invalid media cache digest")
        return self.objects_dir / digest

    @staticmethod
    def _raw_size(raw: dict[str, object]) -> int:
        value = raw.get("size")
        return value if isinstance(value, int) and value > 0 else 0

    @staticmethod
    def _raw_digest(raw: dict[str, object]) -> str | None:
        digest = raw.get("sha256")
        if isinstance(digest, str) and _DIGEST_RE.fullmatch(digest):
            return digest
        return None

    @staticmethod
    def _raw_timestamp(raw: dict[str, object]) -> str:
        last_accessed = raw.get("last_accessed")
        return str(last_accessed) if last_accessed is not None else ""

    def _entry_from_raw(
        self,
        meta_path: Path,
        raw: dict[str, object],
        *,
        mtime_ns: int,
        size: int,
    ) -> _CacheEntry:
        return _CacheEntry(
            meta_path=meta_path,
            raw=raw,
            size=self._raw_size(raw),
            digest=self._raw_digest(raw),
            last_accessed=self._raw_timestamp(raw),
            meta_mtime_ns=mtime_ns,
            meta_size=size,
        )

    def _mark_dirty_locked(self, key: str, entry: _CacheEntry) -> None:
        entry.dirty = True
        self._dirty_keys[key] = None
        self._dirty_keys.move_to_end(key)
        self._dirty_hits += 1
        if (
            len(self._dirty_keys) >= _DIRTY_FLUSH_THRESHOLD
            or self._dirty_hits >= _DIRTY_FLUSH_THRESHOLD
        ):
            self._flush_dirty_locked()

    def _ensure_index_locked(self) -> None:
        if self._index_loaded:
            return
        self._index_loaded = True
        if not self.meta_dir.exists():
            return
        existing = dict(self._lru)
        loaded: list[_CacheEntry] = []
        for meta_path in self.meta_dir.glob("*.json"):
            key = meta_path.stem
            current = existing.get(key)
            if current is not None and current.dirty:
                loaded.append(current)
                continue
            try:
                stat = meta_path.stat()
                if (
                    current is not None
                    and stat.st_mtime_ns == current.meta_mtime_ns
                    and stat.st_size == current.meta_size
                ):
                    loaded.append(current)
                    continue
                raw = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                meta_path.unlink(missing_ok=True)
                existing.pop(key, None)
                continue
            if not isinstance(raw, dict):
                meta_path.unlink(missing_ok=True)
                existing.pop(key, None)
                continue
            loaded.append(
                self._entry_from_raw(
                    meta_path,
                    raw,
                    mtime_ns=stat.st_mtime_ns,
                    size=stat.st_size,
                )
            )
        loaded.sort(key=lambda entry: (entry.last_accessed, entry.meta_path.name))
        self._lru.clear()
        self._digest_refs.clear()
        self._total_size = 0
        for entry in loaded:
            key = entry.meta_path.stem
            self._lru[key] = entry
            self._total_size += entry.size
            if entry.digest is not None:
                self._digest_refs[entry.digest] = self._digest_refs.get(entry.digest, 0) + 1
        self._dirty_keys = OrderedDict(
            (entry.meta_path.stem, None) for entry in loaded if entry.dirty
        )
        self._dirty_hits = 0

    def _drop_entry_locked(
        self,
        key: str,
        *,
        unlink_meta: bool = False,
        unlink_object: bool = False,
    ) -> _CacheEntry | None:
        self._dirty_keys.pop(key, None)
        entry = self._lru.pop(key, None)
        if entry is None:
            if unlink_meta:
                (self.meta_dir / f"{key}.json").unlink(missing_ok=True)
            return None
        self._total_size = max(0, self._total_size - entry.size)
        if entry.digest is not None:
            remaining = self._digest_refs.get(entry.digest, 0) - 1
            if remaining <= 0:
                self._digest_refs.pop(entry.digest, None)
                if unlink_object and self._index_loaded:
                    self._verified_objects.pop(entry.digest, None)
                    self._object_path(entry.digest).unlink(missing_ok=True)
            else:
                self._digest_refs[entry.digest] = remaining
        if unlink_meta:
            entry.meta_path.unlink(missing_ok=True)
        return entry

    def _upsert_entry_locked(
        self,
        key: str,
        raw: dict[str, object],
        meta_path: Path,
        *,
        mtime_ns: int,
        size: int,
    ) -> _CacheEntry:
        self._dirty_keys.pop(key, None)
        old = self._lru.pop(key, None)
        new_digest = self._raw_digest(raw)
        if old is not None:
            self._total_size = max(0, self._total_size - old.size)
            if old.digest is not None:
                remaining = self._digest_refs.get(old.digest, 0) - 1
                if remaining <= 0:
                    self._digest_refs.pop(old.digest, None)
                    if old.digest != new_digest:
                        self._verified_objects.pop(old.digest, None)
                        self._object_path(old.digest).unlink(missing_ok=True)
                else:
                    self._digest_refs[old.digest] = remaining
        entry = self._entry_from_raw(meta_path, raw, mtime_ns=mtime_ns, size=size)
        self._lru[key] = entry
        self._total_size += entry.size
        if entry.digest is not None:
            self._digest_refs[entry.digest] = self._digest_refs.get(entry.digest, 0) + 1
        return entry

    def _reload_entry_locked(self, key: str, meta_path: Path) -> _CacheEntry | None:
        try:
            stat = meta_path.stat()
            raw = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta_path.unlink(missing_ok=True)
            self._drop_entry_locked(key, unlink_object=False)
            return None
        if not isinstance(raw, dict):
            meta_path.unlink(missing_ok=True)
            self._drop_entry_locked(key, unlink_object=False)
            return None
        digest = raw.get("sha256")
        content_type = raw.get("content_type")
        if (
            not isinstance(digest, str)
            or not _DIGEST_RE.fullmatch(digest)
            or not isinstance(content_type, str)
        ):
            meta_path.unlink(missing_ok=True)
            self._drop_entry_locked(key, unlink_object=False)
            return None
        return self._upsert_entry_locked(
            key,
            raw,
            meta_path,
            mtime_ns=stat.st_mtime_ns,
            size=stat.st_size,
        )

    def _cache_read(self, url: str) -> MediaResult | None:
        key = self._meta_key(url)
        meta_path = self.meta_dir / f"{key}.json"
        with self._lock:
            # Per-key metadata loading keeps cache hits O(1) without warming
            # the entire directory index.
            entry = self._lru.get(key)
            if entry is not None and entry.meta_path != meta_path:
                entry = None
            if entry is not None:
                try:
                    stat = meta_path.stat()
                except OSError:
                    self._drop_entry_locked(key, unlink_meta=True)
                    return None
                if stat.st_mtime_ns != entry.meta_mtime_ns or stat.st_size != entry.meta_size:
                    entry = self._reload_entry_locked(key, meta_path)
            elif meta_path.exists():
                entry = self._reload_entry_locked(key, meta_path)
            if entry is None:
                return None
            raw_meta = entry.raw
            digest = raw_meta.get("sha256")
            content_type = raw_meta.get("content_type")
            if (
                not isinstance(digest, str)
                or not _DIGEST_RE.fullmatch(digest)
                or not isinstance(content_type, str)
            ):
                meta_path.unlink(missing_ok=True)
                self._drop_entry_locked(key, unlink_object=True)
                return None
            if content_type not in ALLOWED_MEDIA_TYPES:
                return None
            object_path = self._object_path(digest)
            verified = self._verified_objects.get(digest)

        try:
            before = object_path.stat()
            content = object_path.read_bytes()
            after = object_path.stat()
        except OSError:
            with self._lock:
                self._drop_entry_locked(key, unlink_meta=True, unlink_object=False)
            return None

        object_stat = (after.st_size, after.st_mtime_ns, after.st_ino)
        stat_stable = (
            before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns
            and before.st_ino == after.st_ino
            and len(content) == after.st_size
        )
        if not (stat_stable and verified == object_stat):
            if hashlib.sha256(content).hexdigest() != digest:
                with self._lock:
                    self._ensure_index_locked()
                    self._drop_entry_locked(key, unlink_meta=True, unlink_object=True)
                return None
            if stat_stable:
                with self._lock:
                    self._verified_objects[digest] = object_stat

        now = datetime.now(UTC).isoformat()
        with self._lock:
            current = self._lru.get(key)
            if current is not None and current.meta_path == meta_path and current.digest == digest:
                current.last_accessed = now
                current.raw["last_accessed"] = now
                self._mark_dirty_locked(key, current)
                self._lru.move_to_end(key)
        return MediaResult(
            content=content,
            content_type=content_type,
            sha256=digest,
            from_cache=True,
            url=url,
        )

    def _cache_write(
        self,
        url: str,
        content: bytes,
        content_type: str,
        digest: str,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
    ) -> None:
        if len(content) > self.max_cache_bytes:
            return
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.meta_dir.mkdir(parents=True, exist_ok=True)
        object_path = self._object_path(digest)
        wrote_object = False
        if not object_path.exists():
            self._atomic_write_bytes(object_path, content)
            wrote_object = True
        now = datetime.now(UTC).isoformat()
        meta: dict[str, object] = {
            "url": url,
            "sha256": digest,
            "content_type": content_type,
            "size": len(content),
            "stored_at": now,
            "last_accessed": now,
        }
        if case_id:
            meta["case_ids"] = [str(case_id)]
        if evidence_id:
            meta["evidence_ids"] = [str(evidence_id)]
        key = self._meta_key(url)
        meta_path = self.meta_dir / f"{key}.json"
        with self._lock:
            self._ensure_index_locked()
            if not object_path.exists():
                self._atomic_write_bytes(object_path, content)
                wrote_object = True
            if wrote_object:
                object_stat = object_path.stat()
                self._verified_objects[digest] = (
                    object_stat.st_size,
                    object_stat.st_mtime_ns,
                    object_stat.st_ino,
                )
            self._atomic_write_text(meta_path, json.dumps(meta, sort_keys=True))
            meta_stat = meta_path.stat()
            self._upsert_entry_locked(
                key,
                meta,
                meta_path,
                mtime_ns=meta_stat.st_mtime_ns,
                size=meta_stat.st_size,
            )
            self._evict_locked()

    def _flush_dirty_locked(self) -> None:
        for key in list(self._dirty_keys):
            entry = self._lru.get(key)
            if entry is None:
                self._dirty_keys.pop(key, None)
                continue
            if not entry.dirty:
                self._dirty_keys.pop(key, None)
                continue
            try:
                self._atomic_write_text(entry.meta_path, json.dumps(entry.raw, sort_keys=True))
                stat = entry.meta_path.stat()
            except OSError:
                continue
            entry.meta_mtime_ns = stat.st_mtime_ns
            entry.meta_size = stat.st_size
            entry.dirty = False
            self._dirty_keys.pop(key, None)
        self._dirty_hits = 0

    def _evict_locked(self) -> None:
        evicted = False
        while self._total_size > self.max_cache_bytes and self._lru:
            evicted = True
            _key, entry = self._lru.popitem(last=False)
            self._dirty_keys.pop(_key, None)
            self._total_size = max(0, self._total_size - entry.size)
            entry.meta_path.unlink(missing_ok=True)
            if entry.digest is not None:
                remaining = self._digest_refs.get(entry.digest, 0) - 1
                if remaining <= 0:
                    self._digest_refs.pop(entry.digest, None)
                    self._verified_objects.pop(entry.digest, None)
                    self._object_path(entry.digest).unlink(missing_ok=True)
                else:
                    self._digest_refs[entry.digest] = remaining
        if evicted:
            self._flush_dirty_locked()

    def _evict(self) -> None:
        with self._lock:
            self._ensure_index_locked()
            self._evict_locked()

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
