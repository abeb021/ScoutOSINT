from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import cast
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

import scout.media as media_mod
from scout.api.app import create_app
from scout.domain.base import Actor
from scout.domain.events import EventType
from scout.domain.evidence import EvidenceRecord
from scout.media import MediaProxy, MediaProxyError, MediaResult
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.store.case_store import _STORE_CACHE_LIMIT

HEADERS = {"X-Scout-Token": "test-token"}
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 48
PNG_TWO = b"\x89PNG\r\n\x1a\n" + b"\x01" * 48


def _resolver(host: str, port: int) -> list[str]:
    if host == "private.example":
        return ["127.0.0.1"]
    if host == "mixed.example":
        return ["93.184.216.34", "10.0.0.5"]
    if host == "unresolvable.example":
        return []
    return ["93.184.216.34"]


@contextmanager
def make_client(
    tmp_path: Path,
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    max_bytes: int = 1024,
    max_cache_bytes: int = 4096,
) -> Iterator[tuple[TestClient, ScoutService, list[str]]]:
    data_dir = tmp_path / f"media-{uuid4().hex}"
    requests: list[str] = []

    def recording_handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return handler(request)

    http_client = httpx.Client(transport=httpx.MockTransport(recording_handler))
    proxy = MediaProxy(
        data_dir,
        max_bytes=max_bytes,
        max_cache_bytes=max_cache_bytes,
        client=http_client,
        resolver=_resolver,
    )
    service = ScoutService(
        data_dir=data_dir,
        provider=ScriptedProvider([]),
        token="test-token",
        media_proxy=proxy,
    )
    client = TestClient(create_app(service))
    try:
        yield client, service, requests
    finally:
        client.close()
        http_client.close()
        service.close()


def _seed_evidence(service: ScoutService, case_id: str, label: str) -> EvidenceRecord:
    store = service.manager.get_store(case_id)
    digest, size, ref = store.blobs.put(f"raw evidence {label}".encode())
    record = EvidenceRecord(
        id=f"evi_{label}_{uuid4().hex}",
        case_id=case_id,
        source_url=f"https://source.example.test/{label}",
        retrieved_at=datetime.now(UTC),
        content_type="text/plain",
        sha256=digest,
        size_bytes=size,
        blob_ref=ref,
        tool_call_id=f"call_{label}",
        tool_inputs={"query": label},
        parser_version="test@0.1.0",
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json")},
    )
    return record


def test_media_proxy_requires_auth_and_serves_cached_image(tmp_path: Path) -> None:
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    with make_client(tmp_path, handler) as (client, service, requests):
        url = "https://cdn.example.org/avatar.png"
        assert client.get("/api/media", params={"url": url}).status_code == 401
        assert requests == []

        first = client.get("/api/media", params={"url": url}, headers=HEADERS)
        assert first.status_code == 200, first.text
        assert first.content == PNG
        assert first.headers["content-type"].startswith("image/png")
        assert first.headers["x-content-type-options"] == "nosniff"
        assert first.headers["cache-control"].startswith("private")
        assert first.headers["x-scout-media-cache"] == "miss"
        assert first.headers["etag"] == f'"{hashlib.sha256(PNG).hexdigest()}"'
        assert calls["count"] == 1

        second = client.get("/api/media", params={"url": url}, headers=HEADERS)
        assert second.status_code == 200
        assert second.content == PNG
        assert second.headers["x-scout-media-cache"] == "hit"
        assert calls["count"] == 1
        bearer = client.get(
            "/api/media",
            params={"url": url},
            headers={"Authorization": "Bearer test-token"},
        )
        assert bearer.status_code == 200
        assert bearer.content == PNG

        cache_dir = service.data_dir / "media_cache"
        objects = list((cache_dir / "objects").iterdir())
        metas = list((cache_dir / "meta").iterdir())
        assert objects
        assert metas
        assert hashlib.sha256(PNG).hexdigest() in {path.name for path in objects}


def test_media_proxy_blocks_ssrf_private_hosts_ports_and_bad_schemes(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    with make_client(tmp_path, handler) as (client, _service, requests):
        blocked_urls = [
            "http://127.0.0.1/avatar.png",
            "http://127.0.0.1:80/avatar.png",
            "http://localhost/avatar.png",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/avatar.png",
            "http://[::1]/avatar.png",
            "http://private.example/avatar.png",
            "http://mixed.example/avatar.png",
            "http://unresolvable.example/avatar.png",
            "https://cdn.example.org:8443/avatar.png",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://cdn.example.org/%0a/avatar.png",
        ]
        for url in blocked_urls:
            response = client.get("/api/media", params={"url": url}, headers=HEADERS)
            assert response.status_code == 400, (url, response.text)
        assert requests == []


def test_media_proxy_rejects_script_content_types_signatures_and_oversize(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/html":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                content=b"<html></html>",
            )
        if path == "/svg":
            return httpx.Response(
                200,
                headers={"content-type": "image/svg+xml"},
                content=b"<svg onload=alert(1)></svg>",
            )
        if path == "/polyglot":
            return httpx.Response(
                200,
                headers={"content-type": "image/png"},
                content=b"<script>alert(1)</script>",
            )
        if path == "/big":
            return httpx.Response(
                200,
                headers={"content-type": "image/png"},
                content=b"\x89PNG\r\n\x1a\n" + b"x" * 4096,
            )
        return httpx.Response(404)

    with make_client(tmp_path, handler, max_bytes=128) as (client, _service, requests):
        for path in ("/html", "/svg", "/polyglot", "/big"):
            response = client.get(
                "/api/media",
                params={"url": f"https://cdn.example.org{path}"},
                headers=HEADERS,
            )
            assert response.status_code == 400, (path, response.text)
        assert requests  # upstream calls happened only for allowed public hosts


def test_media_proxy_blocks_redirect_to_private_and_follows_public_redirect(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/redirect-private":
            return httpx.Response(
                302,
                headers={"location": "http://127.0.0.1/secret.png"},
            )
        if path == "/redirect-public":
            return httpx.Response(
                302,
                headers={"location": "https://cdn.example.org/avatar.png"},
            )
        if path == "/avatar.png":
            return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)
        return httpx.Response(404)

    with make_client(tmp_path, handler) as (client, _service, requests):
        blocked = client.get(
            "/api/media",
            params={"url": "https://cdn.example.org/redirect-private"},
            headers=HEADERS,
        )
        assert blocked.status_code == 400
        assert all("127.0.0.1" not in url for url in requests)

        followed = client.get(
            "/api/media",
            params={"url": "https://cdn.example.org/redirect-public"},
            headers=HEADERS,
        )
        assert followed.status_code == 200
        assert followed.content == PNG


def test_media_proxy_cache_is_bounded_lru(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/one.png":
            return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)
        if request.url.path == "/two.png":
            return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG_TWO)
        return httpx.Response(404)

    max_cache = len(PNG) + 5
    with make_client(tmp_path, handler, max_cache_bytes=max_cache) as (client, service, requests):
        url_one = "https://cdn.example.org/one.png"
        url_two = "https://cdn.example.org/two.png"
        assert client.get("/api/media", params={"url": url_one}, headers=HEADERS).status_code == 200
        time.sleep(0.01)
        assert client.get("/api/media", params={"url": url_two}, headers=HEADERS).status_code == 200

        cache_dir = service.data_dir / "media_cache"
        assert len(list((cache_dir / "objects").iterdir())) == 1
        assert len(list((cache_dir / "meta").iterdir())) == 1

        # The evicted first URL is fetched again; the second stays cached.
        before = len(requests)
        again = client.get("/api/media", params={"url": url_one}, headers=HEADERS)
        assert again.status_code == 200
        assert again.headers["x-scout-media-cache"] == "miss"
        assert len(requests) == before + 1


def test_media_proxy_rejects_decode_size_without_content_length(tmp_path: Path) -> None:
    proxy = MediaProxy(
        tmp_path / "media-proxy-unit",
        max_bytes=16,
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    200,
                    headers={"content-type": "image/png"},
                    content=b"\x89PNG\r\n\x1a\n" + b"x" * 64,
                )
            )
        ),
        resolver=_resolver,
    )
    try:
        proxy.fetch("https://cdn.example.org/avatar.png")
        raise AssertionError("oversized response should be rejected")
    except MediaProxyError as exc:
        assert "maximum size" in str(exc)


def _spawn(target: Callable[[], object]) -> tuple[threading.Thread, dict[str, object]]:
    outcome: dict[str, object] = {}

    def runner() -> None:
        try:
            outcome["value"] = target()
        except Exception as exc:
            outcome["error"] = exc

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    return thread, outcome


def test_media_proxy_slow_fetch_does_not_block_cache_hit_or_unrelated_url(
    tmp_path: Path,
) -> None:
    slow_started = threading.Event()
    release_slow = threading.Event()
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if request.url.path == "/slow.png":
            slow_started.set()
            release_slow.wait(5)
            return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)
        if request.url.path == "/other.png":
            return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG_TWO)
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = MediaProxy(
        tmp_path / "concurrency",
        max_cache_bytes=4096,
        client=http_client,
        resolver=_resolver,
    )
    try:
        cached_url = "https://cdn.example.org/cached.png"
        assert proxy.fetch(cached_url).from_cache is False

        slow_thread, slow_outcome = _spawn(lambda: proxy.fetch("https://cdn.example.org/slow.png"))
        try:
            assert slow_started.wait(2.0), "slow fetch never started"

            cached_thread, cached_outcome = _spawn(lambda: proxy.fetch(cached_url))
            cached_thread.join(timeout=1.0)
            assert not cached_thread.is_alive(), "cache hit was blocked by slow fetch"
            assert "error" not in cached_outcome
            cached_result = cached_outcome["value"]
            assert isinstance(cached_result, MediaResult)
            assert cached_result.from_cache is True
            assert cached_result.content == PNG

            other_thread, other_outcome = _spawn(
                lambda: proxy.fetch("https://cdn.example.org/other.png")
            )
            other_thread.join(timeout=1.0)
            assert not other_thread.is_alive(), "unrelated URL was blocked by slow fetch"
            assert "error" not in other_outcome
            other_result = other_outcome["value"]
            assert isinstance(other_result, MediaResult)
            assert other_result.from_cache is False
            assert other_result.content == PNG_TWO
        finally:
            release_slow.set()
            slow_thread.join(timeout=2.0)

        assert "error" not in slow_outcome
        slow_result = slow_outcome["value"]
        assert isinstance(slow_result, MediaResult)
        assert slow_result.content == PNG
    finally:
        proxy.close()
        http_client.close()


def test_media_proxy_same_url_fetch_coalesces(tmp_path: Path) -> None:
    calls = {"count": 0}
    started = threading.Event()
    release = threading.Event()

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        started.set()
        release.wait(5)
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = MediaProxy(
        tmp_path / "coalesce",
        client=http_client,
        resolver=_resolver,
    )
    try:
        url = "https://cdn.example.org/shared.png"
        first_thread, first_outcome = _spawn(lambda: proxy.fetch(url))
        assert started.wait(2.0), "first fetch never started"
        second_thread, second_outcome = _spawn(lambda: proxy.fetch(url))
        time.sleep(0.05)
        release.set()
        first_thread.join(timeout=2.0)
        second_thread.join(timeout=2.0)
        assert not first_thread.is_alive()
        assert not second_thread.is_alive()
        assert "error" not in first_outcome
        assert "error" not in second_outcome
        assert calls["count"] == 1
        first_result = first_outcome["value"]
        second_result = second_outcome["value"]
        assert isinstance(first_result, MediaResult)
        assert isinstance(second_result, MediaResult)
        assert {first_result.from_cache, second_result.from_cache} == {False, True}
        assert first_result.content == PNG
        assert second_result.content == PNG
    finally:
        release.set()
        proxy.close()
        http_client.close()


def test_media_proxy_cache_hit_skips_dns_metadata_rewrite_and_content_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    resolve_calls: list[tuple[str, int]] = []
    calls = {"count": 0}

    def resolver(host: str, port: int) -> list[str]:
        resolve_calls.append((host, port))
        return _resolver(host, port)

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = MediaProxy(tmp_path / "cache-hit", client=http_client, resolver=resolver)
    try:
        url = "https://cdn.example.org/avatar.png"
        first = proxy.fetch(url)
        assert first.from_cache is False
        assert calls["count"] == 1
        assert resolve_calls == [("cdn.example.org", 443)]

        meta_files = list(proxy.meta_dir.glob("*.json"))
        assert len(meta_files) == 1
        meta_path = meta_files[0]
        meta_before = meta_path.read_bytes()
        meta_stat_before = meta_path.stat()

        original_sha256 = hashlib.sha256
        content_hashes: list[bytes] = []

        def counting_sha256(data: bytes = b"") -> object:
            if data == PNG:
                content_hashes.append(data)
            return original_sha256(data)

        monkeypatch.setattr(hashlib, "sha256", counting_sha256)
        second = proxy.fetch(url)
        assert second.from_cache is True
        assert second.content == PNG
        assert calls["count"] == 1
        assert resolve_calls == [("cdn.example.org", 443)]
        assert content_hashes == []
        assert meta_path.read_bytes() == meta_before
        assert meta_path.stat().st_mtime_ns == meta_stat_before.st_mtime_ns
    finally:
        proxy.close()
        http_client.close()


def test_media_proxy_redirect_validates_and_resolves_once_per_hop(tmp_path: Path) -> None:
    resolve_calls: list[tuple[str, int]] = []
    requests: list[str] = []

    def resolver(host: str, port: int) -> list[str]:
        resolve_calls.append((host, port))
        return _resolver(host, port)

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        if request.url.path == "/redirect.png":
            return httpx.Response(302, headers={"location": "/final.png"})
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = MediaProxy(tmp_path / "redirect", client=http_client, resolver=resolver)
    try:
        result = proxy.fetch("https://cdn.example.org/redirect.png")
        assert result.content == PNG
        assert len(requests) == 2
        assert resolve_calls == [("cdn.example.org", 443), ("cdn.example.org", 443)]
    finally:
        proxy.close()
        http_client.close()


def test_media_proxy_cache_hit_integrity_detects_tampered_object(tmp_path: Path) -> None:
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = MediaProxy(tmp_path / "integrity", client=http_client, resolver=_resolver)
    try:
        url = "https://cdn.example.org/avatar.png"
        first = proxy.fetch(url)
        assert first.from_cache is False
        object_path = proxy.objects_dir / first.sha256
        object_path.write_bytes(PNG_TWO + b"tampered")

        second = proxy.fetch(url)
        assert second.from_cache is False
        assert second.content == PNG
        assert calls["count"] == 2
    finally:
        proxy.close()
        http_client.close()


def test_media_proxy_cache_hit_promotes_lru_without_metadata_rewrite(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        content = PNG if request.url.path.endswith("/one.png") else PNG_TWO
        return httpx.Response(200, headers={"content-type": "image/png"}, content=content)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = MediaProxy(
        tmp_path / "lru-hit",
        max_cache_bytes=len(PNG) * 2,
        client=http_client,
        resolver=_resolver,
    )
    try:
        url_one = "https://cdn.example.org/one.png"
        url_two = "https://cdn.example.org/two.png"
        url_three = "https://cdn.example.org/three.png"
        assert proxy.fetch(url_one).from_cache is False
        time.sleep(0.01)
        assert proxy.fetch(url_two).from_cache is False
        meta_one = proxy._meta_path(url_one)
        meta_one_before = meta_one.read_bytes()
        assert proxy.fetch(url_one).from_cache is True
        assert meta_one.read_bytes() == meta_one_before

        assert proxy.fetch(url_three).from_cache is False
        assert proxy._meta_path(url_one).exists()
        assert not proxy._meta_path(url_two).exists()
        assert proxy._meta_path(url_three).exists()
    finally:
        proxy.close()
        http_client.close()


def test_media_proxy_eviction_large_shared_digest_cache(tmp_path: Path) -> None:
    count = 300
    data_dir = tmp_path / "eviction-stress"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    populate = MediaProxy(
        data_dir,
        max_cache_bytes=len(PNG) * (count + 10),
        client=http_client,
        resolver=_resolver,
    )
    try:
        for index in range(count):
            populate.fetch(f"https://cdn.example.org/image-{index}.png")
    finally:
        populate.close()

    cache_dir = data_dir / "media_cache"
    assert len(list((cache_dir / "meta").glob("*.json"))) == count
    assert len(list((cache_dir / "objects").iterdir())) == 1

    trim = MediaProxy(
        data_dir,
        max_cache_bytes=len(PNG) * 3,
        client=http_client,
        resolver=_resolver,
    )
    try:
        started = time.monotonic()
        result = trim.fetch("https://cdn.example.org/new.png")
        elapsed = time.monotonic() - started
        assert result.from_cache is False
        assert elapsed < 5.0
    finally:
        trim.close()
        http_client.close()

    assert len(list((cache_dir / "meta").glob("*.json"))) == 3
    assert len(list((cache_dir / "objects").iterdir())) == 1


def test_media_proxy_first_cache_hit_does_not_scan_all_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    data_dir = tmp_path / "lazy-index"
    populate = MediaProxy(
        data_dir,
        max_cache_bytes=1024 * 1024,
        client=http_client,
        resolver=_resolver,
    )
    try:
        cached_url = "https://cdn.example.org/image-42.png"
        for index in range(60):
            populate.fetch(f"https://cdn.example.org/image-{index}.png")
    finally:
        populate.close()

    fresh = MediaProxy(
        data_dir,
        max_cache_bytes=1024 * 1024,
        client=http_client,
        resolver=_resolver,
    )
    meta_reads: list[str] = []
    original_read_text = Path.read_text

    def counting_read_text(self: Path, *args: object, **kwargs: object) -> str:
        if self.parent == fresh.meta_dir:
            meta_reads.append(self.name)
        return original_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_text", counting_read_text)
    try:
        calls["count"] = 0
        result = fresh.fetch(cached_url)
        assert result.from_cache is True
        assert result.content == PNG
        assert calls["count"] == 0
        assert len(meta_reads) <= 1
    finally:
        fresh.close()
        http_client.close()


def test_media_proxy_concurrent_cache_hits_do_not_serialize_on_url_flight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = MediaProxy(tmp_path / "parallel-hits", client=http_client, resolver=_resolver)
    try:
        url = "https://cdn.example.org/parallel.png"
        assert proxy.fetch(url).from_cache is False
        barrier = threading.Barrier(2)
        original_cache_read = proxy._cache_read

        def synchronized_read(target_url: str) -> MediaResult | None:
            barrier.wait(timeout=2.0)
            return original_cache_read(target_url)

        monkeypatch.setattr(proxy, "_cache_read", synchronized_read)
        first_thread, first_outcome = _spawn(lambda: proxy.fetch(url))
        second_thread, second_outcome = _spawn(lambda: proxy.fetch(url))
        first_thread.join(timeout=2.0)
        second_thread.join(timeout=2.0)
        assert not first_thread.is_alive()
        assert not second_thread.is_alive()
        assert "error" not in first_outcome
        assert "error" not in second_outcome
        first_result = first_outcome["value"]
        second_result = second_outcome["value"]
        assert isinstance(first_result, MediaResult)
        assert isinstance(second_result, MediaResult)
        assert first_result.from_cache is True
        assert second_result.from_cache is True
    finally:
        proxy.close()
        http_client.close()


def test_media_proxy_flushes_dirty_last_accessed_periodically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    proxy = MediaProxy(tmp_path / "periodic-flush", client=http_client, resolver=_resolver)
    try:
        url = "https://cdn.example.org/periodic.png"
        proxy.fetch(url)
        writes = 0
        original_write = MediaProxy._atomic_write_text

        def counted_write(path: Path, text: str) -> None:
            nonlocal writes
            writes += 1
            original_write(path, text)

        monkeypatch.setattr(MediaProxy, "_atomic_write_text", staticmethod(counted_write))
        monkeypatch.setattr(media_mod, "_DIRTY_FLUSH_THRESHOLD", 4)
        for _ in range(3):
            assert proxy.fetch(url).from_cache is True
        assert writes == 0
        assert proxy._dirty_keys
        assert proxy.fetch(url).from_cache is True
        assert writes >= 1
        assert not proxy._dirty_keys
    finally:
        proxy.close()
        http_client.close()


def test_media_proxy_validates_and_records_optional_case_ownership(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    with make_client(tmp_path, handler) as (client, service, requests):
        case = service.create_case(
            title="Owned media case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        other_case = service.create_case(
            title="Other media case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        evidence = _seed_evidence(service, case.id, "owned")
        other_evidence = _seed_evidence(service, other_case.id, "other")

        def meta_for(url: str) -> dict[str, object]:
            key = service.media_proxy._meta_key(url)
            return cast(
                dict[str, object],
                json.loads(
                    (service.data_dir / "media_cache" / "meta" / f"{key}.json").read_text(
                        encoding="utf-8"
                    )
                ),
            )

        owned_url = "https://cdn.example.org/owned.png?marker=both"
        response = client.get(
            "/api/media",
            params={"url": owned_url, "case_id": case.id, "evidence_id": evidence.id},
            headers=HEADERS,
        )
        assert response.status_code == 200, response.text
        metadata = meta_for(owned_url)
        assert metadata["case_ids"] == [case.id]
        assert metadata["evidence_ids"] == [evidence.id]

        case_only_url = "https://cdn.example.org/owned.png?marker=case"
        response = client.get(
            "/api/media",
            params={"url": case_only_url, "case_id": case.id},
            headers=HEADERS,
        )
        assert response.status_code == 200, response.text
        metadata = meta_for(case_only_url)
        assert metadata["case_ids"] == [case.id]
        assert "evidence_ids" not in metadata

        evidence_only_url = "https://cdn.example.org/owned.png?marker=evidence"
        response = client.get(
            "/api/media",
            params={"url": evidence_only_url, "evidence_id": evidence.id},
            headers=HEADERS,
        )
        assert response.status_code == 200, response.text
        metadata = meta_for(evidence_only_url)
        assert metadata["case_ids"] == [case.id]
        assert metadata["evidence_ids"] == [evidence.id]

        calls_before = len(requests)
        invalid_requests = [
            ({"url": owned_url, "case_id": "case_missing"}, 404),
            ({"url": owned_url, "case_id": "../invalid"}, 400),
            ({"url": owned_url, "case_id": ""}, 400),
            ({"url": owned_url, "case_id": case.id, "evidence_id": ""}, 400),
            ({"url": owned_url, "case_id": case.id, "evidence_id": "evi_missing"}, 404),
            (
                {
                    "url": owned_url,
                    "case_id": case.id,
                    "evidence_id": other_evidence.id,
                },
                404,
            ),
            ({"url": owned_url, "evidence_id": "evi_missing"}, 404),
        ]
        for params, expected_status in invalid_requests:
            invalid = client.get("/api/media", params=params, headers=HEADERS)
            assert invalid.status_code == expected_status, (params, invalid.text)
        assert len(requests) == calls_before


def test_media_ownership_resolution_pins_store_across_lru_eviction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "image/png"}, content=PNG)

    with make_client(tmp_path, handler) as (client, service, _requests):
        case = service.create_case(
            title="Owned media eviction",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        evidence = _seed_evidence(service, case.id, "eviction")
        target_store = service.manager.get_store(case.id)
        original_get_evidence = target_store.get_evidence
        evicted = False

        def evicting_get_evidence(evidence_id: str) -> EvidenceRecord | None:
            nonlocal evicted
            if not evicted:
                evicted = True
                for index in range(_STORE_CACHE_LIMIT + 2):
                    service.manager.create_case(
                        title=f"Media ownership evictor {index}",
                        question="q",
                        selector="@demo",
                        scope="s",
                        authorization="a",
                    )
            return original_get_evidence(evidence_id)

        monkeypatch.setattr(target_store, "get_evidence", evicting_get_evidence)
        url = "https://cdn.example.org/owned.png"
        response = client.get(
            "/api/media",
            params={"url": url, "case_id": case.id, "evidence_id": evidence.id},
            headers=HEADERS,
        )
        assert response.status_code == 200, response.text
        assert response.content == PNG
        assert evicted is True
        assert target_store.closed
        assert target_store.pin_count == 0
        assert all(store.pin_count == 0 for store in service.manager._stores.values())
        key = service.media_proxy._meta_key(url)
        metadata = json.loads(
            (service.data_dir / "media_cache" / "meta" / f"{key}.json").read_text(encoding="utf-8")
        )
        assert metadata["case_ids"] == [case.id]
        assert metadata["evidence_ids"] == [evidence.id]
