from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.media import MediaProxy, MediaProxyError
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService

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
