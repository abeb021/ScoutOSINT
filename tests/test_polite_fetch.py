from __future__ import annotations

import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from scout.security.safe_xml import SafeXMLError, parse_xml_bytes
from scout.web_tools import WebFetcher, WebToolError
from scout.web_tools.fetch import LANE_CRAWL, LANE_DIRECT

PUBLIC_IP = "93.184.216.34"


def _make_client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _public_resolver(hostname: str) -> list[str]:
    assert hostname
    return [PUBLIC_IP]


def test_crawl_lane_obeys_robots_and_direct_lane_does_not() -> None:
    paths: list[str] = []
    const_robots = (
        "User-agent: ScoutOSINT\n"
        "Disallow: /private\n"
        "Allow: /private/public\n"
        "User-agent: *\n"
        "Disallow: /\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text=const_robots, headers={"Content-Type": "text/plain"})
        return httpx.Response(200, text=f"<html><body><p>page {request.url.path}</p></body></html>")

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        min_interval=0,
    )
    with pytest.raises(WebToolError, match=r"robots\.txt"):
        fetcher.fetch("https://public.example/private/page", lane=LANE_CRAWL)
    assert paths == ["/robots.txt"]

    allowed = fetcher.fetch("https://public.example/private/public", lane=LANE_CRAWL)
    assert "page /private/public" in allowed["text"]
    assert paths == ["/robots.txt", "/private/public"]

    with pytest.raises(WebToolError, match=r"robots\.txt"):
        fetcher.fetch("https://public.example/private/other", lane=LANE_CRAWL)
    assert paths == ["/robots.txt", "/private/public"]

    direct = fetcher.fetch("https://public.example/private/page", lane=LANE_DIRECT)
    assert "page /private/page" in direct["text"]
    assert paths == ["/robots.txt", "/private/public", "/private/page"]


def test_robots_selection_uses_specific_agent_then_wildcard() -> None:
    robots = (
        "User-agent: OtherBot\n"
        "Disallow: /\n"
        "\n"
        "User-agent: *\n"
        "Disallow: /blocked\n"
        "Allow: /blocked/open\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text=robots)
        return httpx.Response(200, text=f"<p>{request.url.path}</p>")

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        min_interval=0,
    )
    with pytest.raises(WebToolError, match=r"blocked by robots\.txt"):
        fetcher.fetch("https://robots.example/blocked/page", lane=LANE_CRAWL)
    opened = fetcher.fetch("https://robots.example/blocked/open", lane=LANE_CRAWL)
    assert "blocked/open" in opened["text"]
    allowed = fetcher.fetch("https://robots.example/elsewhere", lane=LANE_CRAWL)
    assert "elsewhere" in allowed["text"]


def test_missing_or_unreachable_robots_allows_crawl_fetch() -> None:
    calls: list[str] = []

    def missing_handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.url.host}{request.url.path}")
        if request.url.path == "/robots.txt":
            return httpx.Response(404, text="missing")
        return httpx.Response(200, text="<p>reachable</p>")

    fetcher = WebFetcher(
        client=_make_client(missing_handler),
        resolver=_public_resolver,
        min_interval=0,
    )
    result = fetcher.fetch("https://missing.example/page", lane=LANE_CRAWL)
    assert "reachable" in result["text"]
    assert calls.count("missing.example/robots.txt") == 1

    def failing_handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.url.host}{request.url.path}")
        if request.url.path == "/robots.txt":
            raise httpx.ConnectError("robots unreachable", request=request)
        return httpx.Response(200, text="<p>still reachable</p>")

    down_fetcher = WebFetcher(
        client=_make_client(failing_handler),
        resolver=_public_resolver,
        min_interval=0,
    )
    down = down_fetcher.fetch("https://down.example/page", lane=LANE_CRAWL)
    assert "still reachable" in down["text"]
    assert calls.count("down.example/robots.txt") == 1


def test_injected_robots_fetcher_is_cached_and_enforced() -> None:
    robots_urls: list[str] = []

    def robots_fetcher(url: str) -> str:
        robots_urls.append(url)
        return "User-agent: ScoutOSINT\nDisallow: /secret\n"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path != "/robots.txt"
        return httpx.Response(200, text=f"<p>{request.url.path}</p>")

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        min_interval=0,
        robots_fetcher=robots_fetcher,
    )
    with pytest.raises(WebToolError, match=r"blocked by robots\.txt"):
        fetcher.fetch("https://injected.example/secret", lane=LANE_CRAWL)
    allowed = fetcher.fetch("https://injected.example/open", lane=LANE_CRAWL)
    assert "open" in allowed["text"]
    assert robots_urls == ["https://injected.example/robots.txt"]


def test_robots_cache_is_thread_safe_and_bounded() -> None:
    lock = threading.Lock()
    robots_calls = 0
    page_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal robots_calls, page_calls
        if request.url.path == "/robots.txt":
            with lock:
                robots_calls += 1
            time.sleep(0.05)
            return httpx.Response(200, text="User-agent: *\nAllow: /\n" + "#" * 500_000)
        with lock:
            page_calls += 1
        return httpx.Response(200, text=f"<p>{request.url.path}</p>")

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        min_interval=0,
    )
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(
                lambda index: fetcher.fetch(
                    f"https://threaded.example/page-{index}", lane=LANE_CRAWL
                ),
                range(4),
            )
        )
    assert len(results) == 4
    assert all(result["status_code"] == 200 for result in results)
    assert robots_calls == 1
    assert page_calls == 4


def test_per_host_rate_limit_spaces_same_host_without_blocking_other_hosts() -> None:
    request_times: dict[str, list[float]] = {"a.example": [], "b.example": []}

    def handler(request: httpx.Request) -> httpx.Response:
        request_times[request.url.host].append(time.monotonic())
        return httpx.Response(200, text=f"<p>{request.url.path}</p>")

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        min_interval=0.2,
    )
    fetcher.fetch("https://a.example/one")
    fetcher.fetch("https://a.example/two")
    assert request_times["a.example"][1] - request_times["a.example"][0] >= 0.18

    started = time.monotonic()
    fetcher.fetch("https://b.example/one")
    elapsed = time.monotonic() - started
    assert elapsed < 0.15


def test_rate_limit_wait_respects_deadline() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, text="<p>ok</p>")

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        timeout=0.1,
        min_interval=1.0,
        cache_ttl=0,
    )
    fetcher.fetch("https://slow.example/one")
    started = time.monotonic()
    with pytest.raises(WebToolError, match="timed out"):
        fetcher.fetch("https://slow.example/two")
    assert time.monotonic() - started < 0.5
    assert calls == 1


def test_rate_limit_and_cache_environment_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCOUT_FETCH_MIN_INTERVAL_SECONDS", "0.35")
    monkeypatch.setenv("SCOUT_FETCH_CACHE_TTL_SECONDS", "5")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<p>ok</p>")

    fetcher = WebFetcher(client=_make_client(handler), resolver=_public_resolver)
    assert fetcher.min_interval == pytest.approx(0.35)
    assert fetcher.cache_ttl == pytest.approx(5.0)
    override = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        min_interval=0,
        cache_ttl=0,
    )
    assert override.min_interval == 0
    assert override.cache_ttl == 0
    with pytest.raises(ValueError, match="min_interval"):
        WebFetcher(client=_make_client(handler), resolver=_public_resolver, min_interval=-1)


def test_cache_hit_avoids_network_and_rate_limiter_and_returns_deep_copy() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(
            200,
            text='<html><body><p>cached</p><a href="/next">next</a></body></html>',
        )

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        timeout=0.5,
        min_interval=1.0,
    )
    first = fetcher.fetch("https://cache.example/page")
    assert first["links"] == ["https://cache.example/next"]
    first["links"].append("https://mutated.example/")
    started = time.monotonic()
    second = fetcher.fetch("https://cache.example/page")
    assert time.monotonic() - started < 0.2
    assert len(calls) == 1
    assert second["links"] == ["https://cache.example/next"]
    fetcher.fetch("HTTPS://CACHE.EXAMPLE/page")
    assert len(calls) == 1


def test_cache_skips_failures_and_supports_clear_eviction_and_ttl() -> None:
    attempts: list[str] = []

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        attempts.append(request.url.path)
        if attempts.count(request.url.path) == 1:
            return httpx.Response(500, text="boom")
        return httpx.Response(200, text="<p>ok</p>")

    flaky = WebFetcher(
        client=_make_client(flaky_handler),
        resolver=_public_resolver,
        min_interval=0,
    )
    with pytest.raises(WebToolError, match="HTTP error 500"):
        flaky.fetch("https://flaky.example/page")
    flaky.fetch("https://flaky.example/page")
    assert attempts == ["/page", "/page"]

    hits: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hits.append(request.url.path)
        return httpx.Response(200, text="<p>ok</p>")

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        min_interval=0,
        cache_ttl=0.05,
        cache_max_entries=2,
    )
    fetcher.fetch("https://ttl.example/one")
    fetcher.fetch("https://ttl.example/one")
    assert hits.count("/one") == 1
    fetcher.clear_cache()
    fetcher.fetch("https://ttl.example/one")
    assert hits.count("/one") == 2
    time.sleep(0.06)
    fetcher.fetch("https://ttl.example/one")
    assert hits.count("/one") == 3

    fetcher.clear_cache()
    fetcher.cache_ttl = 60.0
    fetcher.fetch("https://ttl.example/a")
    fetcher.fetch("https://ttl.example/b")
    fetcher.fetch("https://ttl.example/c")
    fetcher.fetch("https://ttl.example/a")
    fetcher.fetch("https://ttl.example/c")
    assert hits.count("/a") == 2
    assert hits.count("/c") == 1


def test_cache_is_lane_scoped_and_close_clears_it() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.url.path}:{request.headers.get('user-agent', '')}")
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(200, text="<p>scoped</p>")

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        min_interval=0,
    )
    fetcher.fetch("https://scope.example/page", lane=LANE_DIRECT)
    fetcher.fetch("https://scope.example/page", lane=LANE_DIRECT)
    assert calls == ["/page:ScoutOSINT/0.2 (+local-research-harness)"]
    fetcher.fetch("https://scope.example/page", lane=LANE_CRAWL)
    assert calls == [
        "/page:ScoutOSINT/0.2 (+local-research-harness)",
        "/robots.txt:ScoutOSINT/0.2 (+local-research-harness)",
        "/page:ScoutOSINT/0.2 (+local-research-harness)",
    ]
    fetcher.close()
    fetcher.fetch("https://scope.example/page", lane=LANE_DIRECT)
    assert len(calls) == 4


def test_script_fetch_uses_crawl_lane_and_robots_policy() -> None:
    html = (
        "<!doctype html><html><head><title>App</title>"
        '<script src="/static/app.js"></script></head>'
        '<body><div id="root"></div></body></html>'
    )
    script = 'const x={name:"Alice",role:"Security researcher"};'
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(request.url.path)
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /static/\n")
        if request.url.path == "/static/app.js":
            return httpx.Response(
                200,
                text=script,
                headers={"Content-Type": "application/javascript"},
            )
        return httpx.Response(200, text=html, headers={"Content-Type": "text/html"})

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        min_interval=0,
    )
    crawl = fetcher.fetch("https://spa.example/", lane=LANE_CRAWL)
    assert "/static/app.js" not in requested
    assert "extracted_from_scripts" not in crawl
    assert "script_sources" not in crawl

    direct = fetcher.fetch("https://spa.example/", lane=LANE_DIRECT)
    assert "/static/app.js" in requested
    assert direct["extracted_from_scripts"] is True
    assert direct["script_sources"] == ["https://spa.example/static/app.js"]


def test_safe_xml_parses_rss_and_atom() -> None:
    rss = b"""<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><title>Feed</title>
    <item><title>One</title><link>https://example.com/1</link></item>
    </channel></rss>"""
    root = parse_xml_bytes(rss)
    assert root.tag == "rss"
    assert root.find("./channel/title") is not None
    assert root.findtext("./channel/title") == "Feed"

    atom = b"""<feed xmlns="http://www.w3.org/2005/Atom">
    <title>Atom Feed</title><entry><title>Entry</title></entry></feed>"""
    atom_root = parse_xml_bytes(atom)
    assert atom_root.tag.endswith("feed")
    assert len(list(atom_root.iter())) == 4


@pytest.mark.parametrize(
    "payload",
    [
        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
        b"<!doctype foo><foo/>",
        b'<!ENTITY laugh "hahaha"><foo/>',
        b"<!ELEMENT foo ANY><foo/>",
        b"<!ATTLIST foo bar CDATA #IMPLIED><foo/>",
        b"""<!DOCTYPE lolz [
        <!ENTITY lol "lol">
        <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
        ]><lolz>&lol2;</lolz>""",
    ],
)
def test_safe_xml_rejects_doctype_entities_and_declarations(payload: bytes) -> None:
    with pytest.raises(SafeXMLError):
        parse_xml_bytes(payload)
    with pytest.raises(ValueError):
        parse_xml_bytes(payload)


def test_safe_xml_enforces_size_element_caps_and_rejects_malformed() -> None:
    with pytest.raises(SafeXMLError, match="maximum size"):
        parse_xml_bytes(b"<root>" + b"x" * 100 + b"</root>", max_bytes=32)
    many = b"<root>" + b"<item/>" * 10 + b"</root>"
    with pytest.raises(SafeXMLError, match="element count"):
        parse_xml_bytes(many, max_elements=5)
    with pytest.raises(SafeXMLError, match="invalid XML"):
        parse_xml_bytes(b"<root><unclosed></root>")
    assert isinstance(parse_xml_bytes(b"<root><item/></root>"), ET.Element)
