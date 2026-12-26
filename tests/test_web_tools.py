from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime
from typing import Any

import httpx
import pytest

from scout import __version__
from scout.web_mcp import server as web_server
from scout.web_tools import (
    USER_AGENT,
    WebFetcher,
    WebToolError,
    brave_search,
    duckduckgo_search,
    exa_search,
    github_user_profile,
    github_user_search,
    multi_search,
    serper_search,
    tavily_search,
    wikidata_entity,
    wikidata_search,
    wikipedia_search,
    wikipedia_summary,
)
from scout.web_tools.search import parse_duckduckgo_html, parse_exa_text

PUBLIC_IP = "93.184.216.34"


def _make_client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _public_resolver(hostname: str) -> list[str]:
    assert hostname
    return [PUBLIC_IP]


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://10.0.0.1/",
        "http://192.168.1.10/",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://0.0.0.0/",
        "http://localhost/",
        "http://printer.local/",
        "http://metadata.internal/",
        "http://resolver-private.test/",
        "file:///etc/passwd",
        "ftp://example.com/resource",
    ],
)
def test_fetch_blocks_private_local_and_non_http_without_network(url: str) -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, text="should not be reached")

    def resolver(hostname: str) -> list[str]:
        if hostname == "resolver-private.test":
            return ["10.0.0.5"]
        return [PUBLIC_IP]

    fetcher = WebFetcher(client=_make_client(handler), resolver=resolver)
    with pytest.raises(WebToolError):
        fetcher.fetch(url)
    assert called is False


def test_fetch_parses_html_follows_relative_redirect_and_validates_headers() -> None:
    seen: list[httpx.Request] = []
    body = """<!doctype html>
<html>
  <head>
    <title>  Example   Page </title>
    <meta name="description" content="A concise description">
    <style>body { color: red; }</style>
    <script>alert("hidden")</script>
  </head>
  <body>
    <h1>Headline</h1>
    <p>Visible <b>body</b> text.</p>
    <a href="/relative/path">Relative</a>
    <a href="https://other.example/page">Absolute</a>
    <a href="/relative/path">Duplicate</a>
    <a href="mailto:person@example.com">Mail</a>
    <a href="#fragment">Fragment</a>
  </body>
</html>
"""
    final_url = "https://public.example/final/index.html"

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "/final/index.html"})
        assert str(request.url) == final_url
        return httpx.Response(
            200,
            text=body,
            headers={"Content-Type": "text/html; charset=utf-8"},
        )

    fetcher = WebFetcher(client=_make_client(handler), resolver=_public_resolver)
    result = fetcher.fetch("https://public.example/start")

    assert len(seen) == 2
    assert seen[0].headers["user-agent"] == USER_AGENT
    assert seen[0].headers["user-agent"] == "ScoutOSINT/0.2 (+local-research-harness)"
    assert result["url"] == "https://public.example/start"
    assert result["final_url"] == final_url
    assert result["status_code"] == 200
    assert result["content_type"] == "text/html; charset=utf-8"
    assert result["title"] == "Example Page"
    assert result["description"] == "A concise description"
    assert "Headline" in result["text"]
    assert "Visible body text." in result["text"]
    assert "hidden" not in result["text"]
    assert "color: red" not in result["text"]
    assert result["links"] == [
        "https://public.example/relative/path",
        "https://other.example/page",
    ]
    assert result["truncated"] is False
    assert result["byte_length"] == len(body.encode("utf-8"))
    parsed_time = datetime.fromisoformat(result["fetched_at"])
    assert parsed_time.tzinfo is not None
    offset = parsed_time.utcoffset()
    assert offset is not None
    assert offset.total_seconds() == 0


def test_fetch_blocks_redirect_to_private_ip_and_enforces_redirect_limit() -> None:
    calls: list[str] = []

    def private_redirect(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/admin"})

    fetcher = WebFetcher(client=_make_client(private_redirect), resolver=_public_resolver)
    with pytest.raises(WebToolError, match="blocked"):
        fetcher.fetch("https://public.example/start")
    assert calls == ["https://public.example/start"]

    loop_calls = 0

    def redirect_loop(request: httpx.Request) -> httpx.Response:
        nonlocal loop_calls
        loop_calls += 1
        return httpx.Response(302, headers={"Location": "/next"})

    loop_fetcher = WebFetcher(client=_make_client(redirect_loop), resolver=_public_resolver)
    with pytest.raises(WebToolError, match="too many redirects"):
        loop_fetcher.fetch("https://public.example/start")
    assert loop_calls == 6


def test_fetch_enforces_max_bytes_text_limit_and_http_errors() -> None:
    payload = b"<html><body><p>" + b"A" * 5000 + b"</p></body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/missing":
            return httpx.Response(404, text="not found")
        if request.url.path == "/long-text":
            return httpx.Response(200, text="<p>" + "word " * 8000 + "</p>")
        return httpx.Response(200, content=payload, headers={"Content-Type": "text/html"})

    fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        max_bytes=120,
    )

    truncated = fetcher.fetch("https://public.example/page")
    assert truncated["truncated"] is True
    assert truncated["byte_length"] == 120

    with pytest.raises(WebToolError, match="HTTP error 404"):
        fetcher.fetch("https://public.example/missing")

    text_fetcher = WebFetcher(
        client=_make_client(handler),
        resolver=_public_resolver,
        max_bytes=2_000_000,
    )
    long_result = text_fetcher.fetch("https://public.example/long-text")
    assert len(long_result["text"]) <= 25_000
    assert long_result["truncated"] is True


def test_fetch_script_fallback_for_spa_and_hard_timeouts() -> None:
    html = """<!doctype html><html><head>
      <title>Albert Portfolio</title>
      <meta name="description" content="Albert — Go backend developer">
      <script defer src="/static/js/main.js"></script>
      <script src="https://other.example/tracker.js"></script>
    </head><body><div id="root"></div></body></html>"""
    script = 'const x={name:"Albert",role:"Backend developer",url:"https://t.me/abeb021"};'

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/static/js/main.js":
            return httpx.Response(
                200, text=script, headers={"Content-Type": "application/javascript"}
            )
        if request.url.path == "/slow":
            import time

            time.sleep(0.15)
            return httpx.Response(200, text="<html><body>late</body></html>")
        return httpx.Response(200, text=html, headers={"Content-Type": "text/html"})

    fetcher = WebFetcher(client=_make_client(handler), resolver=_public_resolver)
    result = fetcher.fetch("https://public.example/")
    assert result["title"] == "Albert Portfolio"
    assert "Albert — Go backend developer" in result["text"]
    assert "Backend developer" in result["text"]
    assert "https://t.me/abeb021" in result["links"]
    assert result["extracted_from_scripts"] is True
    assert result["script_sources"] == ["https://public.example/static/js/main.js"]

    slow = WebFetcher(client=_make_client(handler), resolver=_public_resolver, timeout=0.05)
    with pytest.raises(WebToolError, match="timed out"):
        slow.fetch("https://public.example/slow")


def test_default_dns_resolver_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket
    import time

    from scout.web_tools import fetch as fetch_module

    def slow_getaddrinfo(*_: Any, **__: Any) -> list[Any]:
        time.sleep(0.2)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)
    with pytest.raises(WebToolError, match="DNS resolution timed out"):
        fetch_module._default_resolver("slow.example", timeout=0.05)


def test_ddg_parser_and_search_via_mock_transport() -> None:
    sample = """
    <html><body>
      <div class="result results_links result--ad">
        <h2 class="result__title">
          <a class="result__a" href="//duckduckgo.com/y.js?ad_domain=ads.example">Ad title</a>
        </h2>
        <a class="result__snippet" href="https://duckduckgo.com/y.js">Buy now</a>
      </div>
      <div class="result results_links">
        <h2 class="result__title">
          <a rel="nofollow" class="result__a"
             href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Farticle%3Fa%3D1&amp;rut=abc">
            Example <b>Title</b>
          </a>
        </h2>
        <a class="result__snippet"
           href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Farticle">
          Snippet <b>text</b> here
        </a>
      </div>
      <div class="result results_links">
        <a class="result__a" href="https://second.example/path">Second Title</a>
        <div class="result__snippet">Second snippet</div>
      </div>
    </body></html>
    """
    parsed = parse_duckduckgo_html(sample)
    assert len(parsed) == 2
    assert parsed[0] == {
        "title": "Example Title",
        "url": "https://example.com/article?a=1",
        "snippet": "Snippet text here",
        "provider": "duckduckgo",
        "domain": "example.com",
    }
    assert parsed[1]["url"] == "https://second.example/path"
    assert parsed[1]["title"] == "Second Title"
    assert parsed[1]["snippet"] == "Second snippet"
    assert all("ads.example" not in item["url"] for item in parsed)

    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.host == "html.duckduckgo.com":
            return httpx.Response(200, text=sample)
        return httpx.Response(500, text="error")

    client = _make_client(handler)
    results = duckduckgo_search("example query", max_results=1, client=client)
    assert len(results) == 1
    assert results[0]["provider"] == "duckduckgo"
    assert len(requests) == 1
    assert requests[0].method in {"GET", "POST"}
    assert "Mozilla" in requests[0].headers["user-agent"]

    def error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    with pytest.raises(ValueError, match="HTTP 503"):
        duckduckgo_search("q", client=_make_client(error_handler))

    def challenge_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(202, text="<div class='anomaly-modal'>bots use DuckDuckGo too</div>")

    with pytest.raises(ValueError, match="anti-bot challenge"):
        duckduckgo_search("q", client=_make_client(challenge_handler))


def test_wikipedia_and_wikidata_providers_via_mock_transport() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        if request.url.host == "en.wikipedia.org" and request.url.path == "/w/api.php":
            return httpx.Response(
                200,
                json={
                    "query": {
                        "search": [
                            {
                                "title": "Ada Lovelace",
                                "pageid": 123,
                                "snippet": '<span class="searchmatch">Ada</span> &amp; engines',
                            }
                        ]
                    }
                },
            )
        if request.url.host == "en.wikipedia.org" and "page/summary/" in request.url.path:
            if "Missing" in request.url.path:
                return httpx.Response(404, json={"type": "not_found"})
            return httpx.Response(
                200,
                json={
                    "title": "Ada Lovelace",
                    "extract": "Ada Lovelace was a mathematician.",
                    "description": "English mathematician",
                    "pageid": 123,
                    "content_urls": {
                        "desktop": {"page": "https://en.wikipedia.org/wiki/Ada_Lovelace"}
                    },
                },
            )
        if request.url.host == "www.wikidata.org":
            if request.url.params.get("action") == "wbsearchentities":
                return httpx.Response(
                    200,
                    json={
                        "search": [
                            {
                                "id": "Q7259",
                                "label": "Ada Lovelace",
                                "description": "English mathematician",
                            }
                        ]
                    },
                )
            if request.url.params.get("action") == "wbgetentities":
                entity_id = request.url.params.get("ids", "")
                if entity_id == "Q_missing":
                    return httpx.Response(200, json={"entities": {entity_id: {"missing": ""}}})
                return httpx.Response(
                    200,
                    json={
                        "entities": {
                            entity_id: {
                                "labels": {"en": {"language": "en", "value": "Ada Lovelace"}},
                                "descriptions": {
                                    "en": {"language": "en", "value": "English mathematician"}
                                },
                                "aliases": {
                                    "en": [
                                        {"language": "en", "value": "Augusta Ada King"},
                                        {"language": "en", "value": "Ada"},
                                    ]
                                },
                                "claims": {"P31": [], "P21": []},
                            }
                        }
                    },
                )
        return httpx.Response(404, json={"error": "not found"})

    client = _make_client(handler)

    wiki_results = wikipedia_search("Ada Lovelace", max_results=3, client=client)
    assert len(wiki_results) == 1
    assert wiki_results[0]["title"] == "Ada Lovelace"
    assert wiki_results[0]["pageid"] == 123
    assert wiki_results[0]["snippet"] == "Ada & engines"
    assert wiki_results[0]["url"] == "https://en.wikipedia.org/wiki/Ada_Lovelace"
    assert wiki_results[0]["provider"] == "wikipedia"
    assert wiki_results[0]["domain"] == "en.wikipedia.org"
    wiki_request = captured[0]
    assert wiki_request.url.params["action"] == "query"
    assert wiki_request.url.params["list"] == "search"
    assert wiki_request.url.params["srsearch"] == "Ada Lovelace"
    assert wiki_request.url.params["format"] == "json"

    summary = wikipedia_summary("Ada Lovelace", client=client)
    assert summary == {
        "title": "Ada Lovelace",
        "extract": "Ada Lovelace was a mathematician.",
        "description": "English mathematician",
        "url": "https://en.wikipedia.org/wiki/Ada_Lovelace",
        "pageid": 123,
    }
    with pytest.raises(ValueError):
        wikipedia_summary("Missing Page", client=client)

    wd_results = wikidata_search("Ada Lovelace", max_results=2, client=client)
    assert len(wd_results) == 1
    assert wd_results[0]["id"] == "Q7259"
    assert wd_results[0]["label"] == "Ada Lovelace"
    assert wd_results[0]["description"] == "English mathematician"
    assert wd_results[0]["url"] == "https://www.wikidata.org/wiki/Q7259"
    assert wd_results[0]["provider"] == "wikidata"

    entity = wikidata_entity("Q7259", client=client)
    assert entity["id"] == "Q7259"
    assert entity["label"] == "Ada Lovelace"
    assert entity["description"] == "English mathematician"
    assert entity["aliases"] == ["Augusta Ada King", "Ada"]
    assert entity["url"] == "https://www.wikidata.org/wiki/Q7259"
    assert entity["claims_count"] == 2
    with pytest.raises(ValueError, match="missing"):
        wikidata_entity("Q_missing", client=client)


def test_paid_search_providers_headers_payloads_and_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.host == "api.tavily.com":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "title": "Tavily Result",
                            "url": "https://tavily.example/page",
                            "content": "Tavily snippet",
                        }
                    ]
                },
            )
        if request.url.host == "api.search.brave.com":
            return httpx.Response(
                200,
                json={
                    "web": {
                        "results": [
                            {
                                "title": "Brave Result",
                                "url": "https://brave.example/page",
                                "description": "Brave snippet",
                            }
                        ]
                    }
                },
            )
        if request.url.host == "google.serper.dev":
            return httpx.Response(
                200,
                json={
                    "organic": [
                        {
                            "title": "Serper Result",
                            "link": "https://serper.example/page",
                            "snippet": "Serper snippet",
                        }
                    ]
                },
            )
        return httpx.Response(404, text="unexpected host")

    client = _make_client(handler)
    monkeypatch.setenv("TAVILY_API_KEY", "tavily-env-key")

    tavily = tavily_search("query tv", max_results=3, client=client)
    brave = brave_search("query br", max_results=4, api_key="brave-key", client=client)
    serper = serper_search("query se", max_results=5, api_key="serper-key", client=client)

    assert tavily[0]["provider"] == "tavily"
    assert tavily[0]["snippet"] == "Tavily snippet"
    assert tavily[0]["domain"] == "tavily.example"
    assert brave[0]["provider"] == "brave"
    assert brave[0]["domain"] == "brave.example"
    assert serper[0]["provider"] == "serper"
    assert serper[0]["snippet"] == "Serper snippet"

    tavily_request = next(r for r in requests if r.url.host == "api.tavily.com")
    assert tavily_request.method == "POST"
    assert tavily_request.headers["authorization"] == "Bearer tavily-env-key"
    tavily_payload = json.loads(tavily_request.content.decode("utf-8"))
    assert tavily_payload["query"] == "query tv"
    assert tavily_payload["max_results"] == 3
    assert tavily_payload["api_key"] == "tavily-env-key"

    brave_request = next(r for r in requests if r.url.host == "api.search.brave.com")
    assert brave_request.method == "GET"
    assert brave_request.headers["x-subscription-token"] == "brave-key"
    assert brave_request.url.params["q"] == "query br"
    assert brave_request.url.params["count"] == "4"

    serper_request = next(r for r in requests if r.url.host == "google.serper.dev")
    assert serper_request.method == "POST"
    assert serper_request.headers["x-api-key"] == "serper-key"
    serper_payload = json.loads(serper_request.content.decode("utf-8"))
    assert serper_payload == {"q": "query se", "num": 5}

    monkeypatch.delenv("TAVILY_API_KEY", raising=False)
    with pytest.raises(ValueError, match="TAVILY_API_KEY"):
        tavily_search("q", client=client)


def test_github_user_search_and_profile_via_mock_transport() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == "/search/users":
            return httpx.Response(
                200,
                json={
                    "total_count": 1,
                    "items": [
                        {
                            "login": "octocat",
                            "id": 1,
                            "html_url": "https://github.com/octocat",
                            "type": "User",
                        }
                    ],
                },
            )
        if request.url.path == "/users/octocat":
            return httpx.Response(
                200,
                json={
                    "login": "octocat",
                    "name": "The Octocat",
                    "bio": "A cat",
                    "company": "GitHub",
                    "location": "San Francisco",
                    "blog": "https://example.com",
                    "html_url": "https://github.com/octocat",
                    "public_repos": 8,
                    "created_at": "2011-01-25T18:44:36Z",
                },
            )
        if request.url.path == "/users/missing":
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(404, json={"message": "Not Found"})

    client = _make_client(handler)
    search_result = github_user_search("octo", client=client)
    assert search_result["query"] == "octo"
    assert search_result["total_count"] == 1
    assert len(search_result["results"]) == 1
    item = search_result["results"][0]
    assert item["login"] == "octocat"
    assert item["url"] == "https://github.com/octocat"
    assert item["provider"] == "github"
    assert item["domain"] == "github.com"
    assert requests[0].headers["user-agent"] == USER_AGENT
    assert "github" in requests[0].headers["accept"].lower()
    assert requests[0].url.params["q"] == "octo"

    profile = github_user_profile("octocat", client=client)
    assert profile == {
        "login": "octocat",
        "name": "The Octocat",
        "bio": "A cat",
        "company": "GitHub",
        "location": "San Francisco",
        "blog": "https://example.com",
        "html_url": "https://github.com/octocat",
        "public_repos": 8,
        "created_at": "2011-01-25T18:44:36Z",
    }
    with pytest.raises(ValueError, match="HTTP 404"):
        github_user_profile("missing", client=client)


def test_exa_search_calls_keyless_mcp_and_parses_results() -> None:
    seen: list[dict[str, Any]] = []
    exa_text = (
        "Title: First Result\n"
        "URL: https://example.com/first\n"
        "Published: 2026-01-02T00:00:00Z\n"
        "Author: Alice\n"
        "Highlights:\n"
        "# Heading\nFirst **body** text.\n\n---\n\n"
        "Title: Second Result\n"
        "URL: https://example.com/second\n"
        "Published: N/A\n"
        "Author: N/A\n"
        "Highlights:\nSecond body.\n"
    )
    sse_body = (
        "event: message\n"
        "data: "
        + json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"content": [{"type": "text", "text": exa_text}]},
            }
        )
        + "\n\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content.decode()))
        return httpx.Response(
            200,
            text=sse_body,
            headers={"Content-Type": "text/event-stream"},
        )

    results = exa_search("example query", max_results=2, client=_make_client(handler))
    assert seen == [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "web_search_exa",
                "arguments": {"query": "example query", "numResults": 2},
            },
        }
    ]
    assert results == [
        {
            "title": "First Result",
            "url": "https://example.com/first",
            "snippet": "# Heading First **body** text.",
            "provider": "exa",
            "domain": "example.com",
            "published_at": "2026-01-02T00:00:00Z",
            "author": "Alice",
        },
        {
            "title": "Second Result",
            "url": "https://example.com/second",
            "snippet": "Second body.",
            "provider": "exa",
            "domain": "example.com",
        },
    ]

    assert parse_exa_text(exa_text)[1]["url"] == "https://example.com/second"


def test_exa_search_surfaces_rate_limit_and_mcp_errors() -> None:
    def rate_limited(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, text="slow down")

    with pytest.raises(ValueError, match=r"HTTP 429 \(rate limited\)"):
        exa_search("q", client=_make_client(rate_limited))

    def tool_error(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [{"type": "text", "text": "Rate limited by Exa API."}],
                    "isError": True,
                },
            },
        )

    with pytest.raises(ValueError, match="Rate limited by Exa API"):
        exa_search("q", client=_make_client(tool_error))

    def jsonrpc_error(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": 1, "error": {"message": "bad request"}},
        )

    with pytest.raises(ValueError, match="bad request"):
        exa_search("q", client=_make_client(jsonrpc_error))


def test_multi_search_dedupes_limits_results_and_collects_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str, int]] = []

    def fake_duckduckgo(
        query: str,
        max_results: int = 8,
        client: httpx.Client | None = None,
        timeout: float = 15.0,
    ) -> list[dict[str, Any]]:
        calls.append(("duckduckgo", query, max_results))
        return [
            {
                "title": "First",
                "url": "https://example.com/page/",
                "snippet": "First snippet",
                "provider": "duckduckgo",
                "domain": "example.com",
            }
        ]

    def fake_wikipedia(
        query: str,
        max_results: int = 8,
        client: httpx.Client | None = None,
        language: str = "en",
        timeout: float = 15.0,
    ) -> list[dict[str, Any]]:
        calls.append(("wikipedia", query, max_results))
        return [
            {
                "title": "Duplicate URL",
                "url": "https://example.com/page",
                "snippet": "Duplicate snippet",
                "provider": "wikipedia",
                "domain": "example.com",
            },
            {
                "title": "Second",
                "url": "http://second.example:80/x",
                "snippet": "Second snippet",
                "provider": "wikipedia",
                "domain": "second.example",
            },
        ]

    def fake_wikidata(
        query: str,
        max_results: int = 8,
        client: httpx.Client | None = None,
        language: str = "en",
        timeout: float = 15.0,
    ) -> list[dict[str, Any]]:
        raise RuntimeError("wikidata unavailable")

    monkeypatch.setattr("scout.web_tools.search.duckduckgo_search", fake_duckduckgo)
    monkeypatch.setattr("scout.web_tools.search.wikipedia_search", fake_wikipedia)
    monkeypatch.setattr("scout.web_tools.search.wikidata_search", fake_wikidata)

    output = multi_search(
        "query",
        providers="duckduckgo,wikipedia,wikidata,unknown",
        max_results=2,
    )
    assert output["query"] == "query"
    assert output["providers"] == ["duckduckgo", "wikipedia", "wikidata"]
    assert len(output["results"]) == 2
    assert output["results"][0]["title"] == "First"
    assert output["results"][0]["url"] == "https://example.com/page/"
    assert output["results"][1]["title"] == "Second"
    assert output["results"][1]["url"] == "http://second.example:80/x"
    assert output["errors"] == [
        {"provider": "wikidata", "error": "wikidata unavailable"},
        {"provider": "unknown", "error": "unknown provider: unknown"},
    ]
    assert ("duckduckgo", "query", 2) in calls
    assert ("wikipedia", "query", 2) in calls


def test_mcp_server_initialize_list_and_tool_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert (
        web_server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    )
    init_response = web_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05"},
        }
    )
    assert init_response is not None
    assert init_response["result"]["protocolVersion"] == "2024-11-05"
    assert init_response["result"]["capabilities"] == {"tools": {}}
    assert init_response["result"]["serverInfo"] == {
        "name": "scout-web-mcp",
        "version": __version__,
    }

    ping = web_server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping is not None
    assert ping["result"] == {}

    listed = web_server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert listed is not None
    tools = listed["result"]["tools"]
    names = {tool["name"] for tool in tools}
    assert names == {
        "web_search",
        "web_fetch",
        "wikipedia_search",
        "wikipedia_summary",
        "wikidata_search",
        "wikidata_entity",
        "github_user_search",
        "github_user_profile",
        "certificate_transparency",
        "wayback_snapshots",
        "ip_exposure_profile",
        "rdap_ip_lookup",
    }
    for tool in tools:
        assert tool["inputSchema"]["type"] == "object"
        assert tool["outputSchema"]["type"] == "object"
        annotations = tool["annotations"]
        assert annotations["readOnlyHint"] is True
        assert annotations["destructiveHint"] is False
        assert annotations["openWorldHint"] is True

    monkeypatch.setattr(
        web_server,
        "multi_search",
        lambda query, providers=None, max_results=8: {
            "query": query,
            "providers": [],
            "results": [],
            "errors": [],
        },
    )
    monkeypatch.setattr(
        web_server,
        "wikipedia_search",
        lambda query, max_results=8: [{"title": query, "max_results": max_results}],
    )
    monkeypatch.setattr(
        web_server,
        "wikipedia_summary",
        lambda title: {"title": title, "extract": "summary"},
    )
    monkeypatch.setattr(
        web_server,
        "wikidata_search",
        lambda query, max_results=8: [{"id": "Q1", "query": query}],
    )
    monkeypatch.setattr(
        web_server,
        "wikidata_entity",
        lambda entity_id: {"id": entity_id},
    )
    monkeypatch.setattr(
        web_server,
        "github_user_search",
        lambda username, max_results=5: {"query": username, "results": []},
    )
    monkeypatch.setattr(
        web_server,
        "github_user_profile",
        lambda username: {"login": username},
    )

    class FakeFetcher:
        def fetch(self, url: str) -> dict[str, Any]:
            return {"url": url, "final_url": url, "status_code": 200}

    monkeypatch.setattr(web_server, "WebFetcher", FakeFetcher)

    calls = [
        (
            "web_search",
            {"query": "ada", "providers": "wikipedia", "max_results": 3},
            {"query": "ada", "providers": [], "results": [], "errors": []},
        ),
        (
            "web_fetch",
            {"url": "https://example.com"},
            {"url": "https://example.com", "final_url": "https://example.com", "status_code": 200},
        ),
        (
            "wikipedia_search",
            {"query": "ada", "max_results": 4},
            [{"title": "ada", "max_results": 4}],
        ),
        (
            "wikipedia_summary",
            {"title": "Ada"},
            {"title": "Ada", "extract": "summary"},
        ),
        (
            "wikidata_search",
            {"query": "ada", "max_results": 2},
            [{"id": "Q1", "query": "ada"}],
        ),
        ("wikidata_entity", {"entity_id": "Q42"}, {"id": "Q42"}),
        (
            "github_user_search",
            {"username": "octocat"},
            {"query": "octocat", "results": []},
        ),
        (
            "github_user_profile",
            {"username": "octocat"},
            {"login": "octocat"},
        ),
    ]
    for tool_name, arguments, expected in calls:
        response = web_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": tool_name,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }
        )
        assert response is not None
        result = response["result"]
        assert result["isError"] is False
        assert json.loads(result["content"][0]["text"]) == expected


def test_mcp_server_returns_structured_errors_without_crashing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing_search(
        query: str,
        providers: str | list[str] | tuple[str, ...] | None = None,
        max_results: int = 8,
        client: httpx.Client | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        raise WebToolError(
            "provider failure",
            provider_errors=[{"provider": "wikipedia", "error": "timeout"}],
        )

    monkeypatch.setattr(web_server, "multi_search", failing_search)
    response = web_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "web_search", "arguments": {"query": "ada"}},
        }
    )
    assert response is not None
    result = response["result"]
    assert result["isError"] is True
    payload = json.loads(result["content"][0]["text"])
    assert payload == {"error": "provider failure (wikipedia: timeout)"}

    missing = web_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "wikipedia_summary", "arguments": {}},
        }
    )
    assert missing is not None
    assert missing["result"]["isError"] is True
    missing_payload = json.loads(missing["result"]["content"][0]["text"])
    assert "error" in missing_payload
    assert "provider_errors" not in missing_payload

    invalid_max = web_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "wikipedia_search",
                "arguments": {"query": "ada", "max_results": 99},
            },
        }
    )
    assert invalid_max is not None
    assert invalid_max["result"]["isError"] is True
    invalid_payload = json.loads(invalid_max["result"]["content"][0]["text"])
    assert "max_results" in invalid_payload["error"]

    unknown = web_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "not_a_tool", "arguments": {}},
        }
    )
    assert unknown is not None
    assert unknown["result"]["isError"] is True

    unknown_method = web_server.handle_message(
        {"jsonrpc": "2.0", "id": 5, "method": "unknown/method"}
    )
    assert unknown_method is not None
    assert unknown_method["error"]["code"] == -32601


def test_default_provider_environment_and_missing_ddg_client_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SCOUT_WEB_SEARCH_PROVIDERS", raising=False)
    seen_queries: list[str] = []

    def fake_provider(
        query: str,
        max_results: int = 8,
        client: httpx.Client | None = None,
        timeout: float = 15.0,
    ) -> list[dict[str, Any]]:
        seen_queries.append(query)
        return []

    monkeypatch.setattr("scout.web_tools.search.exa_search", fake_provider)
    monkeypatch.setattr("scout.web_tools.search.wikipedia_search", fake_provider)
    monkeypatch.setattr("scout.web_tools.search.wikidata_search", fake_provider)

    output = multi_search("default providers")
    assert output["providers"] == ["exa", "wikipedia", "wikidata"]
    assert seen_queries == ["default providers", "default providers", "default providers"]
    assert output["results"] == []
    assert output["errors"] == []
