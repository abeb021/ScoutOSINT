"""Public-web search providers returning normalized OSINT source records."""

from __future__ import annotations

import html
import json
import os
import re
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import httpx

from ..security.http_bounds import bounded_client_scope
from .fetch import USER_AGENT

DEFAULT_TIMEOUT = 8.0
DEFAULT_PROVIDERS = "exa,wikipedia,wikidata"
DUCKDUCKGO_URL = "https://html.duckduckgo.com/html/"
EXA_MCP_URL = "https://mcp.exa.ai/mcp"
WIKIDATA_API_URL = "https://www.wikidata.org/w/api.php"
GITHUB_API_URL = "https://api.github.com"
_EXA_SNIPPET_CHARS = 800

_BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "no-cache",
}
_API_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "application/json",
}
_GITHUB_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "application/vnd.github+json",
}


@contextmanager
def _client_scope(client: httpx.Client | None, timeout: float) -> Iterator[httpx.Client]:
    with bounded_client_scope(
        client,
        timeout=timeout,
        follow_redirects=False,
        error_factory=ValueError,
    ) as bounded:
        yield bounded


def _collapse(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def _domain_from_url(url: str) -> str:
    try:
        hostname = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    if hostname.startswith("www."):
        hostname = hostname[4:]
    return hostname


def _normalized_result(
    *,
    title: str,
    url: str,
    snippet: str,
    provider: str,
) -> dict[str, Any]:
    return {
        "title": _collapse(title),
        "url": url.strip(),
        "snippet": _collapse(snippet),
        "provider": provider,
        "domain": _domain_from_url(url),
    }


def _normalize_dedupe_url(url: str) -> str:
    candidate = url.strip()
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return candidate
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return candidate
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = hostname if port is None else f"{hostname}:{port}"
    path = parsed.path.rstrip("/")
    if not path:
        path = "/"
    return parsed._replace(scheme=scheme, netloc=netloc, path=path, fragment="").geturl()


def _language_code(language: str) -> str:
    code = language.strip().lower()
    if not re.fullmatch(r"[a-z0-9-]+", code):
        raise ValueError(f"invalid language code: {language!r}")
    return code


def _clean_html_snippet(value: str) -> str:
    without_tags = re.sub(r"<[^>]*>", " ", value)
    return _collapse(html.unescape(without_tags))


def _page_url(language: str, title: str) -> str:
    slug = quote(title.replace(" ", "_"), safe="")
    return f"https://{language}.wikipedia.org/wiki/{slug}"


class _DuckDuckGoParser(HTMLParser):
    """Parse DuckDuckGo HTML endpoint results, including ``uddg`` redirect links."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._results: list[dict[str, str]] = []
        self._current: dict[str, list[str] | str] | None = None
        self._capture: str | None = None
        self._capture_tag: str | None = None
        self._ad_depth = 0
        self._div_ad_stack: list[bool] = []

    @staticmethod
    def _classes(attrs: list[tuple[str, str | None]]) -> set[str]:
        tokens: set[str] = set()
        for key, value in attrs:
            if key.lower() == "class" and value:
                tokens.update(token.lower() for token in value.split())
        return tokens

    @staticmethod
    def _attr(attrs: list[tuple[str, str | None]], name: str) -> str:
        for key, value in attrs:
            if key.lower() == name and value:
                return value
        return ""

    @staticmethod
    def _is_ad_classes(classes: set[str]) -> bool:
        for token in classes:
            if token in {"ad", "ads", "sponsored"}:
                return True
            if token.startswith("result--ad") or token.startswith("result-sponsored"):
                return True
        return False

    @staticmethod
    def _normalize_href(href: str) -> str | None:
        raw = html.unescape(href.strip())
        if not raw:
            return None
        if raw.startswith("//"):
            raw = "https:" + raw
        elif raw.startswith(("/l/", "/y.js")):
            raw = "https://duckduckgo.com" + raw
        try:
            parsed = urlsplit(raw)
        except ValueError:
            return None
        hostname = (parsed.hostname or "").lower()
        if hostname == "duckduckgo.com" or hostname.endswith(".duckduckgo.com"):
            if parsed.path.startswith("/y.js"):
                return None
            query = parse_qs(parsed.query)
            targets = query.get("uddg")
            if targets:
                raw = targets[0]
            elif parsed.path.startswith("/l/"):
                return None
            else:
                return None
        if raw.startswith("//"):
            raw = "https:" + raw
        try:
            final = urlsplit(raw)
        except ValueError:
            return None
        if final.scheme.lower() not in {"http", "https"} or not final.hostname:
            return None
        return raw

    def _finish_current(self) -> None:
        if self._current is None:
            return
        title_parts = self._current.get("title")
        snippet_parts = self._current.get("snippet")
        url = self._current.get("url")
        title = _collapse(" ".join(title_parts)) if isinstance(title_parts, list) else ""
        snippet = _collapse(" ".join(snippet_parts)) if isinstance(snippet_parts, list) else ""
        if isinstance(url, str) and url:
            self._results.append(
                {
                    "title": title or url,
                    "url": url,
                    "snippet": snippet,
                }
            )
        self._current = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        classes = self._classes(attrs)
        if tag == "div":
            is_ad = self._is_ad_classes(classes)
            self._div_ad_stack.append(is_ad)
            if is_ad:
                self._ad_depth += 1
            if (
                not is_ad
                and "result__snippet" in classes
                and self._ad_depth == 0
                and self._current is not None
            ):
                self._capture = "snippet"
                self._capture_tag = "div"
            return
        if "result__snippet" in classes:
            if self._ad_depth == 0 and self._current is not None:
                self._capture = "snippet"
                self._capture_tag = tag
            return
        if tag == "a":
            href = self._attr(attrs, "href")
            if "result__a" in classes:
                if self._ad_depth == 0:
                    url = self._normalize_href(href)
                    if url:
                        self._finish_current()
                        self._current = {"title": [], "snippet": [], "url": url}
                        self._capture = "title"
                        self._capture_tag = "a"
                return
            if self._ad_depth == 0 and self._current is None and "uddg=" in href:
                url = self._normalize_href(href)
                if url:
                    self._finish_current()
                    self._current = {"title": [], "snippet": [], "url": url}
                    self._capture = "title"
                    self._capture_tag = "a"

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "div":
            if self._div_ad_stack:
                was_ad = self._div_ad_stack.pop()
                if was_ad and self._ad_depth > 0:
                    self._ad_depth -= 1
            if self._capture_tag == "div":
                self._capture = None
                self._capture_tag = None
            return
        if self._capture is not None and tag == self._capture_tag:
            self._capture = None
            self._capture_tag = None

    def handle_data(self, data: str) -> None:
        if self._ad_depth > 0 or self._current is None or self._capture is None:
            return
        target = self._current.get(self._capture)
        if isinstance(target, list):
            target.append(data)

    def results(self) -> list[dict[str, str]]:
        self._finish_current()
        return list(self._results)


def parse_duckduckgo_html(document: str) -> list[dict[str, Any]]:
    """Parse a DuckDuckGo HTML response into normalized result dictionaries."""

    parser = _DuckDuckGoParser()
    parser.feed(document)
    parser.close()
    normalized: list[dict[str, Any]] = []
    for item in parser.results():
        normalized.append(
            _normalized_result(
                title=item["title"],
                url=item["url"],
                snippet=item["snippet"],
                provider="duckduckgo",
            )
        )
    return normalized


def duckduckgo_search(
    query: str,
    max_results: int = 8,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[dict[str, Any]]:
    if max_results <= 0:
        return []
    with _client_scope(client, timeout) as http:
        try:
            response = http.post(
                DUCKDUCKGO_URL,
                data={"q": query, "b": ""},
                headers=_BROWSER_HEADERS,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise ValueError(f"DuckDuckGo request failed: {exc}") from exc
    if response.status_code != 200:
        body_lower = response.text.lower()
        if response.status_code == 202 and (
            "anomaly" in body_lower or "bots use duckduckgo" in body_lower
        ):
            raise ValueError(
                "DuckDuckGo returned an anti-bot challenge (HTTP 202); automated scraping "
                "from this host is blocked — use the default free exa provider, configure "
                "TAVILY_API_KEY/BRAVE_SEARCH_API_KEY/SERPER_API_KEY, or use "
                "providers=wikipedia,wikidata"
            )
        raise ValueError(f"DuckDuckGo returned HTTP {response.status_code}")
    return parse_duckduckgo_html(response.text)[:max_results]


def _mcp_messages(text: str) -> list[dict[str, Any]]:
    """Decode a plain JSON or SSE MCP response into JSON-RPC message dictionaries."""

    stripped = text.strip()
    if not stripped:
        return []
    try:
        payload: Any = json.loads(stripped)
    except json.JSONDecodeError:
        payload = None
    else:
        if isinstance(payload, dict):
            return [payload]
        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
        return []

    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def flush() -> None:
        if not data_lines:
            return
        raw = "\n".join(data_lines)
        data_lines.clear()
        try:
            decoded: Any = json.loads(raw)
        except json.JSONDecodeError:
            return
        if isinstance(decoded, dict):
            messages.append(decoded)
        elif isinstance(decoded, list):
            messages.extend(item for item in decoded if isinstance(item, dict))

    for line in text.splitlines():
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        elif not line.strip():
            flush()
    flush()
    return messages


def _mcp_result_text(result: dict[str, Any]) -> str:
    content = result.get("content")
    if not isinstance(content, list):
        return ""
    texts: list[str] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        value = block.get("text")
        if isinstance(value, str):
            texts.append(value)
    return "\n".join(texts).strip()


_EXA_BLOCK_RE = re.compile(
    r"(?m)^Title:\s*(?P<title>[^\n]*)\n"
    r"URL:\s*(?P<url>[^\n]+)\n"
    r"(?:Published:\s*(?P<published>[^\n]*)\n)?"
    r"(?:Author:\s*(?P<author>[^\n]*)\n)?"
    r"(?:Highlights:\s*\n)?"
)


def parse_exa_text(document: str) -> list[dict[str, Any]]:
    """Parse Exa MCP's Title/URL/Highlights text blocks into normalized results."""

    matches = list(_EXA_BLOCK_RE.finditer(document))
    results: list[dict[str, Any]] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(document)
        snippet_raw = re.sub(r"(?m)^\s*---+\s*$", " ", document[match.end() : end])
        snippet = _collapse(snippet_raw)
        if len(snippet) > _EXA_SNIPPET_CHARS:
            snippet = snippet[:_EXA_SNIPPET_CHARS].rstrip()
        url = match.group("url").strip()
        if not url:
            continue
        result = _normalized_result(
            title=match.group("title") or url,
            url=url,
            snippet=snippet,
            provider="exa",
        )
        published = (match.group("published") or "").strip()
        if published and published != "N/A":
            result["published_at"] = published
        author = (match.group("author") or "").strip()
        if author and author != "N/A":
            result["author"] = author
        results.append(result)
    return results


def exa_search(
    query: str,
    max_results: int = 8,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[dict[str, Any]]:
    """Use Exa's free keyless remote MCP search endpoint."""

    if max_results <= 0:
        return []
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "web_search_exa",
            "arguments": {"query": query, "numResults": max_results},
        },
    }
    with _client_scope(client, timeout) as http:
        try:
            response = http.post(
                EXA_MCP_URL,
                json=payload,
                headers=headers,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise ValueError(f"Exa search request failed: {exc}") from exc
    if response.status_code != 200:
        if response.status_code == 429:
            raise ValueError(
                "Exa search returned HTTP 429 (rate limited); retry later or use "
                "providers=wikipedia,wikidata"
            )
        raise ValueError(f"Exa search returned HTTP {response.status_code}")
    messages = _mcp_messages(response.text)
    message = next((item for item in messages if item.get("id") == 1), None)
    if message is None:
        message = next(
            (item for item in reversed(messages) if "result" in item or "error" in item),
            None,
        )
    if message is None:
        raise ValueError("Exa search returned an invalid MCP response")
    error = message.get("error")
    if isinstance(error, dict):
        detail = error.get("message")
        if not isinstance(detail, str) or not detail.strip():
            detail = "MCP error"
        raise ValueError(f"Exa search failed: {detail.strip()}")
    result = message.get("result")
    if not isinstance(result, dict):
        raise ValueError("Exa search returned an invalid MCP response")
    text = _mcp_result_text(result)
    if result.get("isError") is True:
        raise ValueError(f"Exa search failed: {_collapse(text) or 'unknown error'}")
    return parse_exa_text(text)[:max_results]


def wikipedia_search(
    query: str,
    max_results: int = 8,
    client: httpx.Client | None = None,
    language: str = "en",
    timeout: float = DEFAULT_TIMEOUT,
) -> list[dict[str, Any]]:
    if max_results <= 0:
        return []
    lang = _language_code(language)
    params = {
        "action": "query",
        "list": "search",
        "srsearch": query,
        "srlimit": str(max_results),
        "format": "json",
        "utf8": "1",
    }
    url = f"https://{lang}.wikipedia.org/w/api.php"
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(
                url,
                params=params,
                headers=_API_HEADERS,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise ValueError(f"Wikipedia search request failed: {exc}") from exc
    if response.status_code != 200:
        raise ValueError(f"Wikipedia search returned HTTP {response.status_code}")
    data: Any = response.json()
    if not isinstance(data, dict):
        raise ValueError("Wikipedia search returned invalid JSON")
    query_block = data.get("query")
    raw_items: Any = query_block.get("search") if isinstance(query_block, dict) else None
    if raw_items is None:
        raw_items = []
    if not isinstance(raw_items, list):
        raise ValueError("Wikipedia search returned invalid results")
    results: list[dict[str, Any]] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        title = str(raw.get("title") or "")
        if not title:
            continue
        page_id = raw.get("pageid")
        snippet = _clean_html_snippet(str(raw.get("snippet") or ""))
        page_url = _page_url(lang, title)
        result = _normalized_result(
            title=title,
            url=page_url,
            snippet=snippet,
            provider="wikipedia",
        )
        result["pageid"] = page_id
        results.append(result)
        if len(results) >= max_results:
            break
    return results


def wikipedia_summary(
    title: str,
    client: httpx.Client | None = None,
    language: str = "en",
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    lang = _language_code(language)
    encoded_title = quote(title.strip(), safe="")
    url = f"https://{lang}.wikipedia.org/api/rest_v1/page/summary/{encoded_title}"
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(url, headers=_API_HEADERS, timeout=timeout)
        except httpx.HTTPError as exc:
            raise ValueError(f"Wikipedia summary request failed: {exc}") from exc
    if response.status_code != 200:
        raise ValueError(f"Wikipedia summary for {title!r} returned HTTP {response.status_code}")
    data: Any = response.json()
    if not isinstance(data, dict):
        raise ValueError("Wikipedia summary returned invalid JSON")
    page_title = data.get("title")
    if not isinstance(page_title, str) or not page_title:
        raise ValueError(f"Wikipedia summary missing title for {title!r}")
    extract = data.get("extract")
    if not isinstance(extract, str):
        raise ValueError(f"Wikipedia summary missing extract for {title!r}")
    if "pageid" not in data or data.get("pageid") is None:
        raise ValueError(f"Wikipedia summary missing pageid for {title!r}")
    description = data.get("description")
    page_url = ""
    content_urls = data.get("content_urls")
    if isinstance(content_urls, dict):
        desktop = content_urls.get("desktop")
        if isinstance(desktop, dict) and isinstance(desktop.get("page"), str):
            page_url = desktop["page"]
    if not page_url:
        page_url = _page_url(lang, page_title)
    return {
        "title": page_title,
        "extract": extract,
        "description": str(description or ""),
        "url": page_url,
        "pageid": data.get("pageid"),
    }


def wikidata_search(
    query: str,
    max_results: int = 8,
    client: httpx.Client | None = None,
    language: str = "en",
    timeout: float = DEFAULT_TIMEOUT,
) -> list[dict[str, Any]]:
    if max_results <= 0:
        return []
    lang = _language_code(language)
    params = {
        "action": "wbsearchentities",
        "search": query,
        "language": lang,
        "uselang": lang,
        "format": "json",
        "limit": str(max_results),
    }
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(
                WIKIDATA_API_URL,
                params=params,
                headers=_API_HEADERS,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise ValueError(f"Wikidata search request failed: {exc}") from exc
    if response.status_code != 200:
        raise ValueError(f"Wikidata search returned HTTP {response.status_code}")
    data: Any = response.json()
    if not isinstance(data, dict):
        raise ValueError("Wikidata search returned invalid JSON")
    raw_items: Any = data.get("search")
    if raw_items is None:
        raw_items = []
    if not isinstance(raw_items, list):
        raise ValueError("Wikidata search returned invalid results")
    results: list[dict[str, Any]] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        entity_id = str(raw.get("id") or "")
        if not entity_id:
            continue
        label = str(raw.get("label") or entity_id)
        description = str(raw.get("description") or "")
        entity_url = f"https://www.wikidata.org/wiki/{entity_id}"
        result = _normalized_result(
            title=label,
            url=entity_url,
            snippet=description,
            provider="wikidata",
        )
        result.update(
            {
                "id": entity_id,
                "label": label,
                "description": description,
            }
        )
        results.append(result)
        if len(results) >= max_results:
            break
    return results


def wikidata_entity(
    entity_id: str,
    client: httpx.Client | None = None,
    language: str = "en",
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    lang = _language_code(language)
    params = {
        "action": "wbgetentities",
        "ids": entity_id,
        "props": "labels|descriptions|aliases|claims",
        "languages": lang,
        "languagefallback": "1",
        "format": "json",
    }
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(
                WIKIDATA_API_URL,
                params=params,
                headers=_API_HEADERS,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise ValueError(f"Wikidata entity request failed: {exc}") from exc
    if response.status_code != 200:
        raise ValueError(f"Wikidata entity returned HTTP {response.status_code}")
    data: Any = response.json()
    if not isinstance(data, dict):
        raise ValueError("Wikidata entity returned invalid JSON")
    entities = data.get("entities")
    if not isinstance(entities, dict):
        raise ValueError(f"Wikidata entity {entity_id!r} missing")
    entity = entities.get(entity_id)
    if not isinstance(entity, dict) or "missing" in entity:
        raise ValueError(f"Wikidata entity {entity_id!r} missing")

    def _pick_label(block_name: str) -> str:
        block = entity.get(block_name)
        if not isinstance(block, dict):
            return ""
        preferred = block.get(lang)
        if isinstance(preferred, dict):
            value = preferred.get("value")
            if isinstance(value, str):
                return value
        for entry in block.values():
            if isinstance(entry, dict):
                value = entry.get("value")
                if isinstance(value, str):
                    return value
        return ""

    label = _pick_label("labels") or entity_id
    description = _pick_label("descriptions")
    aliases: list[str] = []
    raw_aliases = entity.get("aliases")
    if isinstance(raw_aliases, dict):
        alias_entries = raw_aliases.get(lang)
        if not isinstance(alias_entries, list):
            alias_entries = []
            for value in raw_aliases.values():
                if isinstance(value, list):
                    alias_entries.extend(value)
        for entry in alias_entries:
            if not isinstance(entry, dict):
                continue
            value = entry.get("value")
            if isinstance(value, str) and value and value not in aliases:
                aliases.append(value)
    claims = entity.get("claims")
    claims_count = len(claims) if isinstance(claims, dict) else 0
    return {
        "id": entity_id,
        "label": label,
        "description": description,
        "aliases": aliases,
        "url": f"https://www.wikidata.org/wiki/{entity_id}",
        "claims_count": claims_count,
    }


def tavily_search(
    query: str,
    max_results: int = 8,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[dict[str, Any]]:
    key = api_key or os.environ.get("TAVILY_API_KEY", "")
    if not key:
        raise ValueError("TAVILY_API_KEY is not set")
    if max_results <= 0:
        return []
    payload = {
        "api_key": key,
        "query": query,
        "max_results": max_results,
        "search_depth": "basic",
    }
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "Authorization": f"Bearer {key}",
    }
    with _client_scope(client, timeout) as http:
        try:
            response = http.post(
                "https://api.tavily.com/search",
                json=payload,
                headers=headers,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise ValueError(f"Tavily request failed: {exc}") from exc
    if response.status_code != 200:
        raise ValueError(f"Tavily returned HTTP {response.status_code}")
    data: Any = response.json()
    if not isinstance(data, dict):
        raise ValueError("Tavily returned invalid JSON")
    raw_items: Any = data.get("results")
    if not isinstance(raw_items, list):
        raw_items = []
    results: list[dict[str, Any]] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        url = str(raw.get("url") or "")
        if not url:
            continue
        results.append(
            _normalized_result(
                title=str(raw.get("title") or url),
                url=url,
                snippet=str(raw.get("content") or raw.get("snippet") or ""),
                provider="tavily",
            )
        )
        if len(results) >= max_results:
            break
    return results


def brave_search(
    query: str,
    max_results: int = 8,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[dict[str, Any]]:
    key = api_key or os.environ.get("BRAVE_SEARCH_API_KEY", "")
    if not key:
        raise ValueError("BRAVE_SEARCH_API_KEY is not set")
    if max_results <= 0:
        return []
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "X-Subscription-Token": key,
    }
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(
                "https://api.search.brave.com/res/v1/web/search",
                params={"q": query, "count": str(max_results)},
                headers=headers,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise ValueError(f"Brave search request failed: {exc}") from exc
    if response.status_code != 200:
        raise ValueError(f"Brave search returned HTTP {response.status_code}")
    data: Any = response.json()
    if not isinstance(data, dict):
        raise ValueError("Brave search returned invalid JSON")
    web = data.get("web")
    raw_items: Any = web.get("results") if isinstance(web, dict) else None
    if not isinstance(raw_items, list):
        raw_items = []
    results: list[dict[str, Any]] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        url = str(raw.get("url") or "")
        if not url:
            continue
        results.append(
            _normalized_result(
                title=str(raw.get("title") or url),
                url=url,
                snippet=str(raw.get("description") or ""),
                provider="brave",
            )
        )
        if len(results) >= max_results:
            break
    return results


def serper_search(
    query: str,
    max_results: int = 8,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[dict[str, Any]]:
    key = api_key or os.environ.get("SERPER_API_KEY", "")
    if not key:
        raise ValueError("SERPER_API_KEY is not set")
    if max_results <= 0:
        return []
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-API-KEY": key,
    }
    with _client_scope(client, timeout) as http:
        try:
            response = http.post(
                "https://google.serper.dev/search",
                json={"q": query, "num": max_results},
                headers=headers,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise ValueError(f"Serper search request failed: {exc}") from exc
    if response.status_code != 200:
        raise ValueError(f"Serper search returned HTTP {response.status_code}")
    data: Any = response.json()
    if not isinstance(data, dict):
        raise ValueError("Serper search returned invalid JSON")
    raw_items: Any = data.get("organic")
    if not isinstance(raw_items, list):
        raw_items = []
    results: list[dict[str, Any]] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        url = str(raw.get("link") or raw.get("url") or "")
        if not url:
            continue
        results.append(
            _normalized_result(
                title=str(raw.get("title") or url),
                url=url,
                snippet=str(raw.get("snippet") or ""),
                provider="serper",
            )
        )
        if len(results) >= max_results:
            break
    return results


def github_user_search(
    username: str,
    max_results: int = 5,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    query = username.strip().lstrip("@")
    if not query:
        raise ValueError("username must not be empty")
    if max_results <= 0:
        max_results = 1
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(
                f"{GITHUB_API_URL}/search/users",
                params={"q": query, "per_page": str(max_results)},
                headers=_GITHUB_HEADERS,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise ValueError(f"GitHub user search request failed: {exc}") from exc
    if response.status_code != 200:
        raise ValueError(f"GitHub user search returned HTTP {response.status_code}")
    data: Any = response.json()
    if not isinstance(data, dict):
        raise ValueError("GitHub user search returned invalid JSON")
    raw_items: Any = data.get("items")
    if not isinstance(raw_items, list):
        raw_items = []
    results: list[dict[str, Any]] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        login = str(raw.get("login") or "")
        if not login:
            continue
        html_url = str(raw.get("html_url") or f"https://github.com/{login}")
        result = _normalized_result(
            title=login,
            url=html_url,
            snippet="",
            provider="github",
        )
        result.update(
            {
                "login": login,
                "id": raw.get("id"),
                "type": raw.get("type"),
            }
        )
        results.append(result)
        if len(results) >= max_results:
            break
    total_count = data.get("total_count")
    return {
        "query": query,
        "total_count": total_count if isinstance(total_count, int) else len(results),
        "results": results,
    }


def github_user_profile(
    username: str,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    login = username.strip().lstrip("@")
    if not login:
        raise ValueError("username must not be empty")
    with _client_scope(client, timeout) as http:
        try:
            response = http.get(
                f"{GITHUB_API_URL}/users/{quote(login, safe='')}",
                headers=_GITHUB_HEADERS,
                timeout=timeout,
            )
        except httpx.HTTPError as exc:
            raise ValueError(f"GitHub user profile request failed: {exc}") from exc
    if response.status_code != 200:
        raise ValueError(f"GitHub user profile returned HTTP {response.status_code}")
    data: Any = response.json()
    if not isinstance(data, dict):
        raise ValueError("GitHub user profile returned invalid JSON")
    if not data.get("login"):
        raise ValueError(f"GitHub user {login!r} not found")
    return {
        "login": data.get("login"),
        "name": data.get("name"),
        "bio": data.get("bio"),
        "company": data.get("company"),
        "location": data.get("location"),
        "blog": data.get("blog"),
        "html_url": data.get("html_url"),
        "public_repos": data.get("public_repos"),
        "created_at": data.get("created_at"),
    }


_PROVIDER_ALIASES = {
    "ddg": "duckduckgo",
    "exa_search": "exa",
    "brave_search": "brave",
    "serper_search": "serper",
    "tavily_search": "tavily",
}


def _resolve_provider(name: str) -> Any:
    canonical = _PROVIDER_ALIASES.get(name, name)
    if canonical == "exa":
        return exa_search
    if canonical == "duckduckgo":
        return duckduckgo_search
    if canonical == "wikipedia":
        return wikipedia_search
    if canonical == "wikidata":
        return wikidata_search
    if canonical == "tavily":
        return tavily_search
    if canonical == "brave":
        return brave_search
    if canonical == "serper":
        return serper_search
    return None


def _parse_provider_names(providers: str | list[str] | tuple[str, ...] | None) -> list[str]:
    if providers is None:
        raw = os.environ.get("SCOUT_WEB_SEARCH_PROVIDERS", "").strip()
        if not raw:
            raw = DEFAULT_PROVIDERS
        items = raw.split(",")
    elif isinstance(providers, str):
        items = providers.split(",")
    else:
        items = list(providers)
    names: list[str] = []
    for item in items:
        name = str(item).strip().lower()
        if name and name not in names:
            names.append(name)
    return names


def multi_search(
    query: str,
    providers: str | list[str] | tuple[str, ...] | None = None,
    max_results: int = 8,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Query multiple providers, dedupe by URL, and collect per-provider errors."""

    limit = max(int(max_results), 1)
    names = _parse_provider_names(providers)
    provider_funcs: dict[str, Any] = {}
    for name in names:
        func = _resolve_provider(name)
        if func is not None:
            provider_funcs[name] = func

    results_by_provider: dict[str, list[dict[str, Any]]] = {}
    errors_by_provider: dict[str, str] = {}

    def _run_provider(name: str, func: Any) -> tuple[str, Any]:
        try:
            return name, func(
                query,
                max_results=limit,
                client=client,
                timeout=timeout,
            )
        except Exception as exc:  # provider failures are isolated per provider
            return name, exc

    if len(provider_funcs) == 1:
        name, func = next(iter(provider_funcs.items()))
        outcomes = [_run_provider(name, func)]
    elif provider_funcs:
        # Providers are independent; run them concurrently so a slow/unreachable
        # provider does not consume the whole MCP tool timeout and hide fast results.
        with ThreadPoolExecutor(max_workers=min(len(provider_funcs), 8)) as pool:
            futures = [
                pool.submit(_run_provider, name, func) for name, func in provider_funcs.items()
            ]
            outcomes = [future.result() for future in futures]
    else:
        outcomes = []

    for name, outcome in outcomes:
        if isinstance(outcome, BaseException):
            errors_by_provider[name] = str(outcome)
        elif isinstance(outcome, list):
            results_by_provider[name] = [item for item in outcome if isinstance(item, dict)]
        else:
            results_by_provider[name] = []

    used: list[str] = []
    errors: list[dict[str, str]] = []
    raw_results: list[dict[str, Any]] = []
    for name in names:
        if name not in provider_funcs:
            errors.append({"provider": name, "error": f"unknown provider: {name}"})
            continue
        used.append(name)
        if name in errors_by_provider:
            errors.append({"provider": name, "error": errors_by_provider[name]})
            continue
        raw_results.extend(results_by_provider.get(name, []))

    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_results:
        url_value = item.get("url")
        if not isinstance(url_value, str) or not url_value.strip():
            continue
        key = _normalize_dedupe_url(url_value)
        if key in seen:
            continue
        seen.add(key)
        provider_name = str(item.get("provider") or "")
        title_value = str(item.get("title") or item.get("label") or url_value)
        snippet_value = str(item.get("snippet") or item.get("description") or "")
        normalized = _normalized_result(
            title=title_value,
            url=url_value,
            snippet=snippet_value,
            provider=provider_name,
        )
        for extra_key, extra_value in item.items():
            if extra_key not in normalized:
                normalized[extra_key] = extra_value
        deduped.append(normalized)
        if len(deduped) >= limit:
            break

    return {
        "query": query,
        "providers": used,
        "results": deduped,
        "errors": errors,
    }
