"""Bounded public RSS 2.0 / Atom feed fetching and safe XML parsing.

Fetches one public feed URL with SSRF-safe pinned HTTP, manual redirect
validation, a 10s timeout, and a 2MB byte cap. XML is parsed with the standard
library only after rejecting ``<!DOCTYPE``/``<!ENTITY``/``<!ELEMENT``/
``<!ATTLIST`` declarations (case-insensitive) to avoid DTD/entity tricks.
Item counts are bounded to 1-20 and non-http(s) links are dropped.
"""

from __future__ import annotations

import html
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from .errors import OsintToolError
from .http_apis import _collapse
from .passive_http import DEFAULT_TIMEOUT, MAX_RESPONSE_BYTES, fetch_public_url

MAX_ITEMS_CAP = 20
DEFAULT_LIMIT = 10
MAX_ENTRIES_SCAN = 1000
MAX_TITLE_CHARS = 500
MAX_DESCRIPTION_CHARS = 2000
_DTD_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")


def _local_name(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1].lower()


def _clean_xml_text(value: str | None, *, limit: int) -> str:
    if not value:
        return ""
    stripped = _TAG_RE.sub(" ", value)
    unescaped = html.unescape(stripped)
    collapsed = _collapse(unescaped)
    if len(collapsed) > limit:
        return collapsed[:limit].rstrip() + "..."
    return collapsed


def _child_element(element: ET.Element, local_name: str) -> ET.Element | None:
    for child in list(element):
        if _local_name(child.tag) == local_name:
            return child
    return None


def _child_text(element: ET.Element, local_name: str, *, limit: int) -> str:
    child = _child_element(element, local_name)
    if child is None:
        return ""
    text = "".join(child.itertext()) if list(child) else (child.text or "")
    return _clean_xml_text(text, limit=limit)


def _normalize_link(raw: str, base_url: str) -> str | None:
    candidate = raw.strip()
    if not candidate or candidate.startswith("#"):
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        return None
    try:
        absolute = urljoin(base_url, candidate)
        parsed = urlsplit(absolute)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None
    return absolute


def _rss_item(item: ET.Element, base_url: str) -> dict[str, Any] | None:
    link_raw = ""
    link_child = _child_element(item, "link")
    if link_child is not None:
        if link_child.text and link_child.text.strip():
            link_raw = link_child.text
        elif link_child.get("href"):
            link_raw = link_child.get("href") or ""
    link = _normalize_link(link_raw, base_url)
    if link is None:
        guid_child = _child_element(item, "guid")
        if guid_child is not None and (guid_child.get("isPermaLink") or "").lower() != "false":
            link = _normalize_link(guid_child.text or "", base_url)
    if link is None:
        return None
    description = _child_text(item, "description", limit=MAX_DESCRIPTION_CHARS)
    if not description:
        encoded = _child_element(item, "encoded")
        if encoded is not None:
            encoded_text = "".join(encoded.itertext()) if list(encoded) else (encoded.text or "")
            description = _clean_xml_text(encoded_text, limit=MAX_DESCRIPTION_CHARS)
    return {
        "title": _child_text(item, "title", limit=MAX_TITLE_CHARS),
        "link": link,
        "description": description,
        "pub_date": _child_text(item, "pubdate", limit=120),
        "guid": _child_text(item, "guid", limit=500),
    }


def _atom_link(entry: ET.Element) -> str:
    fallback = ""
    for child in list(entry):
        if _local_name(child.tag) != "link":
            continue
        href = (child.get("href") or child.text or "").strip()
        if not href:
            continue
        rel = (child.get("rel") or "alternate").strip().lower()
        if rel == "alternate":
            return href
        if not fallback:
            fallback = href
    return fallback


def _atom_item(entry: ET.Element, base_url: str) -> dict[str, Any] | None:
    link = _normalize_link(_atom_link(entry), base_url)
    if link is None:
        return None
    summary = _child_text(entry, "summary", limit=MAX_DESCRIPTION_CHARS)
    if not summary:
        summary = _child_text(entry, "content", limit=MAX_DESCRIPTION_CHARS)
    return {
        "title": _child_text(entry, "title", limit=MAX_TITLE_CHARS),
        "link": link,
        "summary": summary,
        "published": _child_text(entry, "published", limit=120),
        "updated": _child_text(entry, "updated", limit=120),
        "id": _child_text(entry, "id", limit=500),
    }


def _limit_arg(limit: int) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_ITEMS_CAP:
        raise OsintToolError(f"limit must be an integer between 1 and {MAX_ITEMS_CAP}")
    return limit


def rss_feed(
    url: str,
    limit: int = DEFAULT_LIMIT,
    *,
    client: httpx.Client | None = None,
    resolver: Callable[[str], list[str]] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> dict[str, Any]:
    """Fetch and parse a public RSS 2.0 or Atom feed with strict bounds."""

    if timeout <= 0:
        raise OsintToolError("timeout must be positive")
    if max_bytes <= 0:
        raise OsintToolError("max_bytes must be positive")
    if not isinstance(url, str) or not url.strip():
        raise OsintToolError("url must be a non-empty string")
    limit_value = _limit_arg(limit)
    raw_url = url.strip()
    fetched = fetch_public_url(
        raw_url,
        client=client,
        resolver=resolver,
        timeout=min(timeout, DEFAULT_TIMEOUT),
        max_bytes=min(max_bytes, MAX_RESPONSE_BYTES),
        strict_max_bytes=True,
        headers={
            "Accept": "application/rss+xml, application/atom+xml, application/xml, "
            "text/xml;q=0.9, */*;q=0.5"
        },
    )
    status = int(fetched["status_code"])
    if status >= 400:
        raise OsintToolError(f"feed returned HTTP {status}")
    body = fetched.get("body")
    if not isinstance(body, (bytes, bytearray)) or not body:
        raise OsintToolError("feed returned an empty response")
    raw_bytes = bytes(body)
    decoded = raw_bytes.decode("utf-8", "replace")
    for marker in ("<!DOCTYPE", "<!ENTITY", "<!ELEMENT", "<!ATTLIST"):
        if re.search(re.escape(marker), decoded, re.IGNORECASE):
            raise OsintToolError(
                f"feed XML rejected: {marker}> declarations/entities are not allowed"
            )
    if _DTD_RE.search(decoded):
        raise OsintToolError("feed XML rejected: DTD/entity declarations are not allowed")
    try:
        root = ET.fromstring(raw_bytes)
    except ET.ParseError as exc:
        raise OsintToolError(f"failed to parse feed XML: {exc}") from exc

    root_name = _local_name(root.tag)
    final_url = str(fetched["final_url"])
    notes: list[str] = []
    if root_name in {"rss", "rdf"}:
        feed_type = "rss"
        channel = _child_element(root, "channel")
        title_source = channel if channel is not None else root
        feed_title = _child_text(title_source, "title", limit=MAX_TITLE_CHARS)
        entries = [element for element in root.iter() if _local_name(element.tag) == "item"]
        parser: Callable[[ET.Element, str], dict[str, Any] | None] = _rss_item
    elif root_name == "feed":
        feed_type = "atom"
        feed_title = _child_text(root, "title", limit=MAX_TITLE_CHARS)
        entries = [child for child in list(root) if _local_name(child.tag) == "entry"]
        parser = _atom_item
    else:
        raise OsintToolError(
            f"unrecognized feed root element {root_name or root.tag!r}; expected RSS 2.0 or Atom"
        )

    items: list[dict[str, Any]] = []
    truncated = False
    scanned = 0
    for entry in entries:
        if scanned >= MAX_ENTRIES_SCAN:
            truncated = True
            notes.append(f"Stopped after scanning {MAX_ENTRIES_SCAN} feed entries.")
            break
        scanned += 1
        parsed = parser(entry, final_url)
        if parsed is None:
            continue
        if len(items) >= limit_value:
            truncated = True
            break
        items.append(parsed)
    if len(entries) > scanned and len(items) >= limit_value:
        truncated = True
    if not items:
        notes.append("No feed items with valid http(s) links were found.")
    if status >= 300:
        notes.append(f"Feed returned HTTP {status}.")
    notes.append(
        "Feed XML parsed locally with DTD/entity declarations rejected; items are "
        "bounded and only http(s) links are kept."
    )
    return {
        "source": "rss_feed",
        "url": raw_url,
        "final_url": final_url,
        "status_code": status,
        "feed_type": feed_type,
        "title": feed_title,
        "items": items,
        "item_count": len(items),
        "truncated": truncated,
        "notes": notes,
    }
