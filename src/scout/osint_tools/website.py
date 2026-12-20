"""Passive public website profile built on the bounded ``WebFetcher``.

Fetches one public http(s) page (bare domains default to ``https://``) using
Scout's SSRF-safe, size/time-bounded fetcher, then reports title, description,
content type, filtered social-network links, bounded contact email strings,
internal/external link counts, and script-source hints. No scripts are executed.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..web_tools.fetch import WebFetcher, WebToolError
from .errors import OsintToolError

DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_BYTES = 2_000_000
MAX_EMAILS = 20
MAX_SOCIAL_LINKS = 50
MAX_URL_LENGTH = 2048

_EMAIL_RE = re.compile(
    r"(?<![\w.%+-])[A-Za-z0-9._%+-]{1,64}@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
)
_IMAGE_TLDS = frozenset({"png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp"})
_SOCIAL_DOMAINS: dict[str, str] = {
    "twitter.com": "twitter",
    "x.com": "twitter",
    "facebook.com": "facebook",
    "fb.com": "facebook",
    "instagram.com": "instagram",
    "linkedin.com": "linkedin",
    "youtube.com": "youtube",
    "youtu.be": "youtube",
    "tiktok.com": "tiktok",
    "github.com": "github",
    "gitlab.com": "gitlab",
    "mastodon.social": "mastodon",
    "mastodon.online": "mastodon",
    "threads.net": "threads",
    "pinterest.com": "pinterest",
    "reddit.com": "reddit",
    "t.me": "telegram",
    "telegram.me": "telegram",
    "telegram.org": "telegram",
    "wa.me": "whatsapp",
    "whatsapp.com": "whatsapp",
    "discord.gg": "discord",
    "discord.com": "discord",
    "medium.com": "medium",
    "bsky.app": "bluesky",
    "vk.com": "vk",
    "snapchat.com": "snapchat",
    "twitch.tv": "twitch",
}


def _normalize_url(url: str) -> str:
    if not isinstance(url, str):
        raise OsintToolError("url must be a string")
    raw = url.strip()
    if not raw:
        raise OsintToolError("url must not be empty")
    if len(raw) > MAX_URL_LENGTH:
        raise OsintToolError(f"url exceeds maximum length of {MAX_URL_LENGTH} characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise OsintToolError("url must not contain whitespace or control characters")
    if raw.startswith("//"):
        raw = f"https:{raw}"
    elif "://" not in raw:
        raw = f"https://{raw}"
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise OsintToolError(f"invalid URL: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise OsintToolError(f"blocked URL scheme: {parsed.scheme or '(none)'}")
    if not parsed.hostname:
        raise OsintToolError("URL is missing a hostname")
    return raw


def _social_network(hostname: str) -> str | None:
    host = hostname.lower().rstrip(".")
    for domain, network in _SOCIAL_DOMAINS.items():
        if host == domain or host.endswith(f".{domain}"):
            return network
    if host.startswith("mastodon."):
        return "mastodon"
    return None


def _extract_social_links(links: list[str]) -> list[dict[str, str]]:
    social: list[dict[str, str]] = []
    seen: set[str] = set()
    for link in links:
        try:
            parsed = urlsplit(link)
        except ValueError:
            continue
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            continue
        network = _social_network(parsed.hostname)
        if network is None:
            continue
        normalized = parsed._replace(fragment="").geturl()
        if normalized in seen:
            continue
        seen.add(normalized)
        social.append({"network": network, "url": normalized})
        if len(social) >= MAX_SOCIAL_LINKS:
            break
    return social


def _extract_emails(text: str) -> list[str]:
    emails: list[str] = []
    seen: set[str] = set()
    for match in _EMAIL_RE.finditer(text):
        candidate = match.group(0).strip(".").lower()
        if candidate.count("@") != 1:
            continue
        tld = candidate.rsplit(".", 1)[-1]
        if tld in _IMAGE_TLDS:
            continue
        if candidate in seen:
            continue
        seen.add(candidate)
        emails.append(candidate)
        if len(emails) >= MAX_EMAILS:
            break
    return emails


def _link_counts(links: list[str], final_url: str) -> tuple[int, int]:
    try:
        base_host = (urlsplit(final_url).hostname or "").lower()
    except ValueError:
        base_host = ""
    internal = 0
    external = 0
    for link in links:
        try:
            parsed = urlsplit(link)
        except ValueError:
            continue
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            continue
        host = parsed.hostname.lower()
        if base_host and (host == base_host or host.endswith(f".{base_host}")):
            internal += 1
        else:
            external += 1
    return internal, external


def website_profile(
    url: str,
    *,
    client: httpx.Client | None = None,
    resolver: Callable[[str], list[str]] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    """Fetch a public website page and return a passive profile."""

    if timeout <= 0:
        raise OsintToolError("timeout must be positive")
    if max_bytes <= 0:
        raise OsintToolError("max_bytes must be positive")
    normalized_url = _normalize_url(url)
    try:
        with WebFetcher(
            client=client,
            resolver=resolver,
            timeout=min(timeout, DEFAULT_TIMEOUT),
            max_bytes=min(max_bytes, DEFAULT_MAX_BYTES),
        ) as fetcher:
            fetched = fetcher.fetch(normalized_url)
    except WebToolError as exc:
        raise OsintToolError(str(exc)) from exc
    links_raw = fetched.get("links")
    links = (
        [link for link in links_raw if isinstance(link, str)] if isinstance(links_raw, list) else []
    )
    final_url = str(fetched.get("final_url") or normalized_url)
    internal_count, external_count = _link_counts(links, final_url)
    social_links = _extract_social_links(links)
    text = fetched.get("text")
    contact_emails = _extract_emails(text if isinstance(text, str) else "")
    script_sources_raw = fetched.get("script_sources")
    script_hints = (
        [source for source in script_sources_raw if isinstance(source, str)]
        if isinstance(script_sources_raw, list)
        else []
    )
    notes = [
        "Passive single-page fetch with SSRF checks and byte/time limits; no scripts "
        "were executed and no forms or endpoints were probed.",
    ]
    if fetched.get("truncated"):
        notes.append("Response content was truncated at configured bounds.")
    if fetched.get("extracted_from_scripts"):
        notes.append("No static page text was found; hints were extracted from JS bundles.")
    return {
        "source": "website_profile",
        "url": str(fetched.get("url") or normalized_url),
        "final_url": final_url,
        "status_code": fetched.get("status_code"),
        "title": str(fetched.get("title") or ""),
        "description": str(fetched.get("description") or ""),
        "content_type": str(fetched.get("content_type") or ""),
        "social_links": social_links,
        "social_link_count": len(social_links),
        "contact_emails": contact_emails,
        "external_link_count": external_count,
        "internal_link_count": internal_count,
        "link_count": len(links),
        "script_hints": script_hints,
        "scripts_executed": False,
        "truncated": bool(fetched.get("truncated")),
        "byte_length": fetched.get("byte_length"),
        "fetched_at": fetched.get("fetched_at"),
        "notes": notes,
    }
