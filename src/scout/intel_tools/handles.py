"""Active username-presence checks across a small curated public-site list."""

from __future__ import annotations

import inspect
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

import httpx

from ..security.pinned_http import PinnedHTTPTransport
from .errors import IntelToolError
from .validation import (
    DEFAULT_TIMEOUT,
    USER_AGENT,
    bounded_text,
    normalize_username,
    resolve_public_addresses,
    validate_public_url,
)

MAX_PLATFORMS = 20
MAX_WORKERS = 4
MAX_BODY_CHARS = 16_000
DEFAULT_PER_HOST_TIMEOUT = 4.0
MAX_PER_HOST_TIMEOUT = 5.0

# Curated original compact list of public profile URL templates.
DEFAULT_PLATFORMS: tuple[dict[str, Any], ...] = (
    {"name": "GitHub", "url": "https://github.com/{username}", "tags": ["coding"]},
    {"name": "GitLab", "url": "https://gitlab.com/{username}", "tags": ["coding"]},
    {"name": "Reddit", "url": "https://www.reddit.com/user/{username}", "tags": ["social"]},
    {"name": "Instagram", "url": "https://www.instagram.com/{username}/", "tags": ["social"]},
    {"name": "TikTok", "url": "https://www.tiktok.com/@{username}", "tags": ["social"]},
    {"name": "X/Twitter", "url": "https://x.com/{username}", "tags": ["social"]},
    {"name": "YouTube", "url": "https://www.youtube.com/@{username}", "tags": ["video"]},
    {"name": "Medium", "url": "https://medium.com/@{username}", "tags": ["blog"]},
    {"name": "Twitch", "url": "https://www.twitch.tv/{username}", "tags": ["gaming"]},
    {"name": "Pinterest", "url": "https://www.pinterest.com/{username}/", "tags": ["social"]},
    {"name": "Telegram", "url": "https://t.me/{username}", "tags": ["messaging"]},
    {
        "name": "StackOverflow",
        "url": "https://stackoverflow.com/users/{username}",
        "tags": ["coding"],
    },
    {"name": "Keybase", "url": "https://keybase.io/{username}", "tags": ["coding"]},
    {
        "name": "Hacker News",
        "url": "https://news.ycombinator.com/user?id={username}",
        "tags": ["coding", "news"],
    },
    {"name": "Dev.to", "url": "https://dev.to/{username}", "tags": ["coding", "blog"]},
    {"name": "Steam", "url": "https://steamcommunity.com/id/{username}", "tags": ["gaming"]},
    {"name": "npm", "url": "https://www.npmjs.com/~{username}", "tags": ["coding"]},
    {"name": "PyPI", "url": "https://pypi.org/user/{username}/", "tags": ["coding"]},
)

_CHALLENGE_MARKERS = (
    "just a moment...",
    "checking your browser",
    "attention required!",
    "cf-browser-verification",
    "cf_chl_",
    "challenge-platform",
    "client challenge",
    "captcha-delivery",
    "hcaptcha",
    "verifying you are human",
    "enable javascript and cookies to continue",
)

ProbeResult = Any
Checker = Callable[..., ProbeResult]


def _normalize_platforms(platforms: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    raw_items: list[Any] = (
        list(DEFAULT_PLATFORMS) if platforms is None else list(platforms)[:MAX_PLATFORMS]
    )
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        name = bounded_text(item.get("name"), 80)
        template_raw = item.get("url") or item.get("profile_url") or item.get("probe_url")
        if not name or not isinstance(template_raw, str) or "{username}" not in template_raw:
            continue
        template = template_raw.strip()
        try:
            validate_public_url(template.replace("{username}", "sample-user"), field="platform URL")
        except IntelToolError:
            continue
        if name in seen:
            continue
        seen.add(name)
        tags_raw = item.get("tags")
        tags: list[str] = []
        if isinstance(tags_raw, list):
            for tag in tags_raw[:8]:
                text = bounded_text(tag, 30)
                if text is not None and text not in tags:
                    tags.append(text)
        normalized.append({"name": name, "url": template, "tags": tags})
        if len(normalized) >= MAX_PLATFORMS:
            break
    if not normalized:
        raise IntelToolError("no valid platform URL templates are available")
    return normalized


def _call_checker(checker: Checker, url: str, timeout: float) -> ProbeResult:
    try:
        signature = inspect.signature(checker)
    except (TypeError, ValueError):
        return checker(url, timeout)
    positional = [
        parameter
        for parameter in signature.parameters.values()
        if parameter.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(
        parameter.kind == inspect.Parameter.VAR_POSITIONAL
        for parameter in signature.parameters.values()
    )
    if not has_varargs and len(positional) <= 1:
        return checker(url)
    return checker(url, timeout)


@contextmanager
def _probe_client(client: httpx.Client | None, timeout: float) -> Iterator[httpx.Client]:
    if client is not None:
        yield client
        return

    def validate(host: str, _port: int) -> list[Any]:
        return resolve_public_addresses(host, timeout=min(timeout, DEFAULT_TIMEOUT))

    owned = httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        transport=PinnedHTTPTransport(validate),
        headers={"User-Agent": USER_AGENT},
    )
    try:
        yield owned
    finally:
        owned.close()


def _probe_with_client(client: httpx.Client, url: str, timeout: float) -> tuple[int | None, str]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5",
    }
    try:
        with client.stream(
            "GET", url, headers=headers, timeout=timeout, follow_redirects=False
        ) as response:
            status = response.status_code
            if 300 <= status < 400:
                return status, ""
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_bytes():
                if not chunk:
                    continue
                remaining = MAX_BODY_CHARS * 2 - total
                if remaining <= 0:
                    break
                piece = chunk[:remaining]
                chunks.append(piece)
                total += len(piece)
            text = b"".join(chunks).decode("utf-8", "replace")[:MAX_BODY_CHARS].lower()
            return status, text
    except (httpx.HTTPError, httpx.InvalidURL, OSError):
        return None, ""


def _coerce_probe_result(result: ProbeResult) -> tuple[int | None, str]:
    if result is None:
        return None, ""
    if isinstance(result, bool):
        return (200 if result else None), ""
    if isinstance(result, int):
        return result, ""
    if isinstance(result, httpx.Response):
        return result.status_code, result.text[:MAX_BODY_CHARS].lower()
    if isinstance(result, dict):
        status_raw = result.get("status_code", result.get("status"))
        status = (
            status_raw if isinstance(status_raw, int) and not isinstance(status_raw, bool) else None
        )
        body_raw = result.get("body", "")
        if isinstance(body_raw, bytes):
            body_text = body_raw.decode("utf-8", "replace")[:MAX_BODY_CHARS].lower()
        elif isinstance(body_raw, str):
            body_text = body_raw[:MAX_BODY_CHARS].lower()
        else:
            body_text = ""
        return status, body_text
    if isinstance(result, (tuple, list)) and result:
        status_raw = result[0]
        status = (
            status_raw if isinstance(status_raw, int) and not isinstance(status_raw, bool) else None
        )
        body_text = ""
        if len(result) > 1:
            raw_body = result[1]
            if isinstance(raw_body, bytes):
                body_text = raw_body.decode("utf-8", "replace")[:MAX_BODY_CHARS].lower()
            elif isinstance(raw_body, str):
                body_text = raw_body[:MAX_BODY_CHARS].lower()
        return status, body_text
    return None, ""


def _classify_probe(status: int | None, body_lower: str) -> tuple[str, str | None]:
    if status is None:
        return "unknown", "network_error_or_timeout"
    if 200 <= status < 300:
        if any(marker in body_lower for marker in _CHALLENGE_MARKERS):
            return "unknown", "bot_challenge_or_captcha"
        return "found", None
    if status in {404, 410}:
        return "not_found", None
    if status in {401, 403, 429}:
        return "unknown", f"http_{status}_blocked_or_rate_limited"
    if 300 <= status < 400:
        return "unknown", "redirect_not_followed"
    if status >= 500:
        return "unknown", f"http_{status}_server_error"
    return "unknown", f"http_{status}"


def handle_presence(
    username: str,
    *,
    client: httpx.Client | None = None,
    checker: Checker | None = None,
    platforms: list[dict[str, Any]] | None = None,
    max_workers: int = MAX_WORKERS,
    per_host_timeout: float = DEFAULT_PER_HOST_TIMEOUT,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Active username enumeration across curated public platforms.

    Callers must ensure authorization/consent: this sends GET requests from the
    local IP to each platform. A 404 is treated as absent; redirects, auth gates,
    rate limits, challenges, 5xx and network errors are never reported as absent.
    """

    normalized_username = normalize_username(username)
    if per_host_timeout <= 0 or per_host_timeout > MAX_PER_HOST_TIMEOUT:
        raise IntelToolError(
            f"per_host_timeout must be between 0 and {MAX_PER_HOST_TIMEOUT:g} seconds"
        )
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
        raise IntelToolError("max_workers must be a positive integer")
    workers = min(max_workers, MAX_WORKERS)
    selected = _normalize_platforms(platforms)

    def check_one(platform: dict[str, Any]) -> dict[str, Any]:
        url = platform["url"].replace("{username}", normalized_username)
        validate_public_url(url, field="platform URL")
        if checker is not None:
            try:
                raw_result = _call_checker(checker, url, per_host_timeout)
            except Exception:
                status, body = None, ""
            else:
                status, body = _coerce_probe_result(raw_result)
        else:
            with _probe_client(client, timeout) as http:
                status, body = _probe_with_client(http, url, per_host_timeout)
        outcome, reason = _classify_probe(status, body)
        entry: dict[str, Any] = {
            "platform": platform["name"],
            "url": url,
            "status": outcome,
            "tags": platform["tags"],
            "http_status": status,
        }
        if reason is not None:
            entry["reason"] = reason
        return entry

    if client is not None or checker is not None:
        if workers == 1:
            results = [check_one(platform) for platform in selected]
        else:
            with ThreadPoolExecutor(max_workers=min(workers, len(selected))) as pool:
                results = list(pool.map(check_one, selected))
    else:
        with _probe_client(None, timeout) as http:
            # Bind the shared client into the worker closure so all probes reuse it.
            def check_bound(platform: dict[str, Any]) -> dict[str, Any]:
                url = platform["url"].replace("{username}", normalized_username)
                validate_public_url(url, field="platform URL")
                status, body = _probe_with_client(http, url, per_host_timeout)
                outcome, reason = _classify_probe(status, body)
                entry: dict[str, Any] = {
                    "platform": platform["name"],
                    "url": url,
                    "status": outcome,
                    "tags": platform["tags"],
                    "http_status": status,
                }
                if reason is not None:
                    entry["reason"] = reason
                return entry

            with ThreadPoolExecutor(max_workers=min(workers, len(selected))) as pool:
                results = list(pool.map(check_bound, selected))

    found = [item for item in results if item["status"] == "found"]
    not_found = [item for item in results if item["status"] == "not_found"]
    unknown = [item for item in results if item["status"] == "unknown"]
    return {
        "source": "handle_presence",
        "username": normalized_username,
        "active": True,
        "platforms_checked": len(results),
        "found": found,
        "not_found": not_found,
        "unknown": unknown,
        "found_platforms": [item["platform"] for item in found],
        "not_found_platforms": [item["platform"] for item in not_found],
        "unknown_platforms": [item["platform"] for item in unknown],
        "found_count": len(found),
        "not_found_count": len(not_found),
        "unknown_count": len(unknown),
        "counts": {
            "found": len(found),
            "not_found": len(not_found),
            "unknown": len(unknown),
        },
        "error": None,
        "notes": [
            "ACTIVE ENUMERATION: sent public GET requests from this host to third-party "
            "platforms using an honest User-Agent; no login, authentication bypass, or "
            "CAPTCHA evasion was attempted.",
            "Only HTTP 200 responses without bot-challenge markers count as found; HTTP "
            "404/410 count as not found. Redirects, 401/403/429, 5xx, challenges, and "
            "network timeouts are reported as unknown, never absent.",
            "Public profile presence is a weak lead and may reflect an unrelated person "
            "with the same handle.",
        ],
    }


__all__ = ["DEFAULT_PLATFORMS", "handle_presence"]
