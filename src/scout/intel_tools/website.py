"""Passive website fingerprint: headers, tech hints, favicon and analytics IDs."""

from __future__ import annotations

import codecs
import hashlib
import re
from collections.abc import Iterator
from contextlib import contextmanager
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from ..security.pinned_http import PinnedHTTPTransport
from .errors import IntelToolError
from .validation import (
    DEFAULT_TIMEOUT,
    DNS_TIMEOUT,
    MAX_RESOLVED_ADDRESSES,
    Resolver,
    bounded_text,
    collapse,
    resolve_public_addresses,
    validate_public_url,
)

MAX_HTML_BYTES = 1_000_000
MAX_FAVICON_BYTES = 256 * 1024
MAX_REDIRECTS = 4
MAX_FAVICON_REDIRECTS = 2
MAX_ANALYTICS_IDS = 50
MAX_TECH_HINTS = 30
MAX_HEADER_CHARS = 200

_REQUEST_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.5",
    "Accept-Language": "en-US,en;q=0.8",
}
_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?([A-Za-z0-9._-]+)", re.IGNORECASE)

_TECH_RULES: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    (
        "WordPress",
        (
            ("HTML references /wp-content/", "/wp-content/"),
            ("HTML references /wp-includes/", "/wp-includes/"),
            ("HTML references wp-json", "wp-json"),
        ),
    ),
    (
        "Drupal",
        (
            ("HTML references Drupal.settings", "drupal.settings"),
            ("HTML references /sites/default/files/", "/sites/default/files/"),
            ("HTML references /core/misc/drupal", "/core/misc/drupal"),
        ),
    ),
    (
        "Joomla",
        (
            ("HTML references /media/jui/", "/media/jui/"),
            ("HTML references /components/com_", "/components/com_"),
            ("HTML references joomla", "joomla"),
        ),
    ),
    (
        "Shopify",
        (
            ("HTML references cdn.shopify.com", "cdn.shopify.com"),
            ("HTML references myshopify.com", "myshopify.com"),
            ("HTML references Shopify.theme", "shopify.theme"),
        ),
    ),
    (
        "Magento",
        (
            ("HTML references Magento", "magento"),
            ("HTML references Mage.Cookies", "mage.cookies"),
            ("HTML references /static/version", "/static/version"),
        ),
    ),
    (
        "Wix",
        (
            ("HTML references wixstatic.com", "wixstatic.com"),
            ("HTML references wix.com", "wix.com"),
            ("HTML references wix-code", "wix-code"),
        ),
    ),
    (
        "Squarespace",
        (
            ("HTML references squarespace.com", "squarespace.com"),
            ("HTML references squarespace-cdn", "squarespace-cdn"),
        ),
    ),
    (
        "Next.js",
        (
            ("HTML contains __NEXT_DATA__", "__next_data__"),
            ("HTML references /_next/static", "/_next/static"),
        ),
    ),
    (
        "React",
        (
            ("HTML references react-dom", "react-dom"),
            ("HTML contains data-reactroot", "data-reactroot"),
            ("HTML contains __react", "__react"),
            ("HTML references react.production.min.js", "react.production.min.js"),
        ),
    ),
    (
        "Vue.js",
        (
            ("HTML contains data-v-", "data-v-"),
            ("HTML contains __VUE__", "__vue__"),
            ("HTML references vue.runtime", "vue.runtime"),
            ("HTML references vue.global", "vue.global"),
        ),
    ),
    (
        "Angular",
        (
            ("HTML contains ng-version", "ng-version"),
            ("HTML contains ng-app", "ng-app"),
            ("HTML references angular.min.js", "angular.min.js"),
            ("HTML contains _nghost-", "_nghost-"),
        ),
    ),
    (
        "Bootstrap",
        (
            ("HTML references bootstrap.min.css", "bootstrap.min.css"),
            ("HTML references bootstrap.min.js", "bootstrap.min.js"),
            ("HTML references bootstrap.bundle", "bootstrap.bundle"),
            ("HTML references /npm/bootstrap", "/npm/bootstrap"),
        ),
    ),
    (
        "Tailwind CSS",
        (
            ("HTML references tailwindcss", "tailwindcss"),
            ("HTML references cdn.tailwindcss.com", "cdn.tailwindcss.com"),
        ),
    ),
    (
        "Laravel",
        (
            ("HTML references laravel_session", "laravel_session"),
            ("HTML references XSRF-TOKEN", "xsrf-token"),
            ("HTML references laravel", "laravel"),
        ),
    ),
    (
        "Django",
        (
            ("HTML references csrftoken", "csrftoken"),
            ("HTML references csrfmiddlewaretoken", "csrfmiddlewaretoken"),
            ("HTML contains __admin_media_prefix__", "__admin_media_prefix__"),
        ),
    ),
    (
        "Ruby on Rails",
        (
            ("HTML contains csrf-param", "csrf-param"),
            ("HTML contains csrf-token", "csrf-token"),
            ("HTML contains data-turbolinks", "data-turbolinks"),
            ("HTML references rails-ujs", "rails-ujs"),
        ),
    ),
    (
        "FastAPI",
        (
            ("HTML references FastAPI", "fastapi"),
            ("HTML references openapi.json", "openapi.json"),
            ("HTML references ReDoc", "redoc"),
        ),
    ),
)

_ANALYTICS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("google_analytics", re.compile(r"(?<![A-Za-z0-9])UA-\d{4,10}-\d{1,4}(?![0-9])")),
    (
        "google_analytics_4",
        re.compile(r"(?<![A-Za-z0-9])G-(?=[A-Z0-9]*\d)[A-Z0-9]{6,12}(?![A-Z0-9])"),
    ),
    (
        "google_tag_manager",
        re.compile(r"(?<![A-Za-z0-9])GTM-(?=[A-Z0-9]*\d)[A-Z0-9]{4,8}(?![A-Z0-9])"),
    ),
    ("google_ads", re.compile(r"(?<![A-Za-z0-9])AW-\d{9,12}(?![0-9])")),
    (
        "facebook_pixel",
        re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{15,16})['\"]"),
    ),
    ("facebook_pixel", re.compile(r"['\"]pixel_id['\"]\s*:\s*['\"](\d{15,16})['\"]")),
    ("hotjar", re.compile(r"hjid\s*[:=]\s*['\"]?(\d{4,10})")),
    ("hotjar", re.compile(r"static\.hotjar\.com/c/hotjar-(\d+)\.js")),
    ("matomo", re.compile(r"_paq\.push\(\s*\[\s*['\"]setSiteId['\"]\s*,\s*['\"](\d+)['\"]")),
    ("segment", re.compile(r"analytics\.load\(\s*['\"]([A-Za-z0-9_-]{10,})['\"]")),
    (
        "segment",
        re.compile(r"cdn\.segment\.com/analytics\.js/v1/([A-Za-z0-9_-]+)/analytics\.min\.js"),
    ),
    ("mixpanel", re.compile(r"mixpanel\.init\(\s*['\"]([A-Za-z0-9_-]+)['\"]")),
    ("clarity", re.compile(r"clarity\.ms/tag/([A-Za-z0-9]+)")),
    ("tiktok_pixel", re.compile(r"ttq\.load\(\s*['\"]([A-Za-z0-9]+)['\"]")),
    ("linkedin_pixel", re.compile(r"_linkedin_partner_id\s*=\s*['\"](\d+)['\"]")),
    ("twitter_pixel", re.compile(r"twq\(\s*['\"]config['\"]\s*,\s*['\"]([A-Za-z0-9]+)['\"]")),
    ("umami", re.compile(r"data-website-id\s*=\s*['\"]([0-9a-fA-F-]{8,})['\"]")),
    ("yandex_metrica", re.compile(r"ym\(\s*(\d+)\s*,\s*['\"]init['\"]")),
)
_PLAUSIBLE_DOMAIN_RE = re.compile(
    r"<script[^>]*\bdata-domain\s*=\s*['\"]([A-Za-z0-9.-]{1,253})['\"][^>]*"
    r"plausible\.io|plausible\.io[^>]*\bdata-domain\s*=\s*['\"]([A-Za-z0-9.-]{1,253})['\"]",
    re.IGNORECASE | re.DOTALL,
)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._title_parts: list[str] = []
        self._skip_depth = 0
        self.meta: dict[str, str] = {}
        self.icons: list[str] = []
        self.base_href: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {name.lower(): (value or "") for name, value in attrs}
        if tag in {"script", "style", "noscript", "template", "svg"}:
            self._skip_depth += 1
            return
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = (attr_map.get("name") or attr_map.get("property") or "").strip().lower()
            content = attr_map.get("content", "").strip()
            if key and content and key not in self.meta:
                self.meta[key] = content
        elif tag == "link":
            rel_tokens = attr_map.get("rel", "").lower().split()
            href = attr_map.get("href", "").strip()
            if href and "icon" in rel_tokens and href not in self.icons:
                self.icons.append(href)
        elif tag == "base":
            href = attr_map.get("href", "").strip()
            if href and self.base_href is None:
                self.base_href = href

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {name.lower(): (value or "") for name, value in attrs}
        if tag == "meta":
            key = (attr_map.get("name") or attr_map.get("property") or "").strip().lower()
            content = attr_map.get("content", "").strip()
            if key and content and key not in self.meta:
                self.meta[key] = content
        elif tag == "link":
            rel_tokens = attr_map.get("rel", "").lower().split()
            href = attr_map.get("href", "").strip()
            if href and "icon" in rel_tokens and href not in self.icons:
                self.icons.append(href)
        elif tag == "base":
            href = attr_map.get("href", "").strip()
            if href and self.base_href is None:
                self.base_href = href

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in {"script", "style", "noscript", "template", "svg"}:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)

    @property
    def title(self) -> str:
        return collapse("".join(self._title_parts))


def _decode_html(body: bytes, content_type: str) -> str:
    encoding = None
    match = _CHARSET_RE.search(content_type)
    if match:
        encoding = match.group(1)
    if not encoding:
        encoding = "utf-8"
    try:
        codecs.lookup(encoding)
    except LookupError:
        encoding = "utf-8"
    text = body.decode(encoding, errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


def _safe_header_value(value: str) -> str | None:
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in value)
    cleaned = collapse(cleaned)
    if not cleaned:
        return None
    if len(cleaned) > MAX_HEADER_CHARS:
        cleaned = cleaned[:MAX_HEADER_CHARS].rstrip() + "..."
    return cleaned


def _parse_page(html: str) -> _PageParser:
    parser = _PageParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # pragma: no cover - HTMLParser is permissive
        pass
    return parser


def _detect_tech(
    html_lower: str,
    header_values: dict[str, str],
    meta: dict[str, str],
) -> list[dict[str, Any]]:
    hints: list[dict[str, Any]] = []
    generator = meta.get("generator", "").lower()
    if "wordpress" in generator:
        hints.append({"technology": "WordPress", "evidence": ["meta generator mentions WordPress"]})
    if "drupal" in generator:
        hints.append({"technology": "Drupal", "evidence": ["meta generator mentions Drupal"]})
    if "joomla" in generator:
        hints.append({"technology": "Joomla", "evidence": ["meta generator mentions Joomla"]})

    existing = {item["technology"] for item in hints}
    for technology, rules in _TECH_RULES:
        if technology in existing:
            continue
        evidence: list[str] = []
        for description, needle in rules:
            if needle in html_lower:
                evidence.append(description)
            if len(evidence) >= 3:
                break
        if evidence:
            hints.append({"technology": technology, "evidence": evidence})

    server = header_values.get("server", "").lower()
    powered = header_values.get("x-powered-by", "").lower()
    via = header_values.get("via", "").lower()
    if "nginx" in server:
        hints.append({"technology": "Nginx", "evidence": ["Server header mentions nginx"]})
    if "apache" in server:
        hints.append({"technology": "Apache", "evidence": ["Server header mentions Apache"]})
    if "cloudflare" in server or "cf-ray" in header_values:
        hints.append(
            {
                "technology": "Cloudflare",
                "evidence": ["Server/CDN headers indicate Cloudflare"],
            }
        )
    if "php" in powered:
        hints.append({"technology": "PHP", "evidence": ["X-Powered-By header mentions PHP"]})
    if "asp.net" in powered or "x-aspnet-version" in header_values:
        hints.append(
            {
                "technology": "ASP.NET",
                "evidence": ["ASP.NET response header detected"],
            }
        )
    if "express" in powered:
        hints.append(
            {"technology": "Express", "evidence": ["X-Powered-By header mentions Express"]}
        )
    if "cloudflare" in via and not any(item["technology"] == "Cloudflare" for item in hints):
        hints.append({"technology": "Cloudflare", "evidence": ["Via header mentions Cloudflare"]})
    return hints[:MAX_TECH_HINTS]


def _extract_analytics(html: str) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(provider: str, identifier: str) -> None:
        cleaned = identifier.strip()
        if not cleaned or len(cleaned) > 80:
            return
        key = (provider, cleaned)
        if key in seen:
            return
        seen.add(key)
        found.append({"provider": provider, "id": cleaned})

    for provider, pattern in _ANALYTICS_PATTERNS:
        for match in pattern.finditer(html):
            value = match.group(1) if match.groups() else match.group(0)
            add(provider, value)
            if len(found) >= MAX_ANALYTICS_IDS:
                return found
    for match in _PLAUSIBLE_DOMAIN_RE.finditer(html):
        domain = next((group for group in match.groups() if group), "")
        if domain:
            add("plausible", domain.lower())
            if len(found) >= MAX_ANALYTICS_IDS:
                return found
    return found


@contextmanager
def _target_client(
    client: httpx.Client | None,
    resolver: Resolver | None,
    timeout: float,
) -> Iterator[httpx.Client]:
    if client is not None:
        yield client
        return

    def validate(host: str, _port: int) -> list[Any]:
        return resolve_public_addresses(host, resolver=resolver, timeout=min(timeout, DNS_TIMEOUT))

    owned = httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        transport=PinnedHTTPTransport(validate),
        headers={"User-Agent": "ScoutOSINT/0.2 (+local-research-harness)"},
    )
    try:
        yield owned
    finally:
        owned.close()


def _validate_and_resolve(
    url: str,
    *,
    resolver: Resolver | None,
    timeout: float,
    resolve_dns: bool = True,
) -> tuple[str, str]:
    validated, hostname = validate_public_url(url, field="url")
    if not resolve_dns:
        return validated, hostname
    try:
        parsed = urlsplit(validated)
        host_for_resolution = parsed.hostname or hostname
    except ValueError:
        host_for_resolution = hostname
    host_for_resolution = host_for_resolution.strip().rstrip(".").lower()
    addresses = resolve_public_addresses(
        host_for_resolution,
        resolver=resolver,
        timeout=min(timeout, DNS_TIMEOUT),
    )
    if not addresses:
        raise IntelToolError(f"no public addresses resolved for {host_for_resolution}")
    if len(addresses) > MAX_RESOLVED_ADDRESSES:
        addresses = addresses[:MAX_RESOLVED_ADDRESSES]
    return validated, hostname


def _get_bounded(
    client: httpx.Client,
    url: str,
    *,
    timeout: float,
    max_bytes: int,
) -> tuple[int, dict[str, str], bytes]:
    headers = {"User-Agent": "ScoutOSINT/0.2 (+local-research-harness)", **_REQUEST_HEADERS}
    try:
        with client.stream(
            "GET",
            url,
            headers=headers,
            timeout=timeout,
            follow_redirects=False,
        ) as response:
            status = response.status_code
            response_headers = {key.lower(): value for key, value in response.headers.items()}
            if 300 <= status < 400:
                return status, response_headers, b""
            declared = response_headers.get("content-length")
            if declared and declared.strip().isdigit() and int(declared) > max_bytes:
                raise IntelToolError(f"website response exceeded {max_bytes} byte limit")
            data = bytearray()
            total = 0
            for chunk in response.iter_bytes():
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise IntelToolError(f"website response exceeded {max_bytes} byte limit")
                data.extend(chunk)
            return status, response_headers, bytes(data)
    except IntelToolError:
        raise
    except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
        detail = collapse(str(exc))
        raise IntelToolError(f"website fetch failed: {detail[:200]}") from exc


def _fetch_follow(
    client: httpx.Client,
    url: str,
    *,
    resolver: Resolver | None,
    timeout: float,
    max_bytes: int,
    max_redirects: int,
    resolve_dns: bool = True,
) -> tuple[str, int, dict[str, str], bytes, list[str]]:
    current = url
    chain: list[str] = [url]
    for hop in range(max_redirects + 1):
        current, _host = _validate_and_resolve(
            current,
            resolver=resolver,
            timeout=timeout,
            resolve_dns=resolve_dns,
        )
        status, headers, body = _get_bounded(client, current, timeout=timeout, max_bytes=max_bytes)
        if 300 <= status < 400:
            location = headers.get("location")
            if not location:
                raise IntelToolError(
                    f"website redirect response {status} is missing a Location header"
                )
            if hop >= max_redirects:
                raise IntelToolError(f"too many website redirects (maximum {max_redirects})")
            current = urljoin(current, location)
            chain.append(current)
            continue
        return current, status, headers, body, chain
    raise IntelToolError(f"too many website redirects (maximum {max_redirects})")


def website_fingerprint(
    url: str,
    *,
    client: httpx.Client | None = None,
    resolver: Resolver | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Fetch a public page with SSRF guards and fingerprint generic web signals."""

    validated_url, _hostname = validate_public_url(url, field="url")
    if timeout <= 0:
        raise IntelToolError("timeout must be positive")
    notes: list[str] = [
        "Static HTTP fingerprint only; page scripts are never executed and results are "
        "heuristic weak signals, not proof of ownership or identity."
    ]
    # An injected client (e.g. MockTransport in tests) has no real network path;
    # without an explicit resolver we still enforce URL/hostname/private-literal
    # guards but avoid touching the host DNS resolver.
    resolve_dns = not (client is not None and resolver is None)
    with _target_client(client, resolver, timeout) as http:
        final_url, status, headers, body, chain = _fetch_follow(
            http,
            validated_url,
            resolver=resolver,
            timeout=timeout,
            max_bytes=MAX_HTML_BYTES,
            max_redirects=MAX_REDIRECTS,
            resolve_dns=resolve_dns,
        )
        content_type = headers.get("content-type", "")
        html = _decode_html(body, content_type) if body else ""
        parser = _parse_page(html)
        base_url = urljoin(final_url, parser.base_href) if parser.base_href else final_url
        meta = {key: bounded_text(value, 300) or "" for key, value in parser.meta.items()}
        title = bounded_text(parser.title, 300) or ""
        server_headers: dict[str, str] = {}
        for header_name in ("server", "x-powered-by", "via"):
            value = headers.get(header_name)
            if value:
                safe = _safe_header_value(value)
                if safe:
                    server_headers[header_name] = safe
        header_lookup = {key: collapse(value) for key, value in headers.items()}
        tech_hints = _detect_tech(html.lower(), header_lookup, meta)
        analytics = _extract_analytics(html)

        favicon_candidates: list[str] = []
        for raw_icon in parser.icons[:5]:
            candidate = urljoin(base_url, raw_icon)
            try:
                validated_icon, _ = validate_public_url(candidate, field="favicon URL")
            except IntelToolError:
                notes.append("Ignored a favicon URL that was not a public http(s) URL.")
                continue
            if validated_icon not in favicon_candidates:
                favicon_candidates.append(validated_icon)
        fallback_icon = urljoin(base_url, "/favicon.ico")
        try:
            fallback_valid, _ = validate_public_url(fallback_icon, field="favicon URL")
        except IntelToolError:
            fallback_valid = None
        if fallback_valid and fallback_valid not in favicon_candidates:
            favicon_candidates.append(fallback_valid)

        favicon_url = favicon_candidates[0] if favicon_candidates else None
        favicon_sha256: str | None = None
        favicon_bytes: int | None = None
        favicon_content_type: str | None = None
        fetched_icon_url: str | None = None
        for candidate in favicon_candidates:
            try:
                icon_final, icon_status, icon_headers, icon_body, _chain = _fetch_follow(
                    http,
                    candidate,
                    resolver=resolver,
                    timeout=timeout,
                    max_bytes=MAX_FAVICON_BYTES,
                    max_redirects=MAX_FAVICON_REDIRECTS,
                    resolve_dns=resolve_dns,
                )
            except IntelToolError as exc:
                notes.append(f"Favicon fetch failed: {bounded_text(str(exc), 160)}")
                continue
            if icon_status == 200 and icon_body:
                favicon_sha256 = hashlib.sha256(icon_body).hexdigest()
                favicon_bytes = len(icon_body)
                favicon_content_type = bounded_text(icon_headers.get("content-type"), 120)
                fetched_icon_url = icon_final
                favicon_url = candidate
                break
            notes.append(f"Favicon candidate returned HTTP {icon_status}.")
        if fetched_icon_url:
            favicon_url = fetched_icon_url

    if status >= 400:
        notes.append(f"Target page returned HTTP {status}; parsed body as available.")
    if chain and len(chain) > 1:
        notes.append(f"Followed {len(chain) - 1} validated redirect(s).")

    signals: list[str] = []
    for item in analytics[:10]:
        signals.append(
            f"Analytics/measurement ID {item['id']} ({item['provider']}) appears in the "
            "page HTML; matching IDs on other sites can suggest a shared operator but "
            "are publicly reusable and never identity proof."
        )
    if favicon_sha256:
        signals.append(
            f"Favicon SHA-256 {favicon_sha256} can be compared with other sites for a "
            "weak shared-operator hint; favicons are often copied and never prove ownership."
        )
    if tech_hints:
        names = ", ".join(str(item["technology"]) for item in tech_hints[:8])
        signals.append(
            f"Generic technology hints ({names}) can indicate a common framework or "
            "template provider but are weak signals only, never identity proof."
        )
    signals.append(
        "All same-operator signals here are heuristic correlation hints; analytics IDs, "
        "favicons, and templates can be copied or reused and are never identity proof."
    )

    return {
        "source": "website_fingerprint",
        "url": validated_url,
        "final_url": final_url,
        "status_code": status,
        "redirect_chain": chain,
        "content_type": bounded_text(content_type, 120),
        "title": title,
        "meta_description": bounded_text(meta.get("description"), 500),
        "server_headers": server_headers,
        "tech_hints": tech_hints,
        "favicon_url": favicon_url,
        "favicon_sha256": favicon_sha256,
        "favicon_bytes": favicon_bytes,
        "favicon_content_type": favicon_content_type,
        "analytics_ids": analytics,
        "analytics_id_values": [item["id"] for item in analytics],
        "same_operator_signals": signals,
        "notes": notes,
        "error": None,
    }


__all__ = ["website_fingerprint"]
