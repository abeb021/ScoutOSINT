"""Local Google dork URL generation (no network requests, no keys)."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from .errors import OsintToolError

_GOOGLE_SEARCH_BASE = "https://www.google.com/search?q="
_DORK_TEMPLATES: tuple[str, ...] = (
    '"{target}"',
    '"{target}" site:linkedin.com',
    '("{target}") (site:x.com OR site:twitter.com)',
    '"{target}" site:facebook.com',
    '"{target}" site:instagram.com',
    '"{target}" site:github.com',
    '"{target}" filetype:pdf',
    '"{target}" inurl:profile',
    '"{target}" resume OR cv',
    '"{target}" leaked OR breach OR dump',
    'intitle:"{target}"',
    '"{target}" -site:linkedin.com -site:facebook.com',
)


def generate_dorks(target: str) -> dict[str, Any]:
    """Build 12 targeted Google search-dork URLs locally for any target string."""

    value = target.strip() if isinstance(target, str) else ""
    if not value or len(value) > 200 or any(char in value for char in "\r\n\x00"):
        raise OsintToolError(
            f"invalid dork target: {target!r} (must be 1-200 characters without newlines)"
        )
    dorks: list[dict[str, str]] = []
    for template in _DORK_TEMPLATES:
        query = template.format(target=value)
        dorks.append(
            {
                "query": query,
                "url": f"{_GOOGLE_SEARCH_BASE}{quote(query, safe='')}",
            }
        )
    return {
        "target": value,
        "source": "generate_dorks",
        "network": False,
        "dork_count": len(dorks),
        "dorks": dorks,
    }
