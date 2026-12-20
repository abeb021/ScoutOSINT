"""Public-web OSINT source tools: bounded fetching and keyless/keyed search providers.

This package is deliberately local-first and containment-conscious:
- ``WebFetcher`` resolves and validates every hop (including redirects) and blocks
  private/internal address space before making a network request.
- Retrieval is bounded by byte, timeout, and text-size limits.
- Search providers return normalized dictionaries and can accept an injected
  ``httpx.Client`` (useful for hermetic tests via ``httpx.MockTransport``).
"""

from __future__ import annotations

from .fetch import USER_AGENT, WebFetcher, WebToolError
from .passive import (
    certificate_transparency,
    ip_exposure_profile,
    rdap_ip_lookup,
    wayback_snapshots,
)
from .search import (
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

__all__ = [
    "USER_AGENT",
    "WebFetcher",
    "WebToolError",
    "brave_search",
    "certificate_transparency",
    "duckduckgo_search",
    "exa_search",
    "github_user_profile",
    "github_user_search",
    "ip_exposure_profile",
    "multi_search",
    "rdap_ip_lookup",
    "serper_search",
    "tavily_search",
    "wayback_snapshots",
    "wikidata_entity",
    "wikidata_search",
    "wikipedia_search",
    "wikipedia_summary",
]
