"""Deterministic local web-dossier planner for configured public web MCP tools.

Used automatically when no real LLM provider is configured and the configured
MCP servers expose public web tools (web_search/web_fetch/...). Exa is the
default free keyless search source, with Wikipedia/Wikidata fallbacks. It plans
real source searches and page fetches, then records an evidence-backed finding
or gap. It never invents claims beyond parsed tool-output metadata.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .demo import DemoProvider


def _parse_obs(obs: dict[str, Any]) -> dict[str, Any]:
    status = obs.get("status")
    if status not in {"ok", "partial"}:
        return {}
    try:
        parsed = json.loads(str(obs.get("result_text", "")))
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _dedupe_urls(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    output: list[dict[str, Any]] = []
    for item in items:
        url = str(item.get("url") or "").strip()
        if not url or not url.startswith(("http://", "https://")):
            continue
        if url in seen:
            continue
        seen.add(url)
        output.append(item)
    return output


def _collect_candidates(
    web_obs: list[dict[str, Any]],
    wiki_obs: list[dict[str, Any]],
    wiki_summary_obs: list[dict[str, Any]],
    gh_profile_obs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for obs in web_obs:
        parsed = _parse_obs(obs)
        results = parsed.get("results")
        if isinstance(results, list):
            items.extend(
                {
                    "url": item.get("url"),
                    "title": item.get("title"),
                    "snippet": item.get("snippet"),
                }
                for item in results
                if isinstance(item, dict)
            )
    for obs in wiki_obs:
        parsed = _parse_obs(obs)
        results = parsed.get("results")
        if isinstance(results, list):
            items.extend(
                {
                    "url": item.get("url"),
                    "title": item.get("title"),
                    "snippet": item.get("snippet"),
                }
                for item in results
                if isinstance(item, dict)
            )
    for obs in wiki_summary_obs:
        parsed = _parse_obs(obs)
        if parsed.get("url"):
            items.append(
                {
                    "url": parsed.get("url"),
                    "title": parsed.get("title"),
                    "snippet": parsed.get("description"),
                }
            )
    for obs in gh_profile_obs:
        parsed = _parse_obs(obs)
        if parsed.get("html_url"):
            items.append(
                {
                    "url": parsed.get("html_url"),
                    "title": parsed.get("login"),
                    "snippet": parsed.get("bio"),
                }
            )
    return _dedupe_urls(items)


def _target_entity_action(selector: str) -> dict[str, Any]:
    name = selector.strip()
    if name.startswith("@"):
        entity_type = "username"
        normalized = name.lstrip("@")
        identifiers = [normalized]
    elif " " in name:
        entity_type = "person"
        identifiers = [name]
    elif "." in name:
        entity_type = "domain"
        identifiers = [name]
    else:
        entity_type = "username"
        identifiers = [name]
    return {
        "action": "add_entity",
        "entity_type": entity_type,
        "name": name,
        "identifiers": identifiers,
        "notes": "Primary subject selector from case",
    }


def _build_finding_claim(
    selector: str,
    web_obs: list[dict[str, Any]],
    wiki_obs: list[dict[str, Any]],
    wiki_summary_obs: list[dict[str, Any]],
    wd_obs: list[dict[str, Any]],
    gh_search_obs: list[dict[str, Any]],
    gh_profile_obs: list[dict[str, Any]],
    fetch_obs: list[dict[str, Any]],
) -> tuple[str, list[str], int]:
    parts: list[str] = []
    evidence_ids: list[str] = []
    result_count = 0
    for obs in [
        *web_obs,
        *wiki_obs,
        *wiki_summary_obs,
        *wd_obs,
        *gh_search_obs,
        *gh_profile_obs,
        *fetch_obs,
    ]:
        evidence_id = obs.get("evidence_id")
        if evidence_id and str(evidence_id) not in evidence_ids:
            evidence_ids.append(str(evidence_id))

    for obs in web_obs:
        parsed = _parse_obs(obs)
        results = [item for item in parsed.get("results", []) if isinstance(item, dict)]
        result_count += len(results)
        if results:
            top = results[0]
            providers = ", ".join(str(item) for item in parsed.get("providers", []) if item)
            parts.append(
                f"web search ({providers or 'web'}) returned {len(results)} result(s), "
                f"top: {str(top.get('title') or top.get('url') or 'untitled')[:120]}"
            )
    for obs in wiki_obs:
        parsed = _parse_obs(obs)
        results = [item for item in parsed.get("results", []) if isinstance(item, dict)]
        result_count += len(results)
        if results:
            top = results[0]
            parts.append(
                f"Wikipedia search returned {len(results)} article(s), top: "
                f"{str(top.get('title') or 'untitled')[:120]}"
            )
    for obs in wiki_summary_obs:
        parsed = _parse_obs(obs)
        if parsed.get("title") or parsed.get("extract"):
            result_count += 1
            title = str(parsed.get("title") or "article")
            desc = str(parsed.get("description") or parsed.get("extract") or "")[:160]
            parts.append(f"Wikipedia entry: {title}" + (f" — {desc}" if desc else ""))
    for obs in wd_obs:
        parsed = _parse_obs(obs)
        results = [item for item in parsed.get("results", []) if isinstance(item, dict)]
        result_count += len(results)
        if results:
            top = results[0]
            parts.append(
                f"Wikidata returned {len(results)} entity(ies), top: "
                f"{str(top.get('label') or top.get('id') or 'unknown')[:100]}"
            )
    for obs in gh_search_obs:
        parsed = _parse_obs(obs)
        results = [item for item in parsed.get("results", []) if isinstance(item, dict)]
        result_count += len(results)
        if results:
            logins = ", ".join(str(item.get("login")) for item in results[:3] if item.get("login"))
            parts.append(f"GitHub user search returned {len(results)} account(s): {logins}")
    for obs in gh_profile_obs:
        parsed = _parse_obs(obs)
        login = parsed.get("login")
        if login:
            result_count += 1
            details = [
                str(parsed.get(key))
                for key in ("name", "bio", "company", "location")
                if parsed.get(key)
            ]
            suffix = f" ({'; '.join(details)[:180]})" if details else ""
            parts.append(f"GitHub profile @{login}{suffix}")
    fetched_pages: list[dict[str, Any]] = []
    for obs in fetch_obs:
        parsed = _parse_obs(obs)
        if parsed.get("final_url") or parsed.get("url"):
            result_count += 1
            fetched_pages.append(parsed)
            title = str(parsed.get("title") or parsed.get("final_url") or parsed.get("url"))
            parts.append(f"fetched page “{title[:110]}”")
    if fetched_pages:
        titles = "; ".join(
            f"{str(page.get('title') or page.get('final_url'))[:80]}"
            f" ({str(page.get('final_url') or page.get('url'))[:100]})"
            for page in fetched_pages[:2]
        )
        parts.append(f"pages: {titles}")
    if not parts:
        parts.append("no usable public results returned")
    claim = f"Public-source check for {selector}: " + "; ".join(parts) + "."
    if len(claim) > 1200:
        claim = claim[:1197].rstrip() + "…"
    return claim, evidence_ids, result_count


_DOMAIN_SELECTOR_RE = re.compile(
    r"^(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/.*)?$",
    re.IGNORECASE,
)


def _is_domain_selector(selector: str) -> bool:
    value = selector.strip()
    return bool(value) and " " not in value and bool(_DOMAIN_SELECTOR_RE.match(value))


def decide_web(state: dict[str, Any]) -> dict[str, Any]:
    case = state.get("case", {})
    selector = str(case.get("selector", "")).strip()
    domain_like = _is_domain_selector(selector)
    tools = [item for item in state.get("tools", []) if isinstance(item, dict)]
    tools_by_name = {str(tool.get("name")): tool for tool in tools}
    observations = [item for item in state.get("observations", []) if isinstance(item, dict)]
    map_data = state.get("map", {})
    nodes = [item for item in map_data.get("nodes", []) if isinstance(item, dict)]
    findings = [node for node in nodes if node.get("kind") == "finding"]
    gaps = [node for node in nodes if node.get("kind") == "gap"]
    entities = [node for node in nodes if node.get("kind") == "entity"]
    if findings or gaps:
        return {
            "action": "finish",
            "summary": (
                f"Web investigation for {selector} completed."
                if findings
                else f"No public results found for {selector}; gap recorded."
            ),
        }

    if not entities:
        return _target_entity_action(selector)

    by_tool: dict[str, list[dict[str, Any]]] = {}
    for obs in observations:
        name = str(obs.get("tool_name") or "")
        by_tool.setdefault(name, []).append(obs)
    web_obs = by_tool.get("web_search", [])
    wiki_obs = by_tool.get("wikipedia_search", [])
    wiki_summary_obs = by_tool.get("wikipedia_summary", [])
    wd_obs = by_tool.get("wikidata_search", [])
    gh_search_obs = by_tool.get("github_user_search", [])
    gh_profile_obs = by_tool.get("github_user_profile", [])
    fetch_obs = by_tool.get("web_fetch", [])

    if "web_search" in tools_by_name and not web_obs:
        return {
            "action": "call_tool",
            "tool_id": tools_by_name["web_search"].get("id"),
            "arguments": {"query": selector},
            "rationale": "Search public web sources for the case selector.",
        }

    normalized_username = selector.lstrip("@").strip()
    looks_like_username = (
        bool(normalized_username)
        and " " not in normalized_username
        and "." not in normalized_username
    )
    if looks_like_username and "github_user_search" in tools_by_name and not gh_search_obs:
        return {
            "action": "call_tool",
            "tool_id": tools_by_name["github_user_search"].get("id"),
            "arguments": {"username": normalized_username},
            "rationale": "Check public GitHub account matches for the username.",
        }

    if (
        looks_like_username
        and gh_search_obs
        and "github_user_profile" in tools_by_name
        and not gh_profile_obs
    ):
        parsed = _parse_obs(gh_search_obs[-1])
        results = [item for item in parsed.get("results", []) if isinstance(item, dict)]
        if results and results[0].get("login"):
            return {
                "action": "call_tool",
                "tool_id": tools_by_name["github_user_profile"].get("id"),
                "arguments": {"username": str(results[0]["login"])},
                "rationale": "Fetch public profile details for the top GitHub account match.",
            }

    if (
        not domain_like
        and not selector.startswith("@")
        and "wikipedia_search" in tools_by_name
        and not wiki_obs
    ):
        return {
            "action": "call_tool",
            "tool_id": tools_by_name["wikipedia_search"].get("id"),
            "arguments": {"query": selector},
            "rationale": "Look for public encyclopedic context on the subject.",
        }

    if (
        not domain_like
        and not selector.startswith("@")
        and "wikidata_search" in tools_by_name
        and not wd_obs
    ):
        return {
            "action": "call_tool",
            "tool_id": tools_by_name["wikidata_search"].get("id"),
            "arguments": {"query": selector},
            "rationale": "Look for structured public entity records.",
        }

    candidates = _collect_candidates(web_obs, wiki_obs, wiki_summary_obs, gh_profile_obs)
    fetch_tool = tools_by_name.get("web_fetch")
    fetched_urls = {
        str(parsed.get("final_url") or parsed.get("url"))
        for obs in fetch_obs
        for parsed in [_parse_obs(obs)]
        if parsed.get("final_url") or parsed.get("url")
    }
    if fetch_tool and candidates and not fetch_obs:
        next_candidate = next(
            (
                candidate
                for candidate in candidates
                if str(candidate.get("url")) not in fetched_urls
            ),
            None,
        )
        if next_candidate is not None:
            return {
                "action": "call_tool",
                "tool_id": fetch_tool.get("id"),
                "arguments": {"url": str(next_candidate["url"])},
                "rationale": "Fetch and retain a top public source page for the dossier.",
            }

    claim, evidence_ids, result_count = _build_finding_claim(
        selector,
        web_obs,
        wiki_obs,
        wiki_summary_obs,
        wd_obs,
        gh_search_obs,
        gh_profile_obs,
        fetch_obs,
    )
    if evidence_ids and result_count > 0:
        return {
            "action": "propose_finding",
            "claim": claim,
            "evidence_ids": evidence_ids,
            "rationale": "Public source metadata parsed from retained tool outputs.",
        }
    return {
        "action": "record_gap",
        "question": f"Are there public sources for {selector}?",
        "reason": "Configured public web source tools returned no usable results or failed.",
    }


class WebLocalProvider(DemoProvider):
    name = "web-local"
    model = "scout-web-local-v1"

    def _decide(self, state: dict[str, Any]) -> dict[str, Any]:
        tools = [item for item in state.get("tools", []) if isinstance(item, dict)]
        tool_names = {str(tool.get("name")) for tool in tools}
        if {"web_search", "web_fetch", "wikipedia_search", "wikidata_search"} & tool_names:
            return decide_web(state)
        return super()._decide(state)
