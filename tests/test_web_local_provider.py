from __future__ import annotations

import json
from typing import Any

from scout.providers.demo import DemoProvider
from scout.providers.web_local import WebLocalProvider, decide_web


def _state(
    tools: list[str],
    observations: list[dict[str, Any]] | None = None,
    nodes: list[dict[str, Any]] | None = None,
    selector: str = "Jane Doe",
) -> dict[str, Any]:
    tool_defs = [
        {
            "id": f"web.{name}",
            "name": name,
            "description": name,
            "tool_class": "passive",
            "noise_level": "low",
        }
        for name in tools
    ]
    return {
        "case": {"selector": selector, "question": f"Who is {selector}?"},
        "playbook": {"name": "person_username", "version": "0.1.0"},
        "tools": tool_defs,
        "observations": observations or [],
        "map": {"nodes": nodes or [], "edges": []},
        "usage": {},
    }


def _obs(tool_name: str, evidence_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "tool_name": tool_name,
        "evidence_id": evidence_id,
        "status": "ok",
        "result_text": json.dumps(payload),
    }


def test_web_local_provider_plans_search_fetch_and_finding() -> None:
    state = _state(
        ["web_search", "fetch_public_page", "wikipedia_search", "wikidata_search"],
        nodes=[{"id": "ent_1", "kind": "entity", "name": "Jane Doe"}],
    )
    action = decide_web(state)
    assert action["action"] == "call_tool"
    assert action["tool_id"].endswith("web_search")
    assert action["arguments"] == {"query": "Jane Doe"}

    first = decide_web(_state(["web_search"]))
    assert first["action"] == "add_entity"
    assert first["entity_type"] == "person"

    observations = [
        _obs(
            "web_search",
            "evi_search",
            {
                "query": "Jane Doe",
                "providers": ["wikipedia"],
                "results": [
                    {
                        "title": "Jane Doe - Wikipedia",
                        "url": "https://en.wikipedia.org/wiki/Jane_Doe",
                        "snippet": "researcher",
                        "provider": "wikipedia",
                        "domain": "en.wikipedia.org",
                    }
                ],
                "errors": [],
            },
        ),
        _obs(
            "wikipedia_search",
            "evi_wiki",
            {
                "query": "Jane Doe",
                "results": [
                    {
                        "title": "Jane Doe",
                        "url": "https://en.wikipedia.org/wiki/Jane_Doe",
                        "snippet": "researcher",
                    }
                ],
            },
        ),
        _obs(
            "wikidata_search",
            "evi_wd",
            {
                "query": "Jane Doe",
                "results": [
                    {
                        "id": "Q1",
                        "label": "Jane Doe",
                        "description": "researcher",
                    }
                ],
            },
        ),
    ]
    state_fetch = _state(
        ["web_search", "fetch_public_page", "wikipedia_search", "wikidata_search"],
        observations=observations,
        nodes=[{"id": "ent_1", "kind": "entity", "name": "Jane Doe"}],
    )
    fetch_action = decide_web(state_fetch)
    assert fetch_action["action"] == "call_tool"
    assert fetch_action["tool_id"].endswith("fetch_public_page")
    assert fetch_action["arguments"]["url"] == "https://en.wikipedia.org/wiki/Jane_Doe"

    observations_fetched = [
        *observations,
        _obs(
            "fetch_public_page",
            "evi_fetch",
            {
                "url": "https://en.wikipedia.org/wiki/Jane_Doe",
                "final_url": "https://en.wikipedia.org/wiki/Jane_Doe",
                "status_code": 200,
                "title": "Jane Doe",
                "description": "researcher",
                "text": "bio",
                "links": [],
            },
        ),
    ]
    state_finding = _state(
        ["web_search", "fetch_public_page", "wikipedia_search", "wikidata_search"],
        observations=observations_fetched,
        nodes=[{"id": "ent_1", "kind": "entity", "name": "Jane Doe"}],
    )
    finding = decide_web(state_finding)
    assert finding["action"] == "propose_finding"
    assert "Jane Doe" in finding["claim"]
    assert set(finding["evidence_ids"]) == {
        "evi_search",
        "evi_wiki",
        "evi_wd",
        "evi_fetch",
    }


def test_web_local_provider_records_gap_when_sources_return_no_results() -> None:
    observations = [
        _obs(
            "web_search",
            "evi_search",
            {
                "query": "ghost",
                "providers": [],
                "results": [],
                "errors": [{"provider": "duckduckgo", "error": "blocked"}],
            },
        )
    ]
    state = _state(
        ["web_search"],
        observations=observations,
        nodes=[{"id": "ent_1", "kind": "entity", "name": "ghost"}],
        selector="ghost",
    )
    action = decide_web(state)
    assert action["action"] == "record_gap"
    assert "ghost" in action["question"]


def test_web_local_provider_class() -> None:
    provider_web = WebLocalProvider()
    assert provider_web.name == "web-local"
    assert isinstance(provider_web, DemoProvider)


def test_web_local_domain_selector_skips_extra_lookups() -> None:
    nodes = [{"id": "ent_1", "kind": "entity", "name": "support.com"}]
    start = decide_web(
        _state(
            ["web_search", "fetch_public_page", "wikipedia_search", "wikidata_search"],
            nodes=nodes,
            selector="support.com",
        )
    )
    assert start["action"] == "call_tool"
    assert start["tool_id"].endswith("web_search")
    after_search = decide_web(
        _state(
            ["web_search", "fetch_public_page", "wikipedia_search", "wikidata_search"],
            observations=[
                _obs(
                    "web_search",
                    "evi_search",
                    {
                        "results": [
                            {
                                "title": "Support",
                                "url": "https://support.com/",
                                "snippet": "support",
                            }
                        ]
                    },
                )
            ],
            nodes=nodes,
            selector="support.com",
        )
    )
    assert after_search["action"] == "call_tool"
    assert after_search["tool_id"].endswith("fetch_public_page")
