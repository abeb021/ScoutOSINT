from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from scout.domain.base import Actor
from scout.domain.case import CaseRecord
from scout.domain.events import EventEnvelope, EventType
from scout.domain.evidence import EvidenceRecord
from scout.domain.research_map import (
    ContradictionNode,
    EdgeKind,
    EntityNode,
    EntityType,
    EvidenceNode,
    FindingConfidence,
    FindingNode,
    FindingStatus,
    GapNode,
    HypothesisNode,
    QuestionNode,
    ResearchEdge,
    ResearchMap,
    SameAsStatus,
)
from scout.dossier import build_dossier, format_dossier_markdown
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService

CASE_ID = "case_dossier"
BASE_TIME = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
SHA = "a" * 64


def _at(minutes: int) -> datetime:
    return BASE_TIME + timedelta(minutes=minutes)


def _evidence(
    evidence_id: str,
    *,
    source_url: str,
    parser_version: str,
    tool_call_id: str,
    retrieved_at: datetime,
    size_bytes: int = 100,
    redactions: list[str] | None = None,
    sha256: str | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        id=evidence_id,
        case_id=CASE_ID,
        source_url=source_url,
        retrieved_at=retrieved_at,
        content_type="application/json",
        sha256=sha256 or hashlib.sha256(evidence_id.encode("utf-8")).hexdigest(),
        size_bytes=size_bytes,
        blob_ref=f"blob-{evidence_id}",
        tool_call_id=tool_call_id,
        tool_inputs={"query": "alice"},
        parser_version=parser_version,
        redactions=redactions or [],
    )


def _event(
    event_id: str,
    seq: int,
    event_type: EventType,
    timestamp: datetime,
    payload: dict[str, Any],
    *,
    run_id: str | None = "run_1",
) -> EventEnvelope:
    return EventEnvelope(
        id=event_id,
        case_id=CASE_ID,
        run_id=run_id,
        seq=seq,
        type=event_type,
        actor=Actor.AGENT,
        timestamp=timestamp,
        payload=payload,
    )


def _fixtures() -> tuple[
    CaseRecord,
    ResearchMap,
    list[EvidenceRecord],
    list[EventEnvelope],
    dict[str, bytes],
]:
    case = CaseRecord(
        id=CASE_ID,
        title="Dossier test case",
        question="Who is @alice?",
        selector="@alice",
        scope="Synthetic fixture data only",
        authorization="Synthetic fixture authorization",
    )
    entities = [
        EntityNode(
            id="ent_other",
            case_id=CASE_ID,
            created_by=Actor.ANALYST,
            kind="entity",
            entity_type=EntityType.ORGANIZATION,
            name="Unrelated Org",
            identifiers=[],
        ),
        EntityNode(
            id="ent_alice",
            case_id=CASE_ID,
            created_by=Actor.ANALYST,
            kind="entity",
            entity_type=EntityType.USERNAME,
            name="@alice",
            identifiers=["https://github.com/alice", "alice@example.test"],
            attributes={"platform": "github"},
            notes="Primary subject",
        ),
        EntityNode(
            id="ent_gh",
            case_id=CASE_ID,
            created_by=Actor.AGENT,
            kind="entity",
            entity_type=EntityType.USERNAME,
            name="Alice GitHub",
            identifiers=["github:alice"],
        ),
    ]
    evidence_ids = [
        "evi_search",
        "evi_fetch",
        "evi_github",
        "evi_wiki",
        "evi_invalid",
        "evi_missing",
    ]
    evidence_nodes = [
        EvidenceNode(
            id=evidence_id,
            evidence_id=evidence_id,
            case_id=CASE_ID,
            created_by=Actor.AGENT,
            kind="evidence",
            summary=f"summary for {evidence_id}",
        )
        for evidence_id in evidence_ids
    ]
    nodes: list[Any] = [
        *entities,
        *evidence_nodes,
        QuestionNode(
            id="q_1",
            case_id=CASE_ID,
            created_by=Actor.ANALYST,
            kind="question",
            question="Does Alice use other aliases?",
        ),
        HypothesisNode(
            id="h_1",
            case_id=CASE_ID,
            created_by=Actor.ANALYST,
            kind="hypothesis",
            statement="Alice GitHub is the same person as @alice",
        ),
        ContradictionNode(
            id="c_1",
            case_id=CASE_ID,
            created_by=Actor.ANALYST,
            kind="contradiction",
            description="Wikipedia biography conflicts with profile bio",
        ),
        GapNode(
            id="gap_1",
            case_id=CASE_ID,
            created_by=Actor.ANALYST,
            kind="gap",
            question="Which aliases are confirmed?",
            reason="No authoritative source available yet",
        ),
        FindingNode(
            id="fnd_confirmed",
            case_id=CASE_ID,
            created_by=Actor.AGENT,
            kind="finding",
            claim="Alice maintains github.com/alice",
            evidence_ids=["evi_fetch", "evi_search"],
            status=FindingStatus.CONFIRMED,
            confidence=FindingConfidence.PROBABLE,
            analyst_note="Verified against fetched page",
        ),
        FindingNode(
            id="fnd_review",
            case_id=CASE_ID,
            created_by=Actor.AGENT,
            kind="finding",
            claim="Alice is a fictional researcher",
            evidence_ids=["evi_wiki"],
            status=FindingStatus.NEEDS_REVIEW,
        ),
        FindingNode(
            id="fnd_candidate",
            case_id=CASE_ID,
            created_by=Actor.AGENT,
            kind="finding",
            claim="Alice has a GitHub account",
            evidence_ids=["evi_github"],
            status=FindingStatus.CANDIDATE,
        ),
        FindingNode(
            id="fnd_rejected",
            case_id=CASE_ID,
            created_by=Actor.AGENT,
            kind="finding",
            claim="Alice published unverified raw text",
            evidence_ids=["evi_invalid"],
            status=FindingStatus.REJECTED,
            analyst_note="Source is unreadable",
        ),
    ]
    edges = [
        ResearchEdge(
            id="edge_same",
            case_id=CASE_ID,
            created_by=Actor.ANALYST,
            kind=EdgeKind.SAME_AS,
            source_id="ent_gh",
            target_id="ent_alice",
            note="Matching handle",
            same_as_status=SameAsStatus.CONFIRMED,
        ),
        ResearchEdge(
            id="edge_support",
            case_id=CASE_ID,
            created_by=Actor.AGENT,
            kind=EdgeKind.SUPPORTS,
            source_id="evi_fetch",
            target_id="fnd_confirmed",
        ),
    ]
    research_map = ResearchMap(case_id=CASE_ID, nodes=nodes, edges=edges)

    evidence = [
        _evidence(
            "evi_search",
            source_url="mcp://web/web_search",
            parser_version="mcp_web.web_search@0.1.0",
            tool_call_id="call_1",
            retrieved_at=_at(1),
        ),
        _evidence(
            "evi_fetch",
            source_url="mcp://web/web_fetch",
            parser_version="mcp_web.web_fetch@0.1.0",
            tool_call_id="call_2",
            retrieved_at=_at(2),
            redactions=["email"],
        ),
        _evidence(
            "evi_github",
            source_url="mcp://github/github_user_profile",
            parser_version="mcp_github.github_user_profile@0.1.0",
            tool_call_id="call_3",
            retrieved_at=_at(3),
        ),
        _evidence(
            "evi_wiki",
            source_url="mcp://wiki/wikipedia_summary",
            parser_version="mcp_wiki.wikipedia_summary@0.1.0",
            tool_call_id="call_4",
            retrieved_at=_at(4),
        ),
        _evidence(
            "evi_invalid",
            source_url="https://invalid.example/page",
            parser_version="raw.custom@0.1.0",
            tool_call_id="call_5",
            retrieved_at=_at(5),
        ),
        _evidence(
            "evi_missing",
            source_url="mcp://web/missing_tool",
            parser_version="web.missing_tool@0.2.0",
            tool_call_id="call_6",
            retrieved_at=_at(6),
        ),
    ]

    events = [
        _event(
            "evt_model",
            1,
            EventType.MODEL_TURN,
            _at(0),
            {
                "step": 1,
                "provider": "demo",
                "model": "demo-model",
                "action": "call_tool",
            },
        ),
        _event(
            "evt_search",
            2,
            EventType.TOOL_CALL_REQUESTED,
            _at(1),
            {
                "tool_call_id": "call_1",
                "tool_id": "web.web_search",
                "tool_name": "web_search",
                "arguments": {"query": "alice"},
            },
        ),
        _event(
            "evt_github",
            3,
            EventType.TOOL_CALL_REQUESTED,
            _at(3),
            {
                "tool_call_id": "call_3",
                "tool_id": "github.github_user_search",
                "tool_name": "github_user_search",
                "arguments": {"username": "alice"},
            },
        ),
        _event(
            "evt_fetch",
            4,
            EventType.TOOL_CALL_REQUESTED,
            _at(2),
            {
                "tool_call_id": "call_2",
                "tool_id": "web.web_fetch",
                "tool_name": "web_fetch",
                "arguments": {"url": "https://github.com/alice"},
            },
        ),
        _event(
            "evt_finding_proposed",
            5,
            EventType.FINDING_PROPOSED,
            _at(2),
            {
                "finding_id": "fnd_confirmed",
                "claim": "Alice maintains github.com/alice",
                "status": "confirmed",
                "rationale": "Fetched page confirms profile",
            },
        ),
        _event(
            "evt_finding_confirmed",
            6,
            EventType.FINDING_CONFIRMED,
            _at(3),
            {"finding_id": "fnd_confirmed", "evidence_ids": ["evi_fetch", "evi_search"]},
        ),
        _event(
            "evt_finding_rejected",
            7,
            EventType.FINDING_REJECTED,
            _at(5),
            {"finding_id": "fnd_rejected", "note": "unreadable source"},
        ),
        _event(
            "evt_decision",
            8,
            EventType.ANALYST_DECISION,
            _at(4),
            {
                "node_id": "fnd_confirmed",
                "decision": "confirm",
                "status": "confirmed",
                "note": "looks good",
                "operator": "analyst",
            },
        ),
    ]

    search_content = {
        "query": "alice",
        "providers": ["duckduckgo"],
        "results": [
            {
                "title": "Alice (@alice) - GitHub",
                "url": "https://github.com/alice",
                "snippet": "Profile for alice",
                "provider": "duckduckgo",
                "domain": "github.com",
            },
            {
                "title": "Alice on Example Social",
                "url": "https://social.example/alice",
                "snippet": "Alice posts about security",
                "provider": "duckduckgo",
                "domain": "social.example",
            },
            {
                "title": "Duplicate Alice",
                "url": "https://github.com/alice",
                "snippet": "duplicate",
                "provider": "duckduckgo",
                "domain": "github.com",
            },
        ],
        "errors": [],
    }
    fetch_content = {
        "url": "https://github.com/alice",
        "final_url": "https://github.com/alice",
        "status_code": 200,
        "content_type": "text/html",
        "title": "Alice Profile Page",
        "description": "Software engineer and OSINT researcher",
        "text": "Alice   is a\nresearcher",
        "links": ["https://example.org"],
        "fetched_at": "2026-01-01T00:05:00Z",
        "truncated": False,
        "byte_length": 123,
    }
    github_content = {
        "login": "alice",
        "name": "Alice Example",
        "bio": "Security researcher",
        "company": "Example Co",
        "location": "Remote",
        "blog": "https://alice.example",
        "html_url": "https://github.com/alice",
        "public_repos": 12,
        "created_at": "2020-01-01T00:00:00Z",
    }
    wiki_content = {
        "title": "Alice (researcher)",
        "extract": "Alice is a fictional researcher.",
        "description": "Fictional person",
        "url": "https://en.wikipedia.org/wiki/Alice_(researcher)",
        "pageid": 42,
    }
    evidence_content = {
        "evi_search": json.dumps(search_content).encode("utf-8"),
        "evi_fetch": json.dumps(fetch_content).encode("utf-8"),
        "evi_github": json.dumps(github_content).encode("utf-8"),
        "evi_wiki": json.dumps(wiki_content).encode("utf-8"),
        "evi_invalid": b"not-json \xff raw output",
    }
    return case, research_map, evidence, events, evidence_content


def test_build_dossier_contract_and_outputs() -> None:
    case, research_map, evidence, events, evidence_content = _fixtures()
    dossier = build_dossier(case, research_map, evidence, events, evidence_content)

    expected_keys = {
        "case_id",
        "case",
        "generated_at",
        "target",
        "summary",
        "methodology",
        "limitations",
        "entities",
        "profiles",
        "queries",
        "findings",
        "timeline",
        "sources",
        "gaps",
        "identities",
        "navigation",
    }
    assert expected_keys <= set(dossier)
    json.dumps(dossier)  # must be JSON-serializable
    assert dossier["case_id"] == CASE_ID
    assert dossier["case"]["id"] == CASE_ID
    assert isinstance(dossier["generated_at"], str)

    # Target resolution prefers the selector match even when it is not first.
    target = dossier["target"]
    assert target is not None
    assert target["name"] == "@alice"
    assert target["entity_type"] == "username"
    assert "https://github.com/alice" in target["identifiers"]
    assert target["notes"] == "Primary subject"
    assert len(dossier["entities"]) == 3

    # Profiles are deduped by URL, fetched entries sort first, and fetch metadata enriches.
    profiles = dossier["profiles"]
    assert [profile["url"] for profile in profiles] == [
        "https://github.com/alice",
        "https://social.example/alice",
        "https://en.wikipedia.org/wiki/Alice_(researcher)",
    ]
    github_profile = profiles[0]
    assert github_profile["domain"] == "github.com"
    assert github_profile["fetched"] is True
    assert github_profile["status"] == "profile"
    assert github_profile["title"] == "Alice Profile Page"
    assert github_profile["snippet"] == "Software engineer and OSINT researcher"
    assert github_profile["provider"] == "duckduckgo"
    assert {"evi_search", "evi_github", "evi_fetch"} <= set(github_profile["evidence_ids"])
    social_profile = profiles[1]
    assert social_profile["fetched"] is False
    assert social_profile["status"] == "profile"  # snippet mentions selector
    assert social_profile["domain"] == "social.example"
    wiki_profile = profiles[2]
    assert wiki_profile["status"] == "profile"
    assert wiki_profile["fetched"] is False
    assert "fictional researcher" in wiki_profile["snippet"]

    # Queries come from search-like tool_call_requested events only.
    queries = dossier["queries"]
    assert len(queries) == 2
    assert [query["query"] for query in queries] == ["alice", "alice"]
    assert queries[0]["tool_name"] == "web_search"
    assert queries[0]["tool"] == "web.web_search"
    assert queries[0]["provider"] == "web_search"
    assert queries[0]["arguments"] == {"query": "alice"}
    assert queries[0]["at"] == _at(1).isoformat()
    assert queries[0]["run_id"] == "run_1"
    assert queries[1]["tool_name"] == "github_user_search"
    assert queries[1]["arguments"] == {"username": "alice"}

    # Findings grouped by status with citation metadata resolved from evidence.
    findings = dossier["findings"]
    assert [item["id"] for item in findings["confirmed"]] == ["fnd_confirmed"]
    assert {item["id"] for item in findings["needs_review"]} == {
        "fnd_review",
        "fnd_candidate",
    }
    assert [item["id"] for item in findings["rejected"]] == ["fnd_rejected"]
    confirmed = findings["confirmed"][0]
    assert confirmed["status"] == "confirmed"
    assert confirmed["confidence"] == "probable"
    assert confirmed["analyst_note"] == "Verified against fetched page"
    assert findings["needs_review"][0]["confidence"] is None
    citations = {citation["id"]: citation for citation in confirmed["evidence"]}
    assert citations["evi_fetch"]["source_url"] == "mcp://web/web_fetch"
    assert citations["evi_fetch"]["domain"] == "github.com"
    assert citations["evi_fetch"]["title"] == "Alice Profile Page"
    assert citations["evi_search"]["domain"] == ""
    assert citations["evi_search"]["title"] == "alice"

    # Sources: tool names from parser_version, domains, titles, previews, missing/invalid.
    sources = {source["id"]: source for source in dossier["sources"]}
    assert len(sources) == len(evidence)
    assert sources["evi_search"]["tool_name"] == "web_search"
    assert sources["evi_search"]["domain"] == ""
    assert sources["evi_search"]["title"] == "alice"
    assert sources["evi_search"]["preview"]
    assert sources["evi_fetch"]["tool_name"] == "web_fetch"
    assert sources["evi_fetch"]["domain"] == "github.com"
    assert sources["evi_fetch"]["title"] == "Alice Profile Page"
    assert sources["evi_fetch"]["preview"] == "Alice is a researcher"
    assert sources["evi_fetch"]["redactions"] == ["email"]
    assert sources["evi_fetch"]["url"] == "https://github.com/alice"
    assert sources["evi_github"]["tool_name"] == "github_user_profile"
    assert sources["evi_github"]["domain"] == "github.com"
    assert sources["evi_github"]["title"] == "Alice Example"
    assert sources["evi_wiki"]["tool_name"] == "wikipedia_summary"
    assert sources["evi_wiki"]["domain"] == "en.wikipedia.org"
    assert sources["evi_wiki"]["title"] == "Alice (researcher)"
    assert sources["evi_wiki"]["preview"] == "Fictional person"
    assert sources["evi_invalid"]["tool_name"] == "custom"
    assert sources["evi_invalid"]["domain"] == "invalid.example"
    assert sources["evi_invalid"]["title"] == "https://invalid.example/page"
    assert "raw output" in sources["evi_invalid"]["preview"]
    assert sources["evi_missing"]["tool_name"] == "missing_tool"
    assert sources["evi_missing"]["title"] == "mcp://web/missing_tool"
    assert sources["evi_missing"]["preview"] == ""
    assert sources["evi_missing"]["domain"] == ""
    for source in sources.values():
        assert {
            "id",
            "url",
            "domain",
            "title",
            "source_url",
            "tool_call_id",
            "tool_name",
            "retrieved_at",
            "sha256",
            "preview",
            "parser_version",
            "size_bytes",
            "redactions",
        } <= set(source)

    # Timeline sorted ascending with all expected kinds.
    timeline = dossier["timeline"]
    timestamps = [entry["timestamp"] for entry in timeline]
    assert timestamps == sorted(timestamps)
    kinds = {entry["kind"] for entry in timeline}
    assert {"evidence", "model", "finding", "decision"} <= kinds
    assert any(
        entry["kind"] == "evidence" and entry["evidence_id"] == "evi_fetch" for entry in timeline
    )
    assert any(entry["kind"] == "model" and entry["title"] == "call_tool" for entry in timeline)
    assert any(entry["kind"] == "decision" and entry["title"] == "confirm" for entry in timeline)

    # Identities resolve entity names.
    identities = dossier["identities"]
    assert len(identities) == 1
    identity = identities[0]
    assert identity["id"] == "edge_same"
    assert identity["source_name"] == "Alice GitHub"
    assert identity["target_name"] == "@alice"
    assert identity["status"] == "confirmed"
    assert identity["note"] == "Matching handle"

    # Navigation and gaps.
    assert dossier["gaps"] == [
        {
            "id": "gap_1",
            "question": "Which aliases are confirmed?",
            "reason": "No authoritative source available yet",
            "status": "open",
        }
    ]
    navigation = dossier["navigation"]
    assert navigation["open_questions"][0]["question"] == "Does Alice use other aliases?"
    assert navigation["hypotheses"][0]["statement"].startswith("Alice GitHub")
    assert navigation["contradictions"][0]["description"].startswith("Wikipedia")

    # Methodology and limitations are derived from available events/evidence/map.
    methodology = dossier["methodology"]
    assert methodology["playbooks"] == []
    assert methodology["autonomy_modes"] == []
    assert methodology["tools_used"] == [
        "custom",
        "github_user_profile",
        "missing_tool",
        "web_fetch",
        "web_search",
        "wikipedia_summary",
    ]
    assert methodology["search_queries"] == 2
    assert methodology["evidence_items"] == 6
    assert methodology["model_turns"] == 1
    assert methodology["tool_calls"] == {
        "requested": 3,
        "executed": 0,
        "succeeded": 0,
        "failed": 0,
        "denied": 0,
    }
    limitations = dossier["limitations"]
    assert [item["question"] for item in limitations["open_gaps"]] == [
        "Which aliases are confirmed?"
    ]
    assert limitations["open_hypotheses"][0]["statement"].startswith("Alice GitHub")
    assert limitations["failed_tool_calls"] == []
    assert limitations["pending_identity_candidates"] == []

    # Exact summary counts.
    assert dossier["summary"] == {
        "entities": 3,
        "findings": 4,
        "confirmed_findings": 1,
        "needs_review_findings": 2,
        "rejected_findings": 1,
        "findings_with_confirmed_confidence": 0,
        "confidence_breakdown": {
            "confirmed": 0,
            "probable": 1,
            "unverified": 0,
            "inferred": 0,
            "speculative": 0,
            "unspecified": 3,
        },
        "evidence": 6,
        "sources": 6,
        "domains": 4,
        "queries": 2,
        "gaps": 1,
        "identities": 1,
    }


def test_format_dossier_markdown_includes_identity_fields_and_relationships() -> None:
    case = CaseRecord(
        id="case_identity_dossier",
        title="Identity dossier",
        question="Who is @alice?",
        selector="@alice",
        scope="Public sources only",
        authorization="Public sources only",
    )
    evidence = _evidence(
        "evi_alice",
        source_url="https://github.com/alice",
        parser_version="mcp_web.web_fetch@0.1.0",
        tool_call_id="call_1",
        retrieved_at=_at(1),
    )
    evidence_node = EvidenceNode(
        id="evi_alice",
        evidence_id="evi_alice",
        case_id=case.id,
        created_by=Actor.ANALYST,
        kind="evidence",
        summary="Profile snapshot",
    )
    alice = EntityNode(
        id="ent_alice_profile",
        case_id=case.id,
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.PROFILE,
        name="Alice Profile",
        identifiers=["@alice", "github:alice"],
        username="alice",
        email="alice@example.org",
        phone="+15550100",
        organization="Example Org",
        location="Berlin, DE",
        profile_url="https://github.com/alice",
        photo_url="https://cdn.example.org/alice.png",
        platforms=["GitHub", "Mastodon"],
        status="confirmed",
        confidence=0.9,
        evidence_ids=["evi_alice"],
        notes="Observed public profile",
    )
    github = EntityNode(
        id="ent_github",
        case_id=case.id,
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.DOMAIN,
        name="github.com",
        identifiers=["github.com"],
    )
    edge = ResearchEdge(
        id="edge_account",
        case_id=case.id,
        created_by=Actor.ANALYST,
        kind=EdgeKind.HAS_ACCOUNT,
        source_id=alice.id,
        target_id=github.id,
        note="Profile hosted on GitHub",
        confidence=0.8,
        evidence_ids=["evi_alice"],
    )
    research_map = ResearchMap(case_id=case.id, nodes=[alice, github, evidence_node], edges=[edge])
    dossier = build_dossier(case, research_map, [evidence], [])
    assert dossier["target"] is not None
    assert dossier["target"]["username"] == "alice"
    assert dossier["target"]["email"] == "alice@example.org"
    assert dossier["target"]["photo_url"] == "https://cdn.example.org/alice.png"
    assert dossier["target"]["status"] == "confirmed"
    assert dossier["target"]["evidence_ids"] == ["evi_alice"]
    entity = next(item for item in dossier["entities"] if item["id"] == alice.id)
    assert entity["platforms"] == ["GitHub", "Mastodon"]
    assert entity["evidence_count"] == 1
    relationship = next(item for item in dossier["relationships"] if item["id"] == edge.id)
    assert relationship["kind"] == "has_account"
    assert relationship["evidence_ids"] == ["evi_alice"]
    markdown = format_dossier_markdown(dossier)
    assert "## Entities" in markdown
    assert "**Photo:** https://cdn.example.org/alice.png" in markdown
    assert "username: `alice`" in markdown
    assert "email: `alice@example.org`" in markdown
    assert "status: `confirmed`" in markdown
    assert "evidence: `evi_alice`" in markdown
    assert "has_account" in markdown
    assert "Profile hosted on GitHub" in markdown


def test_build_dossier_handles_missing_content_mapping() -> None:
    case, research_map, evidence, events, _ = _fixtures()
    dossier = build_dossier(case, research_map, evidence, events, None)
    assert len(dossier["sources"]) == len(evidence)
    assert all(source["preview"] == "" for source in dossier["sources"])
    assert dossier["profiles"] == []
    assert dossier["summary"]["queries"] == 2


def test_build_dossier_loads_content_lazily_with_output_parity() -> None:
    case, research_map, evidence, events, evidence_content = _fixtures()
    loaded: list[str] = []

    def loader(record: Any) -> bytes | None:
        loaded.append(record.id)
        return evidence_content.get(record.id)

    lazy = build_dossier(case, research_map, evidence, events, content_loader=loader)
    baseline = build_dossier(case, research_map, evidence, events, evidence_content)
    assert loaded == [record.id for record in evidence]
    assert {k: v for k, v in lazy.items() if k != "generated_at"} == {
        k: v for k, v in baseline.items() if k != "generated_at"
    }


def test_build_dossier_bounds_large_content_and_skips_oversized_json_parse() -> None:
    case, research_map, evidence, events, evidence_content = _fixtures()
    large = b'{"title":"Huge Title","text":"' + b"A" * 600_000 + b'"}'
    large_record = _evidence(
        "evi_large",
        source_url="https://large.example/page",
        parser_version="raw.custom@0.1.0",
        tool_call_id="call_large",
        retrieved_at=_at(20),
        size_bytes=len(large),
    )
    loaded: dict[str, bytes] = {**evidence_content, large_record.id: large}
    dossier = build_dossier(
        case,
        research_map,
        [*evidence, large_record],
        events,
        loaded,
    )
    source = next(item for item in dossier["sources"] if item["id"] == "evi_large")
    assert source["title"] == "https://large.example/page"
    assert source["preview"].startswith('{"title":"Huge Title"')
    assert len(source["preview"]) <= 240
    assert "A" * 1000 not in source["preview"]


def test_service_dossier_skips_binary_blob_reads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = ScoutService(
        data_dir=tmp_path / "dossier-binary",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Binary dossier",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        evidence_specs = [
            ("evi_png", "image/png", b"\x89PNG\r\n\x1a\n\x00\x00\x00IHDR" + b"\x00" * 64),
            ("evi_audio", "audio/mpeg", b"ID3\x04\x00\x00\x00\x00\x00\x00"),
            ("evi_video", "video/mp4", b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00"),
            ("evi_pdf", "application/pdf", b"%PDF-1.7\n\x00binary\x01\x02"),
            ("evi_bin", "application/octet-stream", b"\x00\x01\x02\x03" * 32),
            ("evi_text", "text/plain", b"Plain text dossier preview"),
            ("evi_json", "application/json", b'{"title":"JSON title","text":"JSON preview"}'),
        ]
        refs: dict[str, str] = {}
        for offset, (evidence_id, content_type, payload) in enumerate(evidence_specs):
            digest, size, ref = store.blobs.put(payload)
            refs[evidence_id] = ref
            record = EvidenceRecord(
                id=evidence_id,
                case_id=case.id,
                source_url=f"https://example.test/{evidence_id}",
                retrieved_at=_at(30 + offset),
                content_type=content_type,
                sha256=digest,
                size_bytes=size,
                blob_ref=ref,
                tool_call_id=f"call_{evidence_id}",
                parser_version="raw.custom@0.1.0",
            )
            store.append_event(
                EventType.EVIDENCE_STORED,
                Actor.SYSTEM,
                {"record": record.model_dump(mode="json")},
            )

        read_refs: list[str] = []
        original_read_prefix = store.blobs.read_prefix

        def counting_read_prefix(blob_ref: str, max_bytes: int) -> bytes:
            read_refs.append(blob_ref)
            return original_read_prefix(blob_ref, max_bytes)

        monkeypatch.setattr(store.blobs, "read_prefix", counting_read_prefix)
        dossier = service.build_dossier(case.id)
        sources = {source["id"]: source for source in dossier["sources"]}
        assert set(sources) == {evidence_id for evidence_id, _, _ in evidence_specs}
        binary_ids = ("evi_png", "evi_audio", "evi_video", "evi_pdf", "evi_bin")
        for evidence_id in binary_ids:
            assert sources[evidence_id]["preview"] == ""
            assert sources[evidence_id]["title"] == f"https://example.test/{evidence_id}"
        assert sources["evi_text"]["preview"] == "Plain text dossier preview"
        assert sources["evi_json"]["title"] == "JSON title"
        assert sources["evi_json"]["preview"] == "JSON preview"
        binary_refs = {refs[evidence_id] for evidence_id in binary_ids}
        assert binary_refs.isdisjoint(read_refs)
        assert refs["evi_text"] in read_refs
        assert refs["evi_json"] in read_refs
    finally:
        service.close()


def test_format_dossier_markdown_contains_key_sections_and_urls() -> None:
    case, research_map, evidence, events, evidence_content = _fixtures()
    dossier = build_dossier(case, research_map, evidence, events, evidence_content)
    markdown = format_dossier_markdown(dossier)
    assert "# Dossier — @alice" in markdown
    assert "https://github.com/alice" in markdown
    assert "https://en.wikipedia.org/wiki/Alice_(researcher)" in markdown
    assert "Alice maintains github.com/alice" in markdown
    assert "## Sources" in markdown
    assert "## Findings" in markdown
    assert "## Queries" in markdown
    assert "## Gaps" in markdown
    assert "## Methodology" in markdown
    assert "## Limitations and open questions" in markdown
    assert "confidence: probable" in markdown
    assert "Which aliases are confirmed?" in markdown
    assert "evi_fetch" in markdown


def test_dossier_limitations_distinguish_failed_calls_and_pending_identities() -> None:
    case, research_map, evidence, events, evidence_content = _fixtures()
    candidate_edge = ResearchEdge(
        id="edge_candidate",
        case_id=CASE_ID,
        created_by=Actor.AGENT,
        kind=EdgeKind.SAME_AS,
        source_id="ent_alice",
        target_id="ent_other",
        note="Similar avatar only",
        same_as_status=SameAsStatus.CANDIDATE,
    )
    updated_map = ResearchMap(
        case_id=CASE_ID,
        nodes=list(research_map.nodes),
        edges=[*research_map.edges, candidate_edge],
    )
    extra_events = [
        *events,
        _event(
            "evt_run_started",
            9,
            EventType.RUN_STARTED,
            _at(-1),
            {"playbook": "person_username", "mode": "restricted"},
        ),
        _event(
            "evt_failed_call",
            10,
            EventType.TOOL_CALL_EXECUTED,
            _at(7),
            {
                "tool_call_id": "call_fail",
                "tool_id": "web.web_fetch",
                "tool_name": "web_fetch",
                "status": "error",
                "error": "request timed out",
            },
        ),
        _event(
            "evt_empty_success",
            11,
            EventType.TOOL_CALL_EXECUTED,
            _at(8),
            {
                "tool_call_id": "call_empty",
                "tool_id": "web.web_search",
                "tool_name": "web_search",
                "status": "ok",
                "evidence_id": "evi_search",
            },
        ),
    ]
    dossier = build_dossier(case, updated_map, evidence, extra_events, evidence_content)
    methodology = dossier["methodology"]
    assert methodology["playbooks"] == ["person_username"]
    assert methodology["autonomy_modes"] == ["restricted"]
    assert methodology["tool_calls"] == {
        "requested": 3,
        "executed": 2,
        "succeeded": 1,
        "failed": 1,
        "denied": 0,
    }
    limitations = dossier["limitations"]
    assert len(limitations["failed_tool_calls"]) == 1
    failed = limitations["failed_tool_calls"][0]
    assert failed["tool_call_id"] == "call_fail"
    assert failed["tool_name"] == "web_fetch"
    assert failed["error"] == "request timed out"
    pending = limitations["pending_identity_candidates"]
    assert len(pending) == 1
    assert pending[0]["id"] == "edge_candidate"
    assert pending[0]["source_id"] == "ent_alice"
    assert pending[0]["target_id"] == "ent_other"
    assert pending[0]["status"] == "candidate"
    assert pending[0]["note"] == "Similar avatar only"

    markdown = format_dossier_markdown(dossier)
    assert "## Methodology" in markdown
    assert "- Playbooks: person_username" in markdown
    assert "## Limitations and open questions" in markdown
    assert "Tool call failed (not an empty result): `web_fetch`" in markdown
    assert "call_fail" in markdown
    assert "Pending identity match" in markdown
    assert "Similar avatar only" in markdown
