from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from scout import __version__
from scout.api.app import create_app
from scout.domain.base import Actor
from scout.domain.case import CaseRecord
from scout.domain.events import EventType
from scout.domain.evidence import EvidenceRecord
from scout.domain.policy import AutonomyMode
from scout.domain.research_map import (
    EntityNode,
    EntityType,
    EvidenceNode,
    FindingConfidence,
    FindingNode,
    FindingStatus,
    ResearchMap,
)
from scout.domain.tools import NoiseLevel, ToolClass, ToolManifest
from scout.dossier import build_dossier, format_dossier_markdown
from scout.providers.demo import DemoProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime.claim_verifier import verify_claim
from scout.runtime.engine import RunEngine, evidence_content_fingerprint
from scout.runtime.report import ReportBuilder
from scout.runtime.service import ScoutService
from scout.store.case_store import StoreManager
from scout.store.models import RunRecord, RunStatus
from scout.tools.gateway import MCPGateway, ToolCallResult, ToolGatewayError, ToolNotFoundError

HEADERS = {"X-Scout-Token": "test-token"}
BASE_TIME = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)


class _ActionProvider(DemoProvider):
    def __init__(self, decide: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        super().__init__()
        self._decide_fn = decide
        self.states: list[dict[str, Any]] = []

    def _decide(self, state: dict[str, Any]) -> dict[str, Any]:
        self.states.append(state)
        return self._decide_fn(state)


class _FakeGateway:
    def __init__(self, manifest: ToolManifest) -> None:
        self.manifest = manifest
        self.calls: list[dict[str, Any]] = []

    def list_manifests(self) -> list[ToolManifest]:
        return [self.manifest]

    def get_manifest(self, tool_id: str) -> ToolManifest:
        if tool_id != self.manifest.id:
            raise ToolNotFoundError(tool_id)
        return self.manifest

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> ToolCallResult:
        raise NotImplementedError

    def close(self) -> None:
        return None


class _ErrorGateway(_FakeGateway):
    def __init__(self, manifest: ToolManifest, error: str) -> None:
        super().__init__(manifest)
        self.error = error

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> ToolCallResult:
        self.calls.append({"tool_id": tool_id, "arguments": dict(arguments)})
        raise ToolGatewayError(self.error)


class _JsonGateway(_FakeGateway):
    def __init__(self, manifest: ToolManifest, payloads: list[dict[str, Any]]) -> None:
        super().__init__(manifest)
        self.payloads = payloads

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> ToolCallResult:
        index = len(self.calls)
        self.calls.append({"tool_id": tool_id, "arguments": dict(arguments)})
        payload = self.payloads[min(index, len(self.payloads) - 1)]
        return ToolCallResult(
            tool_id=self.manifest.id,
            tool_name=self.manifest.name,
            server_id=self.manifest.server_id,
            raw_text=json.dumps(payload),
            content_type="application/json",
            parsed_json=payload,
            duration_ms=1.5,
        )


def _manifest(
    *,
    tool_id: str = "web.web_fetch",
    server_id: str = "web",
    name: str = "web_fetch",
) -> ToolManifest:
    return ToolManifest(
        id=tool_id,
        server_id=server_id,
        name=name,
        description="Harness regression fixture",
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        tool_class=ToolClass.PASSIVE,
        noise_level=NoiseLevel.NONE,
        parser_version=f"mcp_{server_id}.{name}@0.1.0",
    )


@contextmanager
def _service(
    tmp_path: Path,
    provider: Any,
    gateway: Any,
) -> Iterator[ScoutService]:
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=provider,
        gateway=cast(MCPGateway, gateway),
        token="test-token",
    )
    try:
        yield service
    finally:
        service.close()


def _case(service: ScoutService, selector: str = "@alice") -> str:
    return service.create_case(
        title="Harness review fixes",
        question=f"What is known about {selector}?",
        selector=selector,
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    ).id


def _evidence_record(
    case_id: str,
    evidence_id: str,
    *,
    source_url: str,
    parser_version: str,
    text: str,
    retrieved_at: datetime | None = None,
    sha256: str | None = None,
    tool_inputs: dict[str, Any] | None = None,
) -> EvidenceRecord:
    data = text.encode("utf-8")
    digest = sha256 or hashlib.sha256(data).hexdigest()
    return EvidenceRecord(
        id=evidence_id,
        case_id=case_id,
        source_url=source_url,
        retrieved_at=retrieved_at or BASE_TIME,
        content_type="application/json",
        sha256=digest,
        size_bytes=len(data),
        blob_ref=f"sha256/{digest}",
        tool_call_id=f"call_{evidence_id}",
        tool_inputs=tool_inputs or {},
        parser_version=parser_version,
    )


def _store_evidence(
    service: ScoutService,
    case_id: str,
    evidence_id: str,
    payload: bytes | str,
) -> EvidenceRecord:
    store = service.manager.get_store(case_id)
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    sha256, size_bytes, blob_ref = store.blobs.put(raw)
    record = EvidenceRecord(
        id=evidence_id,
        case_id=case_id,
        source_url="https://example.test/evidence",
        retrieved_at=BASE_TIME,
        content_type="application/json",
        sha256=sha256,
        size_bytes=size_bytes,
        blob_ref=blob_ref,
        tool_call_id=f"call_{evidence_id}",
        tool_inputs={},
        parser_version="mcp_web.web_fetch@0.1.0",
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json"), "node_id": evidence_id},
    )
    node = EvidenceNode(
        id=evidence_id,
        evidence_id=evidence_id,
        case_id=case_id,
        created_by=Actor.AGENT,
        kind="evidence",
        summary=f"evidence {evidence_id}",
    )
    store.append_event(
        EventType.NODE_ADDED,
        Actor.AGENT,
        {"node": node.model_dump(mode="json")},
    )
    return record


# ---------------------------------------------------------------------------
# 1. Failed tool calls are retained as citable evidence
# ---------------------------------------------------------------------------


def test_tool_gateway_error_is_retained_as_redacted_citable_evidence(
    tmp_path: Path,
) -> None:
    secret = "supersecret123"
    gateway = _ErrorGateway(
        _manifest(),
        f"HTTP error 404 fetching https://example.test/missing (api_key={secret})",
    )

    def decide(state: dict[str, Any]) -> dict[str, Any]:
        observations = [item for item in state.get("observations", []) if isinstance(item, dict)]
        nodes = state.get("map", {}).get("nodes", [])
        if any(isinstance(node, dict) and node.get("kind") == "finding" for node in nodes):
            return {"action": "finish", "summary": "done"}
        if not observations:
            return {
                "action": "call_tool",
                "tool_id": "web.web_fetch",
                "arguments": {"url": "https://example.test/missing"},
                "rationale": "Check the URL.",
            }
        evidence_id = observations[-1].get("evidence_id")
        return {
            "action": "propose_finding",
            "claim": "Fetching https://example.test/missing returned HTTP 404.",
            "evidence_ids": [evidence_id],
            "confidence": "probable",
            "rationale": "HTTP 404 error evidence.",
        }

    provider = _ActionProvider(decide)
    with _service(tmp_path, provider, gateway) as service:
        case_id = _case(service)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        executed = [
            event
            for event in events
            if event.type is EventType.TOOL_CALL_EXECUTED
            and event.payload.get("tool_name") == "web_fetch"
        ]
        assert len(executed) == 1
        executed_payload = executed[0].payload
        evidence_id = executed_payload.get("evidence_id")
        assert isinstance(evidence_id, str)
        assert executed_payload.get("status") == "error"
        assert executed_payload.get("evidence_id") == evidence_id

        record = store.get_evidence(evidence_id)
        assert record is not None
        assert record.source_url == "mcp://web/web_fetch"
        assert record.tool_inputs == {"url": "https://example.test/missing"}
        assert "api_key" in record.redactions
        assert store.blobs.exists(record.blob_ref)
        blob_text = store.blobs.get(record.blob_ref).decode("utf-8", errors="replace")
        assert "404" in blob_text
        assert "https://example.test/missing" in blob_text
        assert secret not in blob_text
        assert "[REDACTED:api_key]" in blob_text
        assert len(blob_text.encode("utf-8")) <= 16_000
        stored_event = next(
            event
            for event in events
            if event.type is EventType.EVIDENCE_STORED
            and cast(dict[str, Any], event.payload.get("record") or {}).get("id") == evidence_id
        )
        assert stored_event.payload.get("node_id") == evidence_id
        assert any(
            event.type is EventType.NODE_ADDED
            and isinstance(event.payload.get("node"), dict)
            and cast(dict[str, Any], event.payload["node"]).get("id") == evidence_id
            for event in events
        )

        map_nodes = service.get_map(case_id).nodes
        assert any(
            isinstance(node, EvidenceNode) and node.evidence_id == evidence_id for node in map_nodes
        )
        findings = [node for node in map_nodes if isinstance(node, FindingNode)]
        assert len(findings) == 1
        assert findings[0].evidence_ids == [evidence_id]
        assert findings[0].status is FindingStatus.NEEDS_REVIEW

        raw_observations = run.checkpoint.get("observations")
        observations = (
            [item for item in raw_observations if isinstance(item, dict)]
            if isinstance(raw_observations, list)
            else []
        )
        error_observation = next(item for item in observations if item.get("status") == "error")
        assert error_observation.get("evidence_id") == evidence_id
        assert "404" in str(error_observation.get("result_text"))


def test_tool_gateway_error_evidence_payload_is_bounded(tmp_path: Path) -> None:
    huge_argument = "x" * 100_000
    gateway = _ErrorGateway(_manifest(), "HTTP error 502 fetching https://example.test/big")
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "web.web_fetch",
                "arguments": {
                    "url": "https://example.test/big",
                    "padding": huge_argument,
                    "api_key": "hidden-value-12345",
                },
                "rationale": "Large argument fixture.",
            },
            {"action": "finish", "summary": "done"},
        ]
    )
    with _service(tmp_path, provider, gateway) as service:
        case_id = _case(service)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=4,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        records = store.list_evidence()
        assert len(records) == 1
        blob_text = store.blobs.get(records[0].blob_ref).decode("utf-8", errors="replace")
        assert len(blob_text.encode("utf-8")) <= 16_000
        assert "hidden-value-12345" not in blob_text


# ---------------------------------------------------------------------------
# 2. Claim verifier regressions: shorthands, list counts, inflections
# ---------------------------------------------------------------------------


def _route_dkim_evidence(selector_count: int = 7) -> str:
    return json.dumps(
        {
            "domain": "example.test",
            "mx": {
                "found": True,
                "records": [
                    {"name": "route1.mx.cloudflare.net", "type": "MX", "priority": 10},
                    {"name": "route2.mx.cloudflare.net", "type": "MX", "priority": 20},
                    {"name": "route3.mx.cloudflare.net", "type": "MX", "priority": 30},
                ],
            },
            "dkim": {
                "found": False,
                "keys": [],
                "selectors_checked": [f"selector{index}" for index in range(selector_count)],
            },
        }
    )


def test_verifier_expands_bounded_shorthand_ranges_and_lists() -> None:
    evidence = _route_dkim_evidence()

    range_result = verify_claim(
        "MX records route1-3.mx.cloudflare.net are present.",
        [evidence],
    )
    assert range_result.supported is True
    assert range_result.missing_identifiers == []

    list_result = verify_claim(
        "MX records route1/2/3.mx.cloudflare.net are present.",
        [evidence],
    )
    assert list_result.supported is True
    assert list_result.missing_identifiers == []

    comma_result = verify_claim(
        "MX records route1,2,3.mx.cloudflare.net are present.",
        [evidence],
    )
    assert comma_result.supported is True

    repeated_prefix = verify_claim(
        "MX records route1/route2/route3.mx.cloudflare.net are present.",
        [evidence],
    )
    assert repeated_prefix.supported is True

    missing_middle = json.dumps(
        {
            "mx": {
                "records": [
                    {"name": "route1.mx.cloudflare.net"},
                    {"name": "route3.mx.cloudflare.net"},
                ]
            }
        }
    )
    missing_result = verify_claim(
        "MX records route1-3.mx.cloudflare.net exist.",
        [missing_middle],
    )
    assert missing_result.supported is False
    assert any("route2.mx.cloudflare.net" in item for item in missing_result.missing_identifiers)


def test_verifier_list_length_counts_must_match_json_list_length() -> None:
    evidence = _route_dkim_evidence(selector_count=7)
    supported = verify_claim(
        "No DKIM keys were found on 7 selectors checked.",
        [evidence],
    )
    assert supported.supported is True
    assert supported.missing_numbers == []

    wrong_count = verify_claim(
        "No DKIM keys were found on 8 selectors checked.",
        [evidence],
    )
    assert wrong_count.supported is False
    assert "8" in wrong_count.missing_numbers

    shorter_evidence = _route_dkim_evidence(selector_count=6)
    wrong_for_list = verify_claim(
        "No DKIM keys were found on 7 selectors checked.",
        [shorter_evidence],
    )
    assert wrong_for_list.supported is False
    assert "7" in wrong_for_list.missing_numbers


def test_verifier_normalizes_conservative_morphology_and_registration_inflections() -> None:
    evidence = json.dumps(
        {
            "domain": "example.test",
            "whois": {
                "registration": "2012-06-10",
                "expiration": "2027-06-10",
                "status": "clientTransferProhibited",
            },
            "privacy": {"redaction": True},
        }
    )

    supported = verify_claim(
        "The domain registered in 2012-06-10 expires 2027-06-10 with redacted registrant data.",
        [evidence],
    )
    assert supported.supported is True
    assert supported.missing_terms == ["data"]

    clean = verify_claim(
        "The domain registered on 2012-06-10 expires 2027-06-10 and is redacted.",
        [evidence],
    )
    assert clean.supported is True
    assert clean.missing_terms == []

    fabricated = verify_claim(
        "The domain registered on 2030-01-01 expires 2027-06-10 and is redacted.",
        [evidence],
    )
    assert fabricated.supported is False
    assert any("2030" in item for item in fabricated.missing_numbers)


# ---------------------------------------------------------------------------
# 3. Cross-run evidence deduplication and existing evidence visibility
# ---------------------------------------------------------------------------


def test_cross_run_identical_content_reuses_evidence_and_shows_existing_evidence(
    tmp_path: Path,
) -> None:
    payloads = [
        {"title": "Alice page", "body": "stable content", "fetched_at": "2026-01-01T00:00:00Z"},
        {"title": "Alice page", "body": "stable content", "fetched_at": "2026-01-02T00:00:00Z"},
        {"title": "Alice page", "body": "changed content", "fetched_at": "2026-01-03T00:00:00Z"},
    ]
    gateway = _JsonGateway(_manifest(), payloads)

    def decide(state: dict[str, Any]) -> dict[str, Any]:
        observations = [item for item in state.get("observations", []) if isinstance(item, dict)]
        if observations:
            return {"action": "finish", "summary": "done"}
        return {
            "action": "call_tool",
            "tool_id": "web.web_fetch",
            "arguments": {"url": "https://example.test/page"},
            "rationale": "Fetch page.",
        }

    provider = _ActionProvider(decide)
    with _service(tmp_path, provider, gateway) as service:
        case_id = _case(service)
        run_one = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=4, background=False
        )
        assert run_one.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        records_after_one = store.list_evidence()
        assert len(records_after_one) == 1
        first_id = records_after_one[0].id

        run_two = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=4, background=False
        )
        assert run_two.status is RunStatus.COMPLETED
        assert len(gateway.calls) == 2
        records_after_two = store.list_evidence()
        assert len(records_after_two) == 1
        assert records_after_two[0].id == first_id
        map_nodes = service.get_map(case_id).nodes
        assert len([node for node in map_nodes if isinstance(node, EvidenceNode)]) == 1
        blob_files = [path for path in store.blobs.blobs_dir.rglob("*") if path.is_file()]
        assert len(blob_files) == 1

        run_two_events = store.list_events(run_id=run_two.id)
        executed_two = next(
            event for event in run_two_events if event.type is EventType.TOOL_CALL_EXECUTED
        )
        assert executed_two.payload.get("evidence_id") == first_id
        assert executed_two.payload.get("deduplicated") is True
        assert executed_two.payload.get("reused_evidence_id") == first_id
        assert "identical content" in str(executed_two.payload.get("note"))
        assert not any(event.type is EventType.EVIDENCE_STORED for event in run_two_events)
        raw_observations_two = run_two.checkpoint.get("observations")
        observations_two = (
            [item for item in raw_observations_two if isinstance(item, dict)]
            if isinstance(raw_observations_two, list)
            else []
        )
        assert observations_two[0].get("evidence_id") == first_id
        assert observations_two[0].get("deduplicated") is True

        # The second run planner state exposes prior evidence for citation/reuse.
        states_with_prior = [
            state
            for state in provider.states
            if any(
                item.get("evidence_id") == first_id
                for item in state.get("existing_evidence", [])
                if isinstance(item, dict)
            )
        ]
        assert states_with_prior
        prior_entry = next(
            item
            for item in states_with_prior[0]["existing_evidence"]
            if isinstance(item, dict) and item.get("evidence_id") == first_id
        )
        assert prior_entry["source_url"] == "mcp://web/web_fetch"
        assert prior_entry["tool_inputs"] == {"url": "https://example.test/page"}

        # Meaningfully changed content is stored as new evidence.
        run_three = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=4, background=False
        )
        assert run_three.status is RunStatus.COMPLETED
        assert len(gateway.calls) == 3
        records_after_three = store.list_evidence()
        assert len(records_after_three) == 2
        new_record = records_after_three[-1]
        assert new_record.id != first_id
        executed_three = next(
            event
            for event in store.list_events(run_id=run_three.id)
            if event.type is EventType.TOOL_CALL_EXECUTED
        )
        assert executed_three.payload.get("evidence_id") == new_record.id
        assert not executed_three.payload.get("deduplicated")
        assert b"changed content" in store.blobs.get(new_record.blob_ref)


def test_evidence_fingerprint_ignores_volatile_envelope_but_keeps_result_dates() -> None:
    first = json.dumps(
        {
            "title": "Alice page",
            "fetched_at": "2026-01-01T00:00:00Z",
            "response_time_ms": 12,
            "created_at": "2020-01-01T00:00:00Z",
            "nested": {"retrieved_at": "2026-01-01T00:00:00Z", "value": 1},
        }
    )
    second = json.dumps(
        {
            "title": "Alice page",
            "fetched_at": "2026-02-01T00:00:00Z",
            "response_time_ms": 99,
            "created_at": "2020-01-01T00:00:00Z",
            "nested": {"retrieved_at": "2026-02-01T00:00:00Z", "value": 1},
        }
    )
    changed_date = json.dumps(
        {
            "title": "Alice page",
            "fetched_at": "2026-01-01T00:00:00Z",
            "response_time_ms": 12,
            "created_at": "2021-01-01T00:00:00Z",
            "nested": {"retrieved_at": "2026-01-01T00:00:00Z", "value": 1},
        }
    )
    assert evidence_content_fingerprint(first) == evidence_content_fingerprint(second)
    assert evidence_content_fingerprint(first) != evidence_content_fingerprint(changed_date)
    assert evidence_content_fingerprint("  same\n text ") == evidence_content_fingerprint(
        "same text"
    )


def test_cross_run_dedupe_skips_existing_record_with_missing_blob(tmp_path: Path) -> None:
    payload = {"title": "Alice page", "body": "stable content"}
    gateway = _JsonGateway(_manifest(), [payload])

    def decide(state: dict[str, Any]) -> dict[str, Any]:
        observations = [item for item in state.get("observations", []) if isinstance(item, dict)]
        if observations:
            return {"action": "finish", "summary": "done"}
        return {
            "action": "call_tool",
            "tool_id": "web.web_fetch",
            "arguments": {"url": "https://example.test/page"},
            "rationale": "Fetch page.",
        }

    with _service(tmp_path, _ActionProvider(decide), gateway) as service:
        case_id = _case(service)
        service.start_run(case_id, mode=AutonomyMode.RESTRICTED, max_steps=4, background=False)
        store = service.manager.get_store(case_id)
        first = store.list_evidence()[0]
        assert store.blobs.delete(first.blob_ref) is True
        run_two = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=4, background=False
        )
        assert len(store.list_evidence()) == 2
        executed = next(
            event
            for event in store.list_events(run_id=run_two.id)
            if event.type is EventType.TOOL_CALL_EXECUTED
        )
        assert not executed.payload.get("deduplicated")


# ---------------------------------------------------------------------------
# 4. Dossier search hygiene, stale snippets, mirrors, source dedupe
# ---------------------------------------------------------------------------


def test_dossier_filters_unrelated_search_results_and_tracks_stale_snippets_and_mirrors() -> None:
    case = CaseRecord(
        id="case_profile_hygiene",
        title="Profile hygiene",
        question="Who is @alice?",
        selector="@alice",
        scope="Synthetic fixture data only",
        authorization="Synthetic fixture authorization",
    )
    search_content = {
        "query": "alice",
        "providers": ["exa", "wikipedia"],
        "results": [
            {
                "title": "Alice (@alice) on GitHub",
                "url": "https://github.com/alice",
                "snippet": "Alice profile",
                "provider": "duckduckgo",
            },
            {
                "title": "Central Saint Giles",
                "url": "https://en.wikipedia.org/wiki/Central_Saint_Giles",
                "snippet": "A building in London",
                "provider": "wikipedia",
            },
            {
                "title": "Deepfake",
                "url": "https://en.wikipedia.org/wiki/Deepfake",
                "snippet": "Synthetic media",
                "provider": "wikipedia",
            },
            {
                "title": "Marc Andreessen",
                "url": "https://en.wikipedia.org/wiki/Marc_Andreessen",
                "snippet": "Entrepreneur",
                "provider": "wikipedia",
            },
            {
                "title": "Alice from errored provider",
                "url": "https://github.com/alice-errored",
                "snippet": "Alice duplicate from exa",
                "provider": "exa",
            },
            {
                "title": "Alice on Nitter mirror",
                "url": "https://nitter.net/alice",
                "snippet": "Alice posts mirrored",
                "provider": "wikipedia",
            },
        ],
        "errors": [{"provider": "exa", "error": "rate limited"}],
    }
    stale_search_content = {
        "query": "alice",
        "providers": ["duckduckgo"],
        "results": [
            {
                "title": "Alice Projects",
                "url": "https://example.org/alice/",
                "snippet": "Alice has ten projects",
                "provider": "duckduckgo",
            }
        ],
        "errors": [],
    }
    fetch_content = {
        "url": "https://example.org/alice",
        "final_url": "https://example.org/alice",
        "status_code": 200,
        "title": "Alice Projects",
        "description": "Alice has eleven projects",
        "text": "Alice has eleven projects",
        "fetched_at": "2026-03-01T00:00:00Z",
    }
    search_text = json.dumps(search_content)
    stale_search_text = json.dumps(stale_search_content)
    fetch_text = json.dumps(fetch_content)
    evidence = [
        _evidence_record(
            case.id,
            "evi_search",
            source_url="mcp://web/web_search",
            parser_version="mcp_web.web_search@0.1.0",
            text=search_text,
            retrieved_at=BASE_TIME,
        ),
        _evidence_record(
            case.id,
            "evi_stale_search",
            source_url="mcp://web/web_search",
            parser_version="mcp_web.web_search@0.1.0",
            text=stale_search_text,
            retrieved_at=BASE_TIME + timedelta(minutes=1),
        ),
        _evidence_record(
            case.id,
            "evi_fetch",
            source_url="mcp://web/web_fetch",
            parser_version="mcp_web.web_fetch@0.1.0",
            text=fetch_text,
            retrieved_at=BASE_TIME + timedelta(minutes=2),
        ),
    ]
    evidence_content = {
        "evi_search": search_text.encode("utf-8"),
        "evi_stale_search": stale_search_text.encode("utf-8"),
        "evi_fetch": fetch_text.encode("utf-8"),
    }

    dossier = build_dossier(
        case,
        ResearchMap(case_id=case.id, nodes=[], edges=[]),
        evidence,
        [],
        evidence_content,
    )
    profiles_by_url = {profile["url"]: profile for profile in dossier["profiles"]}
    assert "https://en.wikipedia.org/wiki/Central_Saint_Giles" not in profiles_by_url
    assert "https://en.wikipedia.org/wiki/Deepfake" not in profiles_by_url
    assert "https://en.wikipedia.org/wiki/Marc_Andreessen" not in profiles_by_url
    assert "https://github.com/alice-errored" not in profiles_by_url
    assert "https://github.com/alice" in profiles_by_url
    assert dossier["methodology"]["irrelevant_search_results_filtered"] == 4
    assert dossier["limitations"]["irrelevant_search_results_filtered"] == 4
    assert "irrelevant_search_results_note" in dossier["limitations"]

    github_profile = profiles_by_url["https://github.com/alice"]
    assert github_profile["partial_provider_result"] is True
    assert any("exa" in item for item in github_profile["provider_errors"])

    stale_profile = profiles_by_url["https://example.org/alice"]
    assert stale_profile["fetched"] is True
    assert stale_profile["snippet"] == "Alice has eleven projects"
    assert stale_profile["search_snippet"] == "Alice has ten projects"
    assert stale_profile["live_description"] == "Alice has eleven projects"
    assert stale_profile["snippet_possibly_stale"] is True
    assert stale_profile["snippet_provider"] == "duckduckgo"
    assert stale_profile["snippet_evidence_id"] == "evi_stale_search"
    assert stale_profile["snippet_retrieved_at"] == (BASE_TIME + timedelta(minutes=1)).isoformat()
    assert stale_profile["fetched_evidence_id"] == "evi_fetch"
    assert stale_profile["fetched_at"] == "2026-03-01T00:00:00Z"
    assert stale_profile["page_retrieved_at"] == (BASE_TIME + timedelta(minutes=2)).isoformat()
    assert stale_profile["credibility"] == "primary"
    assert {"evi_stale_search", "evi_fetch"} <= set(stale_profile["evidence_ids"])

    mirror_profile = profiles_by_url["https://nitter.net/alice"]
    assert mirror_profile["mirror"] is True
    assert mirror_profile["credibility"] == "mirror"
    markdown = format_dossier_markdown(dossier)
    assert "mirror (unverified)" in markdown
    assert "search snippet (possibly stale)" in markdown
    assert "Central Saint Giles" not in markdown
    assert "search result(s) were filtered out" in markdown


def test_dossier_and_report_deduplicate_identical_content_sources(tmp_path: Path) -> None:
    provider = ScriptedProvider([])
    with _service(tmp_path, provider, _ErrorGateway(_manifest(), "unused")) as service:
        case_id = _case(service)
        store = service.manager.get_store(case_id)
        payload = b'{"title":"Same content"}'
        sha256, size_bytes, blob_ref = store.blobs.put(payload)
        records = [
            EvidenceRecord(
                id=f"evi_dup_{index}",
                case_id=case_id,
                source_url="mcp://web/web_fetch",
                retrieved_at=BASE_TIME + timedelta(minutes=index),
                content_type="application/json",
                sha256=sha256,
                size_bytes=size_bytes,
                blob_ref=blob_ref,
                tool_call_id=f"call_{index}",
                tool_inputs={"url": "https://example.test/same"},
                parser_version="mcp_web.web_fetch@0.1.0",
            )
            for index in range(2)
        ]
        evidence_nodes = [
            EvidenceNode(
                id=record.id,
                evidence_id=record.id,
                case_id=case_id,
                created_by=Actor.AGENT,
                kind="evidence",
                summary="same content",
            )
            for record in records
        ]
        finding = FindingNode(
            id="fnd_dup",
            case_id=case_id,
            created_by=Actor.AGENT,
            kind="finding",
            claim="Same content was retained twice.",
            evidence_ids=[records[1].id],
            status=FindingStatus.NEEDS_REVIEW,
            confidence=FindingConfidence.CONFIRMED,
        )
        for record in records:
            store.append_event(
                EventType.EVIDENCE_STORED,
                Actor.SYSTEM,
                {
                    "record": record.model_dump(mode="json"),
                    "node_id": record.id,
                },
            )
        for node in [*evidence_nodes, finding]:
            store.append_event(
                EventType.NODE_ADDED,
                Actor.AGENT,
                {"node": node.model_dump(mode="json")},
            )

        dossier = service.build_dossier(case_id)
        assert len(dossier["sources"]) == 1
        source = dossier["sources"][0]
        assert source["id"] == "evi_dup_0"
        assert source["duplicate_evidence_ids"] == ["evi_dup_1"]
        assert source["duplicate_count"] == 1
        assert source["evidence_ids"] == ["evi_dup_0", "evi_dup_1"]
        assert dossier["summary"]["sources"] == 1
        assert dossier["methodology"]["evidence_items"] == 2
        citation = dossier["findings"]["needs_review"][0]["evidence"][0]
        assert citation["id"] == "evi_dup_1"
        assert citation["source_url"] == "mcp://web/web_fetch"
        dossier_md = format_dossier_markdown(dossier)
        assert "Identical content also retained as: `evi_dup_1`" in dossier_md

        report = service.build_report(case_id)
        assert len(report["source_appendix"]) == 1
        appendix_entry = report["source_appendix"][0]
        assert appendix_entry["id"] == "evi_dup_0"
        assert appendix_entry["duplicate_evidence_ids"] == ["evi_dup_1"]
        assert appendix_entry["duplicate_count"] == 1
        assert report["summary"]["evidence_items"] == 2
        assert report["methodology"]["evidence_items"] == 2
        assert report["methodology"]["source_appendix_items"] == 1
        report_md = ReportBuilder.to_markdown(report)
        assert "identical content also retained as `evi_dup_1`" in report_md


# ---------------------------------------------------------------------------
# 5. Entity platform evidence, confidence clarity, exports
# ---------------------------------------------------------------------------


def test_entity_platform_evidence_api_merge_and_exports(tmp_path: Path) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        case_id = service.create_case(
            title="Entity platform evidence",
            question="Who is @alice?",
            selector="@alice",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        ).id
        store = service.manager.get_store(case_id)
        for evidence_id in ("evi_a", "evi_b"):
            node = EvidenceNode(
                id=evidence_id,
                evidence_id=evidence_id,
                case_id=case_id,
                created_by=Actor.ANALYST,
                kind="evidence",
                summary=f"evidence {evidence_id}",
            )
            store.append_event(
                EventType.NODE_ADDED,
                Actor.ANALYST,
                {"node": node.model_dump(mode="json")},
            )

        create = client.post(
            f"/api/cases/{case_id}/entities",
            headers=HEADERS,
            json={
                "name": "Alice Profile",
                "entity_type": "profile",
                "identifiers": ["@alice"],
                "platforms": ["GitHub", "Mastodon"],
                "evidence_ids": ["evi_a", "evi_b"],
                "platform_evidence": {"GitHub": ["evi_a"], "Mastodon": ["evi_b"]},
            },
        )
        assert create.status_code == 200, create.text
        target = create.json()["node"]
        assert target["platform_evidence"] == {"GitHub": ["evi_a"], "Mastodon": ["evi_b"]}

        update = client.patch(
            f"/api/cases/{case_id}/entities/{target['id']}",
            headers=HEADERS,
            json={"platform_evidence": {"GitHub": ["evi_a", "evi_b"]}},
        )
        assert update.status_code == 200, update.text
        assert update.json()["node"]["platform_evidence"] == {"GitHub": ["evi_a", "evi_b"]}
        assert "platform_evidence" in update.json()["updated_fields"]

        invalid = client.patch(
            f"/api/cases/{case_id}/entities/{target['id']}",
            headers=HEADERS,
            json={"platform_evidence": {"GitHub": ["evi_missing"]}},
        )
        assert invalid.status_code == 400

        source = client.post(
            f"/api/cases/{case_id}/entities",
            headers=HEADERS,
            json={
                "name": "Alice Mastodon",
                "entity_type": "profile",
                "platforms": ["Mastodon"],
                "evidence_ids": ["evi_b"],
                "platform_evidence": {"Mastodon": ["evi_b"], "GitHub": ["evi_b"]},
            },
        )
        assert source.status_code == 200, source.text
        source_id = source.json()["node"]["id"]

        merge = client.post(
            f"/api/cases/{case_id}/entities/merge",
            headers=HEADERS,
            json={"target_id": target["id"], "source_ids": [source_id]},
        )
        assert merge.status_code == 200, merge.text
        merged = merge.json()["node"]
        assert merged["platform_evidence"] == {
            "GitHub": ["evi_a", "evi_b"],
            "Mastodon": ["evi_b"],
        }
        assert merged["platforms"] == ["GitHub", "Mastodon"]
        assert merged["evidence_ids"] == ["evi_a", "evi_b"]

        dossier_response = client.get(f"/api/cases/{case_id}/dossier", headers=HEADERS)
        assert dossier_response.status_code == 200
        dossier = dossier_response.json()
        dossier_entity = next(item for item in dossier["entities"] if item["id"] == target["id"])
        assert dossier_entity["platform_evidence"] == {
            "GitHub": ["evi_a", "evi_b"],
            "Mastodon": ["evi_b"],
        }
        dossier_md = format_dossier_markdown(dossier)
        assert "platform evidence: GitHub: `evi_a`, `evi_b`; Mastodon: `evi_b`" in dossier_md

        report = service.build_report(case_id)
        report_entity = next(item for item in report["entities"] if item["id"] == target["id"])
        assert report_entity["platform_evidence"] == {
            "GitHub": ["evi_a", "evi_b"],
            "Mastodon": ["evi_b"],
        }
        report_md = ReportBuilder.to_markdown(report)
        assert "platform evidence: GitHub: `evi_a`, `evi_b`; Mastodon: `evi_b`" in report_md
        assert store.verify_event_chain() is True
    finally:
        client.close()
        service.close()


def test_entity_platform_evidence_validation_and_backwards_compatibility() -> None:
    legacy = EntityNode(
        id="ent_legacy",
        case_id="case_legacy",
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.PERSON,
        name="Legacy Person",
    )
    assert legacy.platform_evidence == {}

    restored = EntityNode.model_validate(
        {
            "id": "ent_old",
            "case_id": "case_old",
            "created_by": "analyst",
            "kind": "entity",
            "entity_type": "person",
            "name": "Old Person",
        }
    )
    assert restored.platform_evidence == {}

    with pytest.raises(ValidationError):
        EntityNode(
            id="ent_bad_key",
            case_id="case_1",
            created_by=Actor.ANALYST,
            kind="entity",
            entity_type=EntityType.PERSON,
            name="Bad",
            platform_evidence={"   ": ["evi_a"]},
        )
    with pytest.raises(ValidationError):
        EntityNode(
            id="ent_dup_ids",
            case_id="case_1",
            created_by=Actor.ANALYST,
            kind="entity",
            entity_type=EntityType.PERSON,
            name="Bad",
            platform_evidence={"GitHub": ["evi_a", "evi_a"]},
        )


def test_report_and_dossier_separate_review_status_from_analytic_confidence(
    tmp_path: Path,
) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token="test-token",
    )
    try:
        case_id = service.create_case(
            title="Confidence clarity",
            question="Did the target register the domain?",
            selector="@alice",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        ).id
        store = service.manager.get_store(case_id)
        _store_evidence(service, case_id, "evi_conf", '{"note":"domain registration"}')
        finding = FindingNode(
            id="fnd_review_confirmed",
            case_id=case_id,
            created_by=Actor.AGENT,
            kind="finding",
            claim="The registration record exists.",
            evidence_ids=["evi_conf"],
            status=FindingStatus.NEEDS_REVIEW,
            confidence=FindingConfidence.CONFIRMED,
        )
        store.append_event(
            EventType.NODE_ADDED,
            Actor.AGENT,
            {"node": finding.model_dump(mode="json")},
        )

        report = service.build_report(case_id)
        assert report["summary"]["confirmed_findings"] == 0
        assert report["summary"]["findings_needing_review"] == 1
        assert report["summary"]["findings_with_confirmed_confidence"] == 1
        assert report["summary"]["confidence_breakdown"]["confirmed"] == 1
        assert "review status" in report["methodology"]["finding_status_note"]
        assert "confidence" in report["methodology"]["finding_status_note"].lower()
        report_md = ReportBuilder.to_markdown(report)
        assert "review status" in report_md
        assert "analytic confidence" in report_md
        assert "Findings with confirmed analytic confidence: 1" in report_md

        dossier = service.build_dossier(case_id)
        assert dossier["summary"]["confirmed_findings"] == 0
        assert dossier["summary"]["needs_review_findings"] == 1
        assert dossier["summary"]["findings_with_confirmed_confidence"] == 1
        assert dossier["summary"]["confidence_breakdown"]["confirmed"] == 1
        assert "review status" in dossier["methodology"]["finding_status_note"]
        assert "review status" in dossier["limitations"]["finding_status_note"]
        dossier_md = format_dossier_markdown(dossier)
        assert "review status" in dossier_md
        assert "analytic confidence" in dossier_md
        assert "confidence breakdown (analytic)" in dossier_md
        assert "confirmed: 1" in dossier_md
    finally:
        service.close()


def test_engine_parser_version_fallback_uses_package_version(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = manager.create_case(
            title="Parser version fallback",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = manager.get_store(case.id)
        manifest = ToolManifest(
            id="web.web_fetch",
            server_id="web",
            name="web_fetch",
            description="Parser version fixture",
            input_schema={"type": "object"},
            output_schema={"type": "object"},
            tool_class=ToolClass.PASSIVE,
            noise_level=NoiseLevel.NONE,
            parser_version=None,
        )
        engine = RunEngine(store, DemoProvider(), MCPGateway([]))
        run = RunRecord(id="run_parser_version", case_id=case.id)
        record, _node = engine._persist_evidence(
            run=run,
            manifest=manifest,
            arguments={},
            tool_call_id="call_parser_version",
            redacted_text="fixture text",
            redactions=[],
            content_type="text/plain",
            source_url="fixture://parser-version",
            summary="Parser version summary",
        )
        assert record.parser_version == f"web.web_fetch@{__version__}"
    finally:
        manager.close()
