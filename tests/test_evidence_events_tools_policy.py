from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from scout.domain.base import Actor
from scout.domain.events import EventEnvelope, EventType
from scout.domain.evidence import EvidenceRecord
from scout.domain.policy import (
    AutonomyMode,
    PolicyAction,
    PolicyDecision,
    PolicyDecisionType,
    ToolPolicyRule,
)
from scout.domain.tools import NoiseLevel, RateLimit, ToolClass, ToolCost, ToolManifest

SHA = "A" * 64


def valid_evidence() -> EvidenceRecord:
    return EvidenceRecord(
        id="evi_1",
        case_id="case_1",
        run_id="run_1",
        source_url="https://example.test/profile/demo",
        retrieved_at=datetime(2026, 12, 19, 12, 0, tzinfo=UTC),
        content_type="text/html",
        sha256=SHA,
        size_bytes=1234,
        blob_ref=f"sha256/{SHA.lower()}",
        tool_call_id="call_1",
        tool_inputs={"username": "demo"},
        parser_version="html-profile@0.1.0",
    )


def test_evidence_record_normalizes_sha_and_round_trips() -> None:
    evidence = valid_evidence()
    assert evidence.sha256 == SHA.lower()
    restored = EvidenceRecord.model_validate_json(evidence.model_dump_json())
    assert restored == evidence


def test_evidence_record_rejects_bad_hash_and_negative_size() -> None:
    with pytest.raises(ValidationError):
        EvidenceRecord(
            id="evi_1",
            case_id="case_1",
            source_url="https://example.test",
            retrieved_at=datetime.now(UTC),
            content_type="text/plain",
            sha256="not-a-sha",
            size_bytes=0,
            blob_ref="sha256/not-a-sha",
            tool_call_id="call_1",
            parser_version="raw@0.1.0",
        )

    with pytest.raises(ValidationError):
        EvidenceRecord(
            id="evi_1",
            case_id="case_1",
            source_url="https://example.test",
            retrieved_at=datetime.now(UTC),
            content_type="text/plain",
            sha256=SHA,
            size_bytes=-1,
            blob_ref=f"sha256/{SHA.lower()}",
            tool_call_id="call_1",
            parser_version="raw@0.1.0",
        )


def test_evidence_record_rejects_naive_timestamp() -> None:
    with pytest.raises(ValidationError):
        EvidenceRecord(
            id="evi_1",
            case_id="case_1",
            source_url="https://example.test",
            retrieved_at=datetime(2026, 12, 19, 12, 0),
            content_type="text/plain",
            sha256=SHA,
            size_bytes=0,
            blob_ref=f"sha256/{SHA.lower()}",
            tool_call_id="call_1",
            parser_version="raw@0.1.0",
        )


def test_event_envelope_is_frozen_and_validates_seq() -> None:
    event = EventEnvelope(
        id="evt_1",
        case_id="case_1",
        run_id="run_1",
        seq=1,
        type=EventType.RUN_STARTED,
        actor=Actor.SYSTEM,
        payload={"mode": "restricted"},
    )
    with pytest.raises(ValidationError):
        event.seq = 2  # type: ignore[misc]

    with pytest.raises(ValidationError):
        EventEnvelope(
            id="evt_1",
            case_id="case_1",
            seq=0,
            type=EventType.RUN_STARTED,
            actor=Actor.SYSTEM,
        )


def test_event_envelope_rejects_bad_hash() -> None:
    with pytest.raises(ValidationError):
        EventEnvelope(
            id="evt_1",
            case_id="case_1",
            seq=1,
            type=EventType.RUN_STARTED,
            actor=Actor.SYSTEM,
            prev_hash="abc",
        )


def test_tool_manifest_and_cost_validation() -> None:
    manifest = ToolManifest(
        id="tool.search_username",
        server_id="fixture-mcp",
        name="search_username",
        description="Passive fixture lookup",
        input_schema={"type": "object", "properties": {"username": {"type": "string"}}},
        output_schema={"type": "object"},
        tool_class=ToolClass.PASSIVE,
        noise_level=NoiseLevel.NONE,
        cost_model=ToolCost(per_call=0.001, notes="fixture"),
        rate_limit=RateLimit(max_calls=10, per_seconds=60),
        auth_requirements=[],
        expected_latency_ms=25,
        parser_version="fixture@0.1.0",
    )
    assert manifest.cost_model.per_call == 0.001

    with pytest.raises(ValidationError):
        ToolCost(per_call=-0.01)

    with pytest.raises(ValidationError):
        RateLimit(max_calls=0, per_seconds=60)


def test_policy_models() -> None:
    rule = ToolPolicyRule(tool_id="tool.search_username", action=PolicyAction.ASK)
    decision = PolicyDecision(
        tool_id="tool.search_username",
        decision=PolicyDecisionType.NEEDS_APPROVAL,
        reason="active/noisy tool requires analyst approval",
        run_id="run_1",
    )
    assert rule.action is PolicyAction.ASK
    assert decision.decision is PolicyDecisionType.NEEDS_APPROVAL
    assert {mode.value for mode in AutonomyMode} == {"restricted", "unrestricted"}
