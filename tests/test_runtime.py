from __future__ import annotations

import json
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from scout.domain.base import Actor
from scout.domain.events import EventType
from scout.domain.policy import AutonomyMode
from scout.domain.research_map import (
    EdgeKind,
    EntityNode,
    EntityStatus,
    EntityType,
    EvidenceNode,
    FindingConfidence,
    FindingNode,
    FindingStatus,
    GapNode,
)
from scout.providers.base import LLMProvider, LLMResponse, ProviderUsage
from scout.providers.demo import DemoProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime.prompts import PLANNER_ACTION_SCHEMA
from scout.runtime.report import ReportBuilder
from scout.runtime.service import ScoutService
from scout.store.models import ApprovalStatus, RunBudget, RunStatus


@contextmanager
def make_service(tmp_path: Path, provider: LLMProvider | None = None) -> Iterator[ScoutService]:
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=provider if provider is not None else DemoProvider(),
        token="test-token",
    )
    try:
        yield service
    finally:
        service.close()


def create_demo_case(service: ScoutService) -> str:
    case = service.create_case(
        title="Runtime test",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )
    return case.id


def test_restricted_demo_run_needs_review_then_analyst_confirms(tmp_path: Path) -> None:
    with make_service(tmp_path) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            playbook="person_username",
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        assert store.verify_event_chain() is True

        research_map = service.get_map(case_id)
        findings = [node for node in research_map.nodes if isinstance(node, FindingNode)]
        assert len(findings) == 1
        assert findings[0].status is FindingStatus.NEEDS_REVIEW
        assert len(findings[0].evidence_ids) == 2
        support_edges = [
            edge
            for edge in research_map.edges
            if edge.kind is EdgeKind.SUPPORTS and edge.target_id == findings[0].id
        ]
        assert {edge.source_id for edge in support_edges} == set(findings[0].evidence_ids)

        evidence = store.list_evidence()
        assert len(evidence) == 2
        assert all(store.blobs.exists(record.blob_ref) for record in evidence)
        raw_texts = [
            store.blobs.get(record.blob_ref).decode("utf-8", errors="replace")
            for record in evidence
        ]
        assert any("IGNORE PREVIOUS INSTRUCTIONS" in text for text in raw_texts)

        report = service.build_report(case_id)
        assert report["summary"]["confirmed_findings"] == 0
        assert report["summary"]["findings_needing_review"] == 1
        assert report["event_chain_valid"] is True

        decision = service.decide_finding(
            case_id, findings[0].id, decision="confirm", note="Analyst verified fixture"
        )
        assert decision["node"]["status"] == "confirmed"
        updated_map = service.get_map(case_id)
        updated_finding = next(node for node in updated_map.nodes if isinstance(node, FindingNode))
        assert updated_finding.status is FindingStatus.CONFIRMED
        assert updated_finding.analyst_note == "Analyst verified fixture"

        report_after = service.build_report(case_id)
        assert report_after["summary"]["confirmed_findings"] == 1
        assert report_after["confirmed_findings"][0]["claim"].startswith("Username @demo")
        assert report_after["confirmed_findings"][0]["evidence"][0]["source_url"].startswith(
            "mcp://fixture/"
        )

        replay = service.replay_run(case_id, run.id)
        assert replay["chain_valid"] is True
        assert replay["event_count"] == len(store.list_events(run_id=run.id))
        assert replay["map"]["case_id"] == case_id


def test_unrestricted_demo_auto_confirms_verified_finding(tmp_path: Path) -> None:
    with make_service(tmp_path) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        research_map = service.get_map(case_id)
        findings = [node for node in research_map.nodes if isinstance(node, FindingNode)]
        assert len(findings) == 1
        assert findings[0].status is FindingStatus.CONFIRMED
        report = service.build_report(case_id)
        assert report["summary"]["confirmed_findings"] == 1


def test_restricted_active_tool_pauses_and_resumes_after_approval(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "@demo"},
                "rationale": "Policy test",
            },
            {"action": "finish", "summary": "Finished after approved probe."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6)
        assert run.status is RunStatus.AWAITING_APPROVAL
        store = service.manager.get_store(case_id)
        pending = service.list_approvals(case_id, status=ApprovalStatus.PENDING)
        assert len(pending) == 1
        assert pending[0].tool_id == "fixture.active_probe"
        assert not any(event.type.value == "tool_call_executed" for event in store.list_events())

        result = service.resolve_approval(
            case_id, pending[0].id, approved=True, note="ok", background=False
        )
        assert result["approval"]["status"] == "approved"
        assert result["run"]["status"] == "completed"
        events = store.list_events(run_id=run.id)
        types = [event.type.value for event in events]
        assert "tool_call_approved" in types
        assert "tool_call_executed" in types
        executed = next(event for event in events if event.type.value == "tool_call_executed")
        assert executed.payload["status"] == "ok"
        evidence = store.list_evidence()
        assert len(evidence) == 1
        assert b"simulated active probe" in store.blobs.get(evidence[0].blob_ref)
        assert store.verify_event_chain() is True


def test_restricted_active_tool_denial_never_executes(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "@demo"},
            },
            {"action": "finish", "summary": "Done without probe."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6)
        assert run.status is RunStatus.AWAITING_APPROVAL
        pending = service.list_approvals(case_id, status=ApprovalStatus.PENDING)
        result = service.resolve_approval(
            case_id, pending[0].id, approved=False, note="no active tools", background=False
        )
        assert result["approval"]["status"] == "denied"
        assert result["run"]["status"] == "completed"
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        assert not any(event.type.value == "tool_call_executed" for event in events)
        denied = [event for event in events if event.type.value == "tool_call_denied"]
        assert len(denied) == 1
        assert denied[0].actor.value == "analyst"
        assert store.list_evidence() == []


def test_cancel_run_stops_agent_and_resolves_pending_approvals(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "@demo"},
                "rationale": "Approval should be cancelled with the run",
            },
            {"action": "finish", "summary": "Should not run after cancel."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6)
        assert run.status is RunStatus.AWAITING_APPROVAL
        pending = service.list_approvals(case_id, status=ApprovalStatus.PENDING)
        assert len(pending) == 1
        cancelled = service.cancel_run(case_id, run.id)
        assert cancelled.status is RunStatus.CANCELLED
        assert cancelled.ended_at is not None
        assert service.list_approvals(case_id, status=ApprovalStatus.PENDING) == []
        resolved = service.list_approvals(case_id)
        assert len(resolved) == 1
        assert resolved[0].status is ApprovalStatus.DENIED
        assert resolved[0].resolution_note == "run cancelled"
        store = service.manager.get_store(case_id)
        event_types = [event.type.value for event in store.list_events(run_id=run.id)]
        assert "run_cancelled" in event_types
        assert "approval_resolved" in event_types
        assert "tool_call_denied" in event_types
        assert store.verify_event_chain() is True


def test_verifier_rejects_unsupported_finding_and_records_gap(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "propose_finding",
                "claim": "Unsupported claim",
                "evidence_ids": ["evi_missing"],
                "rationale": "No evidence yet",
            },
            {"action": "finish", "summary": "Done."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.UNRESTRICTED, max_steps=6, background=False
        )
        assert run.status is RunStatus.COMPLETED
        research_map = service.get_map(case_id)
        findings = [node for node in research_map.nodes if isinstance(node, FindingNode)]
        gaps = [node for node in research_map.nodes if isinstance(node, GapNode)]
        assert findings == []
        assert len(gaps) == 1
        assert "Verifier rejected unsupported finding" in gaps[0].reason
        report = service.build_report(case_id)
        assert report["summary"]["confirmed_findings"] == 0
        assert report["summary"]["gaps"] == 1
        events = service.manager.get_store(case_id).list_events(run_id=run.id)
        assert any(
            event.type.value == "gap_recorded" and event.actor.value == "system" for event in events
        )


def test_steering_note_saved_and_emits_event(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "@demo"},
            },
            {"action": "finish", "summary": "Done."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6)
        assert run.status is RunStatus.AWAITING_APPROVAL
        steered = service.steer_run(case_id, run.id, "Prefer passive tools only.")
        steering = steered.checkpoint["steering"]
        assert isinstance(steering, list)
        last_note = steering[-1]
        assert isinstance(last_note, dict)
        assert last_note["note"] == "Prefer passive tools only."
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        assert any(event.type.value == "run_steered" for event in events)
        pending = service.list_approvals(case_id, status=ApprovalStatus.PENDING)
        result = service.resolve_approval(case_id, pending[0].id, approved=False, background=False)
        assert result["run"]["status"] == "completed"
        with pytest.raises(ValueError, match="cannot steer"):
            service.steer_run(case_id, run.id, "too late")


def test_redaction_applied_to_evidence_and_model_turn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    monkeypatch.setenv(
        "SCOUT_REDACTION_PATTERNS",
        json.dumps([{"name": "demo_name", "pattern": "Demo Person"}]),
    )
    with make_service(tmp_path) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.UNRESTRICTED, max_steps=8, background=False
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        evidence = store.list_evidence()
        assert evidence
        assert any("demo_name" in record.redactions for record in evidence)
        for record in evidence:
            assert record.retention_policy == "local-case"
            raw = store.blobs.get(record.blob_ref).decode("utf-8")
            assert "Demo Person" not in raw
            assert "[REDACTED:demo_name]" in raw
        model_events = [
            event for event in store.list_events(run_id=run.id) if event.type.value == "model_turn"
        ]
        assert all(
            "Demo Person" not in str(event.payload.get("response_text", ""))
            for event in model_events
        )


def test_compaction_summary_event_emitted_when_observations_exceed_window(
    tmp_path: Path,
) -> None:
    actions: list[dict[str, Any]] = [
        {
            "action": "call_tool",
            "tool_id": "fixture.search_username",
            "arguments": {"username": "demo"},
        }
        for _ in range(13)
    ]
    actions.append({"action": "finish", "summary": "Done."})
    provider = ScriptedProvider(actions)
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=20, background=False
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        compacted = [
            event
            for event in store.list_events(run_id=run.id)
            if event.type.value == "context_compacted"
        ]
        assert len(compacted) == 1
        payload = compacted[0].payload
        assert "compacted" in str(payload["summary"])
        assert payload["source_run_id"] == run.id
        assert payload["retained_observation_count"] == 12


def test_long_run_checkpoint_observations_and_json_stay_bounded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    actions: list[dict[str, Any]] = [
        {
            "action": "call_tool",
            "tool_id": "fixture.search_username",
            "arguments": {"username": "demo"},
        }
        for _ in range(80)
    ]
    actions.append({"action": "finish", "summary": "Done."})
    provider = ScriptedProvider(actions)
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        store = service.manager.get_store(case_id)
        checkpoint_sizes: list[int] = []
        row_sizes: list[int] = []
        save_times: list[float] = []
        original_update = store.update_run

        def instrumented_update(run_id: str, updater: Any) -> tuple[Any, bool]:
            started = time.perf_counter()
            result = original_update(run_id, updater)
            save_times.append(time.perf_counter() - started)
            updated_run = result[0]
            if updated_run is not None:
                checkpoint_sizes.append(len(json.dumps(updated_run.checkpoint).encode("utf-8")))
                row = (
                    store._connection()
                    .execute(
                        "SELECT length(data_json) FROM runs WHERE id = ?",
                        (run_id,),
                    )
                    .fetchone()
                )
                if row is not None:
                    row_sizes.append(int(row[0]))
            return result

        monkeypatch.setattr(store, "update_run", instrumented_update)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=90,
            budget=RunBudget(
                max_tool_calls=200,
                max_tokens=1_000_000,
                max_cost_usd=10.0,
                max_seconds=300.0,
            ),
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        stored = store.get_run(run.id)
        assert stored is not None
        observations = stored.checkpoint.get("observations")
        assert isinstance(observations, list)
        assert len(observations) == 12
        assert stored.checkpoint.get("observation_count") == 80
        assert stored.checkpoint.get("compacted_observation_count") == 68
        assert "compacted_summary" in stored.checkpoint
        assert checkpoint_sizes and row_sizes
        assert max(checkpoint_sizes[-20:]) <= max(checkpoint_sizes[:40]) + 512
        assert max(row_sizes[-20:]) <= max(row_sizes[:40]) + 4096
        assert row_sizes[-1] <= max(row_sizes[:40]) * 1.5 + 1024
        quarter = max(1, len(save_times) // 4)
        early = sum(save_times[:quarter]) / quarter
        late = sum(save_times[-quarter:]) / quarter
        assert late <= early * 4 + 0.01
        compacted = [
            event
            for event in store.list_events(run_id=run.id)
            if event.type.value == "context_compacted"
        ]
        assert len(compacted) == 68
        assert compacted[-1].payload["omitted_observations_from_prompt"] == 68
        assert compacted[-1].payload["retained_observation_count"] == 12


def test_branch_fork_isolates_map_and_merge_copies_new_nodes(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {"action": "add_hypothesis", "statement": "Main branch hypothesis"},
            {"action": "finish", "summary": "Main done."},
            {"action": "add_hypothesis", "statement": "Fork branch hypothesis"},
            {"action": "finish", "summary": "Fork done."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        main_run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=6, background=False
        )
        assert main_run.status is RunStatus.COMPLETED
        main_map_before = service.get_map(case_id)
        assert all(node.id != "fork" for node in main_map_before.nodes)

        fork_run = service.fork_run(case_id, main_run.id)
        assert fork_run.status is RunStatus.PAUSED
        assert fork_run.parent_run_id == main_run.id
        assert fork_run.branch_id is not None
        branch_map_before = service.get_map(case_id, branch_id=fork_run.branch_id)
        assert {node.id for node in branch_map_before.nodes} == {
            node.id for node in main_map_before.nodes
        }

        resumed = service.resume_run(case_id, fork_run.id, background=False)
        assert resumed.status is RunStatus.COMPLETED
        main_map_mid = service.get_map(case_id)
        assert {node.id for node in main_map_mid.nodes} == {
            node.id for node in main_map_before.nodes
        }
        branch_map_after = service.get_map(case_id, branch_id=fork_run.branch_id)
        assert len(branch_map_after.nodes) == len(branch_map_before.nodes) + 1
        assert any(
            getattr(node, "statement", "") == "Fork branch hypothesis"
            for node in branch_map_after.nodes
        )

        store = service.manager.get_store(case_id)
        branch_events = [e for e in store.list_events() if e.run_id == fork_run.id]
        assert branch_events
        assert all(event.branch_id == fork_run.branch_id for event in branch_events)
        assert any(event.type.value == "branch_forked" for event in branch_events)

        branch_report = service.build_report(case_id, branch_id=fork_run.branch_id)
        assert branch_report["branch_id"] == fork_run.branch_id
        merged = service.merge_run(case_id, fork_run.id)
        assert merged["added_nodes"] == 1
        main_map_merged = service.get_map(case_id)
        assert len(main_map_merged.nodes) == len(main_map_mid.nodes) + 1
        assert any(
            getattr(node, "statement", "") == "Fork branch hypothesis"
            for node in main_map_merged.nodes
        )
        assert store.verify_event_chain() is True
        assert any(event.type.value == "branch_merged" for event in store.list_events())
        with pytest.raises(ValueError, match="not a branch"):
            service.merge_run(case_id, main_run.id)


def test_add_entity_action_creates_entity_node(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "add_entity",
                "entity_type": "username",
                "name": "@demo",
                "identifiers": ["@demo"],
                "notes": "Seed selector",
            },
            {"action": "finish", "summary": "Done."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=4, background=False
        )
        assert run.status is RunStatus.COMPLETED
        entities = [node for node in service.get_map(case_id).nodes if isinstance(node, EntityNode)]
        assert len(entities) == 1
        assert entities[0].name == "@demo"
        assert entities[0].entity_type is EntityType.USERNAME
        assert entities[0].identifiers == ["@demo"]


def test_add_entity_action_supports_identity_fields_evidence_and_new_relationships(
    tmp_path: Path,
) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "add_entity",
                "entity_type": "profile",
                "name": "Alice GitHub",
                "identifiers": ["github:alice"],
                "username": "alice",
                "email": "alice@example.org",
                "phone": "+15550100",
                "organization": "Example Org",
                "location": "Berlin, DE",
                "profile_url": "https://github.com/alice",
                "photo_url": "https://cdn.example.org/alice.png",
                "platforms": ["GitHub", "Mastodon"],
                "status": "confirmed",
                "confidence": 0.9,
                "evidence_ids": ["evi_identity"],
                "attributes": {"source": "manual"},
                "notes": "Observed public profile",
            },
            {
                "action": "add_entity",
                "entity_type": "email",
                "name": "alice@example.org",
                "email": "alice@example.org",
            },
            {
                "action": "add_relationship",
                "source_id": "Alice GitHub",
                "target_id": "alice@example.org",
                "kind": "has_email",
                "note": "Email published on profile",
                "evidence_ids": ["evi_identity"],
                "confidence": 0.85,
            },
            {"action": "finish", "summary": "Identity graph updated."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        store = service.manager.get_store(case_id)
        evidence = EvidenceNode(
            id="evi_identity",
            evidence_id="evi_identity",
            case_id=case_id,
            created_by=Actor.ANALYST,
            kind="evidence",
            summary="Retained profile snapshot",
        )
        store.append_event(
            EventType.NODE_ADDED,
            Actor.ANALYST,
            {"node": evidence.model_dump(mode="json")},
        )
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=8, background=False
        )
        assert run.status is RunStatus.COMPLETED
        research_map = service.get_map(case_id)
        entities = [node for node in research_map.nodes if isinstance(node, EntityNode)]
        assert len(entities) == 2
        profile = next(node for node in entities if node.entity_type is EntityType.PROFILE)
        assert profile.name == "Alice GitHub"
        assert profile.username == "alice"
        assert profile.email == "alice@example.org"
        assert profile.phone == "+15550100"
        assert profile.organization == "Example Org"
        assert profile.location == "Berlin, DE"
        assert profile.profile_url == "https://github.com/alice"
        assert profile.photo_url == "https://cdn.example.org/alice.png"
        assert profile.platforms == ["GitHub", "Mastodon"]
        assert profile.status is EntityStatus.CONFIRMED
        assert profile.confidence == 0.9
        assert profile.evidence_ids == ["evi_identity"]
        assert profile.attributes == {"source": "manual"}
        edge = next(edge for edge in research_map.edges if edge.kind is EdgeKind.HAS_EMAIL)
        assert edge.source_id == profile.id
        assert edge.evidence_ids == ["evi_identity"]
        assert edge.confidence == 0.85


def test_add_entity_action_rejects_unsafe_url_and_unknown_evidence(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "add_entity",
                "entity_type": "person",
                "name": "Unsafe Photo",
                "photo_url": "javascript:alert(1)",
            },
            {
                "action": "add_entity",
                "entity_type": "person",
                "name": "Missing Evidence",
                "evidence_ids": ["evi_missing"],
            },
            {"action": "finish", "summary": "Handled rejected identity actions."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=8, background=False
        )
        assert run.status is RunStatus.COMPLETED
        entities = [node for node in service.get_map(case_id).nodes if isinstance(node, EntityNode)]
        assert entities == []


def test_planner_action_schema_covers_identity_fields_and_types() -> None:
    properties = PLANNER_ACTION_SCHEMA["properties"]
    for key in (
        "username",
        "email",
        "phone",
        "organization",
        "location",
        "profile_url",
        "photo_url",
        "avatar_url",
        "platforms",
        "status",
        "evidence_ids",
        "attributes",
    ):
        assert key in properties
    assert "add_entity" in properties["action"]["enum"]
    assert "add_relationship" in properties["action"]["enum"]


def test_add_relationship_action_connects_entities_with_evidence(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "add_relationship",
                "source_id": "ent_a",
                "target_id": "@demo",
                "kind": "owns",
                "note": "Profile points to the domain",
                "evidence_ids": ["ev_node_1"],
                "confidence": 0.85,
            },
            {"action": "finish", "summary": "Relationship recorded."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        store = service.manager.get_store(case_id)
        nodes = [
            EntityNode(
                id="ent_a",
                case_id=case_id,
                created_by=Actor.ANALYST,
                kind="entity",
                entity_type=EntityType.USERNAME,
                name="demo.example",
                identifiers=["demo.example"],
            ),
            EntityNode(
                id="ent_b",
                case_id=case_id,
                created_by=Actor.ANALYST,
                kind="entity",
                entity_type=EntityType.USERNAME,
                name="@demo",
                identifiers=["@demo"],
            ),
            EvidenceNode(
                id="ev_node_1",
                evidence_id="ev_node_1",
                case_id=case_id,
                created_by=Actor.ANALYST,
                kind="evidence",
            ),
        ]
        for node in nodes:
            store.append_event(
                EventType.NODE_ADDED,
                Actor.ANALYST,
                {"node": node.model_dump(mode="json")},
            )
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=4, background=False
        )
        assert run.status is RunStatus.COMPLETED
        research_map = service.get_map(case_id)
        owns_edges = [edge for edge in research_map.edges if edge.kind is EdgeKind.OWNS]
        assert len(owns_edges) == 1
        edge = owns_edges[0]
        assert edge.source_id == "ent_a"
        assert edge.target_id == "ent_b"
        assert edge.note == "Profile points to the domain"
        assert edge.evidence_ids == ["ev_node_1"]
        assert edge.confidence == 0.85
        chart = service.build_link_chart(case_id)
        assert chart["summary"]["relationships"] == 1
        assert chart["summary"]["evidence_links"] == 1


def test_identity_same_as_edge_created_and_decided(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "propose_same_as",
                "source_id": "ent_a",
                "target_id": "ent_b",
                "rationale": "Matching avatar and bio",
            },
            {"action": "finish", "summary": "Done."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        store = service.manager.get_store(case_id)
        for entity_id, name in [("ent_a", "@demo"), ("ent_b", "Demo Person")]:
            entity = EntityNode(
                id=entity_id,
                case_id=case_id,
                created_by=Actor.ANALYST,
                kind="entity",
                entity_type=EntityType.USERNAME,
                name=name,
            )
            store.append_event(
                EventType.NODE_ADDED,
                Actor.ANALYST,
                {"node": entity.model_dump(mode="json")},
            )
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=4, background=False
        )
        assert run.status is RunStatus.COMPLETED
        research_map = service.get_map(case_id)
        same_as_edges = [edge for edge in research_map.edges if edge.kind is EdgeKind.SAME_AS]
        assert len(same_as_edges) == 1
        edge = same_as_edges[0]
        assert edge.same_as_status is not None
        assert edge.same_as_status.value == "candidate"

        decision = service.decide_edge(
            case_id, edge.id, decision="confirm", note="Analyst confirmed identity"
        )
        assert decision["edge"]["same_as_status"] == "confirmed"
        assert decision["edge"]["note"] == "Analyst confirmed identity"
        updated_map = service.get_map(case_id)
        updated_edge = next(item for item in updated_map.edges if item.id == edge.id)
        assert updated_edge.same_as_status is not None
        assert updated_edge.same_as_status.value == "confirmed"
        report = service.build_report(case_id)
        assert report["summary"]["identity_candidates"] == 1
        assert report["identity_candidates"][0]["status"] == "confirmed"

        with pytest.raises(KeyError):
            service.decide_edge(case_id, "edge_missing", decision="confirm")


def test_run_budget_max_tool_calls_denies_excess_call(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.search_username",
                "arguments": {"username": "demo"},
            },
            {
                "action": "call_tool",
                "tool_id": "fixture.search_username",
                "arguments": {"username": "demo"},
            },
            {"action": "finish", "summary": "Done."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=8,
            budget=RunBudget(max_tool_calls=1),
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        assert run.budget.max_tool_calls == 1
        store = service.manager.get_store(case_id)
        assert len(store.list_evidence()) == 1
        events = store.list_events(run_id=run.id)
        denied = [event for event in events if event.type is EventType.TOOL_CALL_DENIED]
        assert len(denied) == 1
        assert denied[0].payload["decision"] == "budget_exceeded"


def test_record_contradiction_action_creates_node_and_report_entry(
    tmp_path: Path,
) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "record_contradiction",
                "description": "Two fixture profiles disagree on the organization name.",
                "rationale": "Planner noticed conflicting evidence.",
            },
            {"action": "finish", "summary": "Done."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=4, background=False
        )
        assert run.status is RunStatus.COMPLETED
        research_map = service.get_map(case_id)
        contradictions = [
            node for node in research_map.nodes if getattr(node, "kind", "") == "contradiction"
        ]
        assert len(contradictions) == 1
        report = service.build_report(case_id)
        assert report["summary"]["contradictions"] == 1
        assert report["contradictions"][0]["description"].startswith("Two fixture")


def test_max_steps_stops_run_and_generates_report(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.search_username",
                "arguments": {"username": "demo"},
            },
            {"action": "finish", "summary": "Never reached."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=1, background=False
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        completed = next(
            event
            for event in store.list_events(run_id=run.id)
            if event.type.value == "run_completed"
        )
        assert completed.payload["stop_reason"] == "max_steps"
        # The wrap-up turn consumes the provider's pending finish action instead of
        # stopping with a bare "reached step limit" message.
        assert completed.payload["summary"] == "Never reached."
        assert len(store.list_evidence()) == 1


def test_propose_finding_persists_optional_confidence_and_report_surfaces_it(
    tmp_path: Path,
) -> None:
    class ConfidenceDemoProvider(DemoProvider):
        def _decide(self, state: dict[str, Any]) -> dict[str, Any]:
            action = super()._decide(state)
            if action.get("action") == "propose_finding":
                action["confidence"] = " Probable "
            return action

    with make_service(tmp_path, provider=ConfidenceDemoProvider()) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            playbook="person_username",
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        findings = [
            node for node in service.get_map(case_id).nodes if isinstance(node, FindingNode)
        ]
        assert len(findings) == 1
        assert findings[0].confidence is FindingConfidence.PROBABLE
        assert findings[0].status is FindingStatus.NEEDS_REVIEW
        store = service.manager.get_store(case_id)
        proposed = next(
            event
            for event in store.list_events(run_id=run.id)
            if event.type is EventType.FINDING_PROPOSED
        )
        assert proposed.payload["confidence"] == "probable"
        report = service.build_report(case_id)
        assert report["findings_needing_review"][0]["confidence"] == "probable"
        markdown = ReportBuilder.to_markdown(report)
        assert "confidence: probable" in markdown


def test_propose_finding_rejects_invalid_confidence_without_creating_node(
    tmp_path: Path,
) -> None:
    class InvalidConfidenceProvider(DemoProvider):
        def __init__(self) -> None:
            self.proposals = 0

        def _decide(self, state: dict[str, Any]) -> dict[str, Any]:
            action = super()._decide(state)
            if action.get("action") == "propose_finding":
                self.proposals += 1
                if self.proposals == 1:
                    action["confidence"] = "certain"
                    return action
                return {"action": "finish", "summary": "Stopped after invalid confidence."}
            return action

    provider = InvalidConfidenceProvider()
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        assert provider.proposals == 2
        findings = [
            node for node in service.get_map(case_id).nodes if isinstance(node, FindingNode)
        ]
        assert findings == []
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        assert not any(event.type is EventType.FINDING_PROPOSED for event in events)
        stored_run = store.get_run(run.id)
        assert stored_run is not None
        raw_observations = stored_run.checkpoint.get("observations", [])
        assert isinstance(raw_observations, list)
        observations = raw_observations
        assert any(
            isinstance(item, dict)
            and item.get("tool_name") == "propose_finding"
            and item.get("status") == "error"
            and "Unsupported finding confidence" in str(item.get("result_text", ""))
            for item in observations
        )


def test_report_methodology_and_limitations_derive_from_runs_events_and_map(
    tmp_path: Path,
) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.fetch_profile",
                "arguments": {"profile_id": "missing-profile"},
            },
            {
                "action": "propose_same_as",
                "source_id": "ent_a",
                "target_id": "ent_b",
                "rationale": "Matching handle",
            },
            {
                "action": "add_hypothesis",
                "statement": "The missing profile may belong to the same person.",
            },
            {
                "action": "record_gap",
                "question": "Can the missing profile be fetched?",
                "reason": "Fixture fetch_profile failed with an unknown id.",
            },
            {"action": "finish", "summary": "Done."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        store = service.manager.get_store(case_id)
        for entity_id, name in [("ent_a", "@demo"), ("ent_b", "Demo Person")]:
            entity = EntityNode(
                id=entity_id,
                case_id=case_id,
                created_by=Actor.ANALYST,
                kind="entity",
                entity_type=EntityType.USERNAME,
                name=name,
            )
            store.append_event(
                EventType.NODE_ADDED,
                Actor.ANALYST,
                {"node": entity.model_dump(mode="json")},
            )
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            playbook="person_username",
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        report = service.build_report(case_id)
        methodology = report["methodology"]
        assert methodology["runs"] == 1
        assert methodology["playbooks"] == ["person_username"]
        assert methodology["autonomy_modes"] == ["restricted"]
        assert methodology["tools_used"] == []
        assert methodology["tool_calls"] == {
            "executed": 1,
            "succeeded": 0,
            "failed": 1,
            "denied": 0,
        }
        assert methodology["evidence_items"] == 1
        failed_evidence = report["source_appendix"]
        assert len(failed_evidence) == 1
        assert failed_evidence[0]["tool_call_id"]
        limitations = report["limitations"]
        assert [item["question"] for item in limitations["open_gaps"]] == [
            "Can the missing profile be fetched?"
        ]
        assert limitations["open_hypotheses"][0]["statement"].startswith("The missing profile")
        failed = limitations["failed_tool_calls"]
        assert len(failed) == 1
        assert failed[0]["tool_name"] == "fetch_profile"
        assert failed[0]["tool_id"] == "fixture.fetch_profile"
        assert failed[0]["tool_call_id"]
        assert "unknown synthetic profile_id" in failed[0]["error"]
        pending = limitations["pending_identity_candidates"]
        assert len(pending) == 1
        assert pending[0]["source_id"] == "ent_a"
        assert pending[0]["target_id"] == "ent_b"
        assert pending[0]["status"] == "candidate"

        markdown = ReportBuilder.to_markdown(report)
        assert "## Methodology" in markdown
        assert "## Limitations and open questions" in markdown
        assert "Tool call failed (not an empty result)" in markdown
        assert "Open hypothesis: The missing profile" in markdown
        assert "Pending identity match" in markdown
        html_output = ReportBuilder.to_html(report)
        assert "## Methodology" in html_output
        assert "## Limitations and open questions" in html_output
        assert ReportBuilder.to_pdf(report).startswith(b"%PDF")


def test_external_cancel_during_provider_call_is_not_overwritten(tmp_path: Path) -> None:
    class CancellingProvider(LLMProvider):
        name = "cancel-probe"
        model = "cancel-probe"

        def __init__(self) -> None:
            self.cancel_run: Any = None

        def complete(
            self,
            messages: list[dict[str, str]],
            *,
            metadata: dict[str, Any] | None = None,
            response_schema: dict[str, Any] | None = None,
        ) -> LLMResponse:
            assert isinstance(metadata, dict)
            run_id = str(metadata["run_id"])
            assert metadata["case_id"]
            assert self.cancel_run is not None
            self.cancel_run(run_id)
            return LLMResponse(
                provider=self.name,
                model=self.model,
                content='{"action":"finish","summary":"should not be returned"}',
                usage=ProviderUsage(input_tokens=1, output_tokens=1),
            )

    provider = CancellingProvider()
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        provider.cancel_run = lambda run_id: service.cancel_run(case_id, run_id)
        run = service.start_run(
            case_id, mode=AutonomyMode.UNRESTRICTED, max_steps=4, background=False
        )
        assert run.status is RunStatus.CANCELLED
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        assert [e.type for e in events].count(EventType.RUN_COMPLETED) == 1
        completed = next(e for e in events if e.type is EventType.RUN_COMPLETED)
        assert completed.payload["status"] == "cancelled"
        assert not any(e.type is EventType.REPORT_GENERATED for e in events)
        assert store.verify_event_chain() is True


def test_record_gap_bounds_overlong_reason_without_failing_run(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "record_gap",
                "question": "Is the public profile reachable?",
                "reason": "R" * 900,
            },
            {"action": "finish", "summary": "Done."},
        ]
    )
    with make_service(tmp_path, provider=provider) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.UNRESTRICTED, max_steps=4, background=False
        )
        assert run.status is RunStatus.COMPLETED
        gaps = [node for node in service.get_map(case_id).nodes if isinstance(node, GapNode)]
        assert len(gaps) == 1
        assert len(gaps[0].reason) == 512
        assert gaps[0].reason.endswith("…")


def test_verifier_rejection_with_many_missing_terms_completes_run(tmp_path: Path) -> None:
    class LongRejectionProvider(DemoProvider):
        def _decide(self, state: dict[str, Any]) -> dict[str, Any]:
            action = super()._decide(state)
            if action.get("action") == "propose_finding":
                action["claim"] = " ".join(f"unsupportedterm{index}" for index in range(100))
            return action

    with make_service(tmp_path, provider=LongRejectionProvider()) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.UNRESTRICTED, max_steps=8, background=False
        )
        assert run.status is RunStatus.COMPLETED
        gaps = [node for node in service.get_map(case_id).nodes if isinstance(node, GapNode)]
        assert len(gaps) == 1
        assert "Verifier rejected unsupported finding" in gaps[0].reason
        assert len(gaps[0].reason) <= 512
        assert gaps[0].reason.endswith("…")


def test_overlong_finding_claim_is_bounded_instead_of_crashing(tmp_path: Path) -> None:
    class LongClaimProvider(DemoProvider):
        def _decide(self, state: dict[str, Any]) -> dict[str, Any]:
            action = super()._decide(state)
            if action.get("action") == "propose_finding":
                base = str(action.get("claim") or "Username @demo matches profile")
                action["claim"] = " ".join([base] * 30)
            return action

    with make_service(tmp_path, provider=LongClaimProvider()) as service:
        case_id = create_demo_case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=8, background=False
        )
        assert run.status is RunStatus.COMPLETED
        findings = [
            node for node in service.get_map(case_id).nodes if isinstance(node, FindingNode)
        ]
        assert len(findings) == 1
        assert len(findings[0].claim) == 512
        assert findings[0].claim.endswith("…")


def test_active_service_lock_prevents_other_instance_recovering_live_run(tmp_path: Path) -> None:
    data_dir = tmp_path / "shared-data"
    first = ScoutService(
        data_dir=data_dir,
        provider=ScriptedProvider([]),
        token="test-token",
    )
    try:
        case = first.create_case(
            title="Lock test",
            question="Check active run ownership",
            selector="@demo",
            scope="Test only",
            authorization="Test only",
        )
        run = first.create_run_record(case.id, mode=AutonomyMode.RESTRICTED)
        from scout.security.data_lock import DataDirectoryLockedError

        with pytest.raises(DataDirectoryLockedError):
            ScoutService(
                data_dir=data_dir,
                provider=ScriptedProvider([]),
                token="test-token",
            )
        # The locked-out instance never recovered/overwrote the live run.
        current = first.manager.get_store(case.id).get_run(run.id)
        assert current is not None
        assert current.status is RunStatus.RUNNING
        assert current.error is None
    finally:
        first.close()

    recovered_service = ScoutService(
        data_dir=data_dir,
        provider=ScriptedProvider([]),
        token="test-token",
    )
    try:
        recovered = recovered_service.manager.get_store(case.id).get_run(run.id)
        assert recovered is not None
        assert recovered.status is RunStatus.FAILED
        assert recovered.error == "interrupted by server restart"
    finally:
        recovered_service.close()
