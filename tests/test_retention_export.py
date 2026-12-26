from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from scout.domain.base import Actor
from scout.domain.events import EventType
from scout.domain.evidence import EvidenceRecord
from scout.domain.policy import AutonomyMode
from scout.domain.research_map import (
    EntityNode,
    EntityType,
    EvidenceNode,
    FindingNode,
    FindingStatus,
)
from scout.media import MediaProxy
from scout.providers.demo import DemoProvider
from scout.runtime.redaction import Redactor
from scout.runtime.service import ScoutService
from scout.store.case_store import StoreManager
from scout.store.models import (
    ApprovalRecord,
    ApprovalStatus,
    RunRecord,
    RunStatus,
)


def _service(tmp_path: Path) -> ScoutService:
    return ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )


def test_redaction_presets_include_configurable_pii() -> None:
    redactor = Redactor(presets=["secret", "pii_email"])
    redacted, names = redactor.redact(
        "Contact analyst@example.test with token Bearer abcdef1234567890"
    )
    assert "[REDACTED:email]" in redacted
    assert "[REDACTED:bearer_token]" in redacted
    assert "email" in names and "bearer_token" in names


def test_retention_expiry_and_prune_with_tombstone(tmp_path: Path) -> None:
    service = _service(tmp_path)
    try:
        case = service.create_case(
            title="Retention case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
            retention_ttl_days=1,
        )
        run = service.start_run(
            case.id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        assert run.status.value == "completed"
        store = service.manager.get_store(case.id)
        evidence = store.list_evidence()
        assert len(evidence) == 2
        assert all(record.expires_at is not None for record in evidence)
        assert all(
            record.expires_at > datetime.now(UTC)
            for record in evidence
            if record.expires_at is not None
        )

        future = datetime.now(UTC) + timedelta(days=2)
        dry = service.prune_expired(case_id=case.id, now=future, dry_run=True, operator="owner")
        assert dry["dry_run"] is True
        assert dry["candidate_count"] == 2
        assert dry["pruned"] == 0
        assert len(store.list_evidence()) == 2
        assert all(store.blobs.exists(record.blob_ref) for record in evidence)

        actual = service.prune_expired(case_id=case.id, now=future, dry_run=False, operator="owner")
        assert actual["pruned"] == 2
        assert actual["blobs_deleted"] >= 1
        assert store.list_evidence() == []
        assert all(not store.blobs.exists(record.blob_ref) for record in evidence)
        events = store.list_events(run_id=None)
        pruned = [event for event in events if event.type.value == "evidence_pruned"]
        assert len(pruned) == 2
        assert pruned[0].actor.value == "analyst"
        assert pruned[0].payload["reason"] == "retention_expired"
        assert pruned[0].payload["operator"] == "owner"
        assert store.verify_event_chain() is True
        report = service.build_report(case.id)
        assert report["summary"]["confirmed_findings"] == 0
        assert report["excluded_findings"]
    finally:
        service.close()


def test_export_redaction_omits_blobs_preserves_audit(tmp_path: Path) -> None:
    service = _service(tmp_path)
    try:
        case = service.create_case(
            title="Export case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        service.start_run(
            case.id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        full = service.export_case(case.id)
        redacted = service.export_case(case.id, redact_evidence=True)
        with zipfile.ZipFile(io.BytesIO(full)) as archive:
            assert any(name.startswith("blobs/") for name in archive.namelist())
        with zipfile.ZipFile(io.BytesIO(redacted)) as archive:
            names = set(archive.namelist())
            assert "REDACTION_NOTICE.txt" in names
            assert not any(name.startswith("blobs/") for name in names)
            assert "events.jsonl" in names and "evidence.json" in names
            assert "sha256" in archive.read("evidence.json").decode()
    finally:
        service.close()


def test_redacted_export_applies_metadata_redaction_and_round_trips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCOUT_REDACTION_PRESETS", "secret,pii_email,pii_phone")
    monkeypatch.delenv("SCOUT_REDACTION_PATTERNS", raising=False)
    email = "analyst.pii@example.test"
    phone = "555-123-4567"
    bearer = "abcdefgh1234567890"
    api_secret = "sk-abcdefghijklmnop123456"
    source_secret = "sourcesecrettoken987654"
    tool_secret = "supersecrettoken123"
    sensitive_values = (email, phone, bearer, api_secret, source_secret, tool_secret)

    service = _service(tmp_path)
    try:
        case = service.create_case(
            title=f"PII export {email} {phone}",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        raw_blob = f"raw evidence for {email} with Bearer {bearer}".encode()
        digest, size, ref = store.blobs.put(raw_blob)
        record = EvidenceRecord(
            id="evi_pii",
            case_id=case.id,
            source_url=(f"https://source.example.test/report?email={email}&token={source_secret}"),
            retrieved_at=datetime.now(UTC),
            content_type="text/plain",
            sha256=digest,
            size_bytes=size,
            blob_ref=ref,
            tool_call_id="call_pii",
            tool_inputs={
                "query": email,
                "api_key": tool_secret,
                "note": f"Bearer {bearer}",
            },
            parser_version="fixture.search@0.1.0",
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json")},
        )
        evidence_node = EvidenceNode(
            id=record.id,
            case_id=case.id,
            created_by=Actor.SYSTEM,
            kind="evidence",
            evidence_id=record.id,
            summary="fixture evidence",
        )
        store.append_event(
            EventType.NODE_ADDED,
            Actor.SYSTEM,
            {"node": evidence_node.model_dump(mode="json")},
        )
        finding = FindingNode(
            id="fnd_pii",
            case_id=case.id,
            created_by=Actor.ANALYST,
            kind="finding",
            claim=f"Claim for {email} phone {phone} token {api_secret}",
            evidence_ids=[record.id],
            status=FindingStatus.NEEDS_REVIEW,
            analyst_note=f"Note: contact {email} at {phone}",
        )
        store.append_event(
            EventType.NODE_ADDED,
            Actor.ANALYST,
            {"node": finding.model_dump(mode="json")},
        )
        entity = EntityNode(
            id="ent_pii",
            case_id=case.id,
            created_by=Actor.ANALYST,
            kind="entity",
            entity_type=EntityType.PERSON,
            name="Analyst Profile",
            identifiers=[email],
            attributes={"email": email, "api_key": tool_secret},
            notes=f"Phone {phone}",
            profile_url=(f"https://profiles.example.test/u?contact={email}&token={source_secret}"),
        )
        store.append_event(
            EventType.NODE_ADDED,
            Actor.ANALYST,
            {"node": entity.model_dump(mode="json")},
        )
        attachment = service.add_attachment(
            case.id,
            f"contact-{email}.txt",
            b"attachment body",
            source="fixture",
        )
        run = RunRecord(
            id="run_pii",
            case_id=case.id,
            playbook="person_username",
            mode=AutonomyMode.RESTRICTED,
            status=RunStatus.COMPLETED,
            checkpoint={
                "user_message": f"Review {email} and {phone}",
                "observations": [
                    {
                        "tool_id": "fixture.search",
                        "tool_name": "search",
                        "evidence_id": record.id,
                        "result_text": f"Raw output {email} {phone} {api_secret}",
                        "status": "ok",
                    },
                    {
                        "tool_id": "fixture.other",
                        "tool_name": "other",
                        "evidence_id": "evi_other",
                        "result_text": "safe observation without PII",
                        "status": "ok",
                    },
                ],
                "completed_tool_calls": {
                    "fixture.search:sig": {"evidence_id": record.id, "status": "ok"}
                },
            },
            error=f"provider failed for {email}",
        )
        store.save_run(run)
        approval = ApprovalRecord(
            id="appr_pii",
            case_id=case.id,
            run_id=run.id,
            tool_id="fixture.active",
            tool_name="active",
            arguments={
                "target": email,
                "api_key": tool_secret,
                "note": f"Bearer {bearer}",
            },
            rationale=f"Approve {email} {phone}",
            status=ApprovalStatus.APPROVED,
            resolution_note=f"approved for {email}",
        )
        store.save_approval(approval)
        store.append_event(
            EventType.MODEL_TURN,
            Actor.AGENT,
            {
                "step": 1,
                "action": "call_tool",
                "response_text": f"Contact {email} {phone} {api_secret}",
                "arguments": {
                    "api_key": tool_secret,
                    "query": email,
                    "note": f"Bearer {bearer}",
                },
            },
            run_id=run.id,
        )
        original_events = store.list_events()
        assert store.verify_event_chain() is True

        full = service.export_case(case.id)
        redacted = service.export_case(case.id, redact_evidence=True)

        with zipfile.ZipFile(io.BytesIO(full)) as archive:
            names = set(archive.namelist())
            assert any(name.startswith("blobs/") for name in names)
            assert email.encode() in archive.read("events.jsonl")

        with zipfile.ZipFile(io.BytesIO(redacted)) as archive:
            names = set(archive.namelist())
            assert "REDACTION_NOTICE.txt" in names
            assert not any(name.startswith("blobs/") for name in names)
            for name in names:
                text = archive.read(name).decode("utf-8", errors="replace")
                for sensitive in sensitive_values:
                    assert sensitive not in text, (name, sensitive)

            notice = archive.read("REDACTION_NOTICE.txt").decode("utf-8")
            assert "Configured redaction rules applied:" in notice
            assert "Rules that matched content in this bundle:" in notice
            assert "hash chain was recomputed" in notice
            assert "blobs/" in notice
            assert "[REDACTED:sensitive_argument]" in notice
            for rule_name in service.redactor.rule_names:
                assert rule_name in notice

            exported_case = json.loads(archive.read("case.json"))
            assert exported_case["id"] == case.id
            assert "[REDACTED:email]" in exported_case["title"]
            assert "[REDACTED:phone]" in exported_case["title"]

            exported_evidence = json.loads(archive.read("evidence.json"))
            assert len(exported_evidence) == 1
            exported_record = exported_evidence[0]
            assert exported_record["id"] == record.id
            assert exported_record["sha256"] == record.sha256
            assert exported_record["blob_ref"] == record.blob_ref
            assert (
                datetime.fromisoformat(exported_record["retrieved_at"].replace("Z", "+00:00"))
                == record.retrieved_at
            )
            assert "[REDACTED:email]" in exported_record["source_url"]
            assert "[REDACTED:api_key]" in exported_record["source_url"]
            assert exported_record["tool_inputs"]["query"] == "[REDACTED:email]"
            assert exported_record["tool_inputs"]["api_key"] == "[REDACTED:sensitive_argument]"
            assert exported_record["tool_inputs"]["note"] == "[REDACTED:bearer_token]"

            exported_events = [
                json.loads(line)
                for line in archive.read("events.jsonl").decode("utf-8").splitlines()
                if line.strip()
            ]
            assert [event["id"] for event in exported_events] == [
                event.id for event in original_events
            ]
            model_event = next(event for event in exported_events if event["type"] == "model_turn")
            assert "[REDACTED:email]" in model_event["payload"]["response_text"]
            assert model_event["payload"]["arguments"]["api_key"] == "[REDACTED:sensitive_argument]"
            assert model_event["payload"]["arguments"]["note"] == "[REDACTED:bearer_token]"

            exported_map = json.loads(archive.read("map.json"))
            exported_finding = next(
                node for node in exported_map["nodes"] if node["id"] == finding.id
            )
            assert "[REDACTED:email]" in exported_finding["claim"]
            assert "[REDACTED:phone]" in exported_finding["claim"]
            assert "[REDACTED:email]" in exported_finding["analyst_note"]
            assert "[REDACTED:phone]" in exported_finding["analyst_note"]
            exported_entity = next(
                node for node in exported_map["nodes"] if node["id"] == entity.id
            )
            assert "[REDACTED:email]" in exported_entity["profile_url"]
            assert exported_entity["attributes"]["api_key"] == "[REDACTED:sensitive_argument]"
            assert "[REDACTED:phone]" in exported_entity["notes"]

            exported_runs = json.loads(archive.read("runs.json"))
            exported_run = next(item for item in exported_runs if item["id"] == run.id)
            exported_obs = exported_run["checkpoint"]["observations"]
            assert "[REDACTED:email]" in exported_obs[0]["result_text"]
            assert "[REDACTED:phone]" in exported_obs[0]["result_text"]
            assert exported_obs[1]["result_text"] == "safe observation without PII"

            exported_approvals = json.loads(archive.read("approvals.json"))
            exported_approval = next(
                item for item in exported_approvals if item["id"] == approval.id
            )
            assert "[REDACTED:email]" in exported_approval["rationale"]
            assert exported_approval["arguments"]["api_key"] == "[REDACTED:sensitive_argument]"
            assert exported_approval["arguments"]["note"] == "[REDACTED:bearer_token]"

            exported_attachments = json.loads(archive.read("attachments.json"))
            exported_attachment = next(
                item for item in exported_attachments if item["id"] == attachment.id
            )
            assert "[REDACTED:email]" in exported_attachment["filename"]

        # Redaction is export-only and never mutates the local case store.
        assert store.verify_event_chain() is True
        assert store.get_evidence(record.id) == record
        assert [event.id for event in store.list_events()] == [
            event.id for event in original_events
        ]

        full_target = StoreManager(tmp_path / "full-target")
        imported_full = full_target.import_case(full)
        full_store = full_target.get_store(imported_full.id)
        assert full_store.verify_event_chain() is True
        assert full_store.get_evidence(record.id) == record
        assert full_store.blobs.get(ref) == raw_blob

        redacted_target = StoreManager(tmp_path / "redacted-target")
        imported_redacted = redacted_target.import_case(redacted)
        redacted_store = redacted_target.get_store(imported_redacted.id)
        assert redacted_store.verify_event_chain() is True
        redacted_record = redacted_store.get_evidence(record.id)
        assert redacted_record is not None
        assert redacted_record.sha256 == record.sha256
        assert redacted_record.tool_inputs["api_key"] == "[REDACTED:sensitive_argument]"
        assert "[REDACTED:email]" in redacted_record.source_url
        assert not redacted_store.blobs.exists(record.blob_ref)
        redacted_map = redacted_store.get_map(imported_redacted.id)
        imported_finding = next(node for node in redacted_map.nodes if node.id == finding.id)
        assert isinstance(imported_finding, FindingNode)
        assert "[REDACTED:email]" in imported_finding.claim
        assert "[REDACTED:phone]" in (imported_finding.analyst_note or "")
        imported_entity = next(node for node in redacted_map.nodes if node.id == entity.id)
        assert isinstance(imported_entity, EntityNode)
        assert "[REDACTED:email]" in (imported_entity.profile_url or "")
        imported_run = redacted_store.get_run(run.id)
        assert imported_run is not None
        imported_checkpoint = imported_run.checkpoint
        assert "safe observation without PII" in json.dumps(imported_checkpoint)
        assert "[REDACTED:email]" in json.dumps(imported_checkpoint)
        imported_approval = redacted_store.get_approval(approval.id)
        assert imported_approval is not None
        assert "[REDACTED:email]" in (imported_approval.rationale or "")
        imported_attachment = redacted_store.get_attachment(attachment.id)
        assert imported_attachment is not None
        assert "[REDACTED:email]" in imported_attachment.filename
    finally:
        service.close()


def test_prune_scrubs_checkpoints_and_media_cache_without_mutating_events(
    tmp_path: Path,
) -> None:
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "image/png"}, content=png)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    data_dir = tmp_path / "prune-data"
    proxy = MediaProxy(
        data_dir,
        client=http_client,
        resolver=lambda host, port: ["93.184.216.34"],
    )
    service = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        media_proxy=proxy,
    )
    try:
        media = service.fetch_media("https://cdn.example.org/avatar.png")
        assert media.from_cache is False
        cache_dir = service.data_dir / "media_cache"
        assert list((cache_dir / "meta").glob("*.json"))
        assert list((cache_dir / "objects").iterdir())

        case = service.create_case(
            title="Retention scrub case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
            retention_ttl_days=1,
        )
        run = service.start_run(
            case.id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        assert run.status.value == "completed"
        store = service.manager.get_store(case.id)
        evidence = store.list_evidence()
        assert len(evidence) == 2
        pruned_ids = {record.id for record in evidence}
        stored_run = store.get_run(run.id)
        assert stored_run is not None
        assert "IGNORE PREVIOUS INSTRUCTIONS" in json.dumps(stored_run.checkpoint)
        completed_before = stored_run.checkpoint.get("completed_tool_calls")
        assert isinstance(completed_before, dict) and completed_before
        original_events = [event.model_dump(mode="json") for event in store.list_events()]

        future = datetime.now(UTC) + timedelta(days=2)
        dry = service.prune_expired(case_id=case.id, now=future, dry_run=True)
        assert dry["pruned"] == 0
        assert dry["media_cache_entries_cleared"] == 0
        assert dry["checkpoint_runs_scrubbed"] == 0
        dry_run_after = store.get_run(run.id)
        assert dry_run_after is not None
        assert "IGNORE PREVIOUS INSTRUCTIONS" in json.dumps(dry_run_after.checkpoint)
        assert list((cache_dir / "meta").glob("*.json"))
        assert store.list_evidence() == evidence

        actual = service.prune_expired(case_id=case.id, now=future, dry_run=False)
        assert actual["pruned"] == 2
        assert actual["blobs_deleted"] >= 1
        assert actual["checkpoint_runs_scrubbed"] == 1
        assert actual["checkpoint_observations_scrubbed"] >= 2
        assert actual["media_cache_entries_cleared"] >= 1
        assert actual["media_cache_bytes_cleared"] > 0
        assert store.list_evidence() == []
        assert all(not store.blobs.exists(record.blob_ref) for record in evidence)

        # Existing events are immutable: only metadata-only tombstones are appended.
        after_events = [event.model_dump(mode="json") for event in store.list_events()]
        assert after_events[: len(original_events)] == original_events
        appended = after_events[len(original_events) :]
        assert [event["type"] for event in appended] == [
            "evidence_pruned",
            "evidence_pruned",
        ]
        assert all(event["payload"]["reason"] == "retention_expired" for event in appended)
        assert store.verify_event_chain() is True

        # Derived immutable history remains; mutable checkpoint excerpts are scrubbed.
        assert any(event["type"] == "evidence_stored" for event in after_events)
        pruned_run = store.get_run(run.id)
        assert pruned_run is not None
        checkpoint_text = json.dumps(pruned_run.checkpoint)
        assert "IGNORE PREVIOUS INSTRUCTIONS" not in checkpoint_text
        observations = pruned_run.checkpoint.get("observations")
        assert isinstance(observations, list)
        pruned_observations = [
            item
            for item in observations
            if isinstance(item, dict) and str(item.get("evidence_id")) in pruned_ids
        ]
        assert len(pruned_observations) == 2
        for item in pruned_observations:
            assert item["retention_pruned"] is True
            result_text = item["result_text"]
            assert isinstance(result_text, str)
            assert "retention_expired" in result_text
        remaining_calls = pruned_run.checkpoint.get("completed_tool_calls")
        assert isinstance(remaining_calls, dict)
        assert not any(
            isinstance(value, dict) and str(value.get("evidence_id")) in pruned_ids
            for value in remaining_calls.values()
        )

        # Media cache entries older than the prune cutoff are cleared.
        assert list((cache_dir / "meta").glob("*.json")) == []
        objects_dir = cache_dir / "objects"
        assert not objects_dir.exists() or list(objects_dir.iterdir()) == []
    finally:
        service.close()
        http_client.close()
