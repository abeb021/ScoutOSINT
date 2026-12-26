from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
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
    WatchlistChangeRecord,
    WatchlistRecord,
    WatchlistRunRecord,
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


def _seed_media_evidence(
    service: ScoutService,
    case_id: str,
    *,
    label: str,
    expires_at: datetime,
) -> EvidenceRecord:
    store = service.manager.get_store(case_id)
    digest, size, ref = store.blobs.put(f"raw media evidence {label}".encode())
    record = EvidenceRecord(
        id=f"evi_{label}_{uuid4().hex}",
        case_id=case_id,
        source_url=f"https://source.example.test/{label}",
        retrieved_at=datetime.now(UTC) - timedelta(hours=2),
        content_type="text/plain",
        sha256=digest,
        size_bytes=size,
        blob_ref=ref,
        tool_call_id=f"call_{label}",
        tool_inputs={"query": label},
        parser_version="test@0.1.0",
        expires_at=expires_at,
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json")},
    )
    return record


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


def test_prune_scrubs_watchlist_snapshots_diffs_caches_and_media(tmp_path: Path) -> None:
    expired_marker = "EXPIREDRESIDUALMARKER"
    active_marker = "ACTIVERESIDUALMARKER"
    expired_png = b"\x89PNG\r\n\x1a\n" + b"\x02" * 48
    active_png = b"\x89PNG\r\n\x1a\n" + b"\x03" * 48

    def handler(request: httpx.Request) -> httpx.Response:
        content = active_png if "active" in request.url.path else expired_png
        return httpx.Response(200, headers={"content-type": "image/png"}, content=content)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    data_dir = tmp_path / "residual-data"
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
        expired_case = service.create_case(
            title=f"Expired {expired_marker}",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        active_case = service.create_case(
            title=f"Active {active_marker}",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        expired_url = f"https://cdn.example.org/expired.png?marker={expired_marker}"
        active_url = f"https://cdn.example.org/active.png?marker={active_marker}"
        assert service.fetch_media(expired_url).content == expired_png
        assert service.fetch_media(active_url).content == active_png

        def seed_case(
            case_id: str,
            *,
            marker: str,
            source_url: str,
            expires_at: datetime,
        ) -> tuple[str, str, str, str]:
            store = service.manager.get_store(case_id)
            raw = f"raw evidence {marker}".encode()
            digest, size, ref = store.blobs.put(raw)
            evidence = EvidenceRecord(
                id=f"evi_{marker.lower()}",
                case_id=case_id,
                source_url=source_url,
                retrieved_at=datetime.now(UTC),
                content_type="text/plain",
                sha256=digest,
                size_bytes=size,
                blob_ref=ref,
                tool_call_id=f"call_{marker.lower()}",
                tool_inputs={"query": marker},
                parser_version="test@0.1.0",
                expires_at=expires_at,
            )
            store.append_event(
                EventType.EVIDENCE_STORED,
                Actor.SYSTEM,
                {"record": evidence.model_dump(mode="json")},
            )
            evidence_node = EvidenceNode(
                id=evidence.id,
                case_id=case_id,
                created_by=Actor.SYSTEM,
                kind="evidence",
                evidence_id=evidence.id,
                summary=f"evidence {marker}",
            )
            finding = FindingNode(
                id=f"fnd_{marker.lower()}",
                case_id=case_id,
                created_by=Actor.ANALYST,
                kind="finding",
                claim=f"claim {marker}",
                evidence_ids=[evidence.id],
                status=FindingStatus.NEEDS_REVIEW,
            )
            entity = EntityNode(
                id=f"ent_{marker.lower()}",
                case_id=case_id,
                created_by=Actor.ANALYST,
                kind="entity",
                entity_type=EntityType.PERSON,
                name=f"Entity {marker}",
                identifiers=[f"identifier-{marker}"],
                attributes={f"{marker.lower()}@example.test": marker},
                evidence_ids=[evidence.id],
            )
            for node in (evidence_node, finding, entity):
                store.append_event(
                    EventType.NODE_ADDED,
                    Actor.ANALYST,
                    {"node": node.model_dump(mode="json")},
                )
            return evidence.id, finding.id, entity.id, ref

        expired_eid, expired_fid, expired_ent, expired_ref = seed_case(
            expired_case.id,
            marker=expired_marker,
            source_url=expired_url,
            expires_at=datetime.now(UTC) - timedelta(hours=1),
        )
        active_eid, active_fid, active_ent, _ = seed_case(
            active_case.id,
            marker=active_marker,
            source_url=active_url,
            expires_at=datetime.now(UTC) + timedelta(days=30),
        )
        expired_store = service.manager.get_store(expired_case.id)
        active_store = service.manager.get_store(active_case.id)

        # Warm dossier/report/search/map/fingerprint/verified-evidence caches.
        assert expired_marker in json.dumps(service.build_dossier(expired_case.id))
        assert expired_marker in json.dumps(service.build_report(expired_case.id))
        assert any(
            item["kind"] == "evidence"
            for item in service.search(query=expired_marker, case_id=expired_case.id)["results"]
        )
        expired_store.get_map(expired_case.id)
        assert expired_store.read_verified_evidence_text(expired_ref) is not None
        assert expired_store._verified_evidence_text_cache
        assert expired_store.__dict__.get("_scout_dossier_cache")
        assert expired_store.__dict__.get("_scout_report_cache")

        watchlist_id = "watch_residual"
        service.watchlist_store.save_batch(
            watchlists=[
                WatchlistRecord(
                    id=watchlist_id,
                    name="Residual monitor",
                    selector="@demo",
                    question="Which profiles belong to @demo?",
                )
            ],
            runs=[
                WatchlistRunRecord(
                    id="wrun_expired",
                    watchlist_id=watchlist_id,
                    case_id=expired_case.id,
                    run_id="run_expired_watch",
                    status=RunStatus.COMPLETED,
                    fingerprint="a" * 64,
                    snapshot={
                        "case_id": expired_case.id,
                        "case_status": "active",
                        "evidence": [
                            {
                                "id": expired_eid,
                                "source_url": expired_url,
                                "sha256": "b" * 64,
                            }
                        ],
                        "findings": [
                            {
                                "id": expired_fid,
                                "status": "needs_review",
                                "claim": f"claim {expired_marker}",
                                "evidence_ids": [expired_eid],
                            }
                        ],
                        "entities": [
                            {
                                "id": expired_ent,
                                "name": f"Entity {expired_marker}",
                                "identifiers": [f"identifier-{expired_marker}"],
                                "evidence_ids": [expired_eid],
                            }
                        ],
                        "counts": {"evidence": 1, "findings": 1, "entities": 1},
                    },
                ),
                WatchlistRunRecord(
                    id="wrun_active",
                    watchlist_id=watchlist_id,
                    case_id=active_case.id,
                    run_id="run_active_watch",
                    status=RunStatus.COMPLETED,
                    fingerprint="c" * 64,
                    snapshot={
                        "case_id": active_case.id,
                        "case_status": "active",
                        "evidence": [{"id": active_eid, "source_url": active_url}],
                        "findings": [
                            {
                                "id": active_fid,
                                "claim": f"claim {active_marker}",
                                "evidence_ids": [active_eid],
                            }
                        ],
                        "entities": [
                            {
                                "id": active_ent,
                                "name": f"Entity {active_marker}",
                                "evidence_ids": [active_eid],
                            }
                        ],
                        "counts": {"evidence": 1, "findings": 1, "entities": 1},
                    },
                ),
            ],
            changes=[
                WatchlistChangeRecord(
                    id="wchg_expired",
                    watchlist_id=watchlist_id,
                    run_id="run_expired_watch",
                    case_id=expired_case.id,
                    fingerprint="d" * 64,
                    added_evidence=[{"id": expired_eid, "source_url": expired_url}],
                    added_findings=[
                        {
                            "id": expired_fid,
                            "claim": f"claim {expired_marker}",
                            "evidence_ids": [expired_eid],
                        }
                    ],
                    added_entities=[
                        {
                            "id": expired_ent,
                            "name": f"Entity {expired_marker}",
                            "evidence_ids": [expired_eid],
                        }
                    ],
                    summary="Added expired items",
                ),
                WatchlistChangeRecord(
                    id="wchg_active",
                    watchlist_id=watchlist_id,
                    run_id="run_active_watch",
                    case_id=active_case.id,
                    fingerprint="e" * 64,
                    added_evidence=[{"id": active_eid, "source_url": active_url}],
                    summary=f"Added {active_marker}",
                ),
            ],
        )

        prune_now = datetime.now(UTC) + timedelta(minutes=1)
        result = service.prune_expired(now=prune_now, dry_run=False, operator="tester")
        assert result["pruned"] == 1
        assert result["watchlist_runs_scrubbed"] == 1
        assert result["watchlist_changes_scrubbed"] == 1
        assert result["search_cache_cleared"] is True
        assert result["media_cache_entries_cleared"] >= 1

        # Expired evidence and derived caches are gone.
        assert [record.id for record in expired_store.list_evidence()] == []
        assert [record.id for record in active_store.list_evidence()] == [active_eid]
        assert not getattr(expired_store, "_scout_dossier_cache", {})
        assert not getattr(expired_store, "_scout_report_cache", {})
        assert not expired_store._verified_evidence_text_cache
        assert not expired_store._map_cache
        import scout.search as search_module

        assert service.manager not in search_module._MANAGER_CACHES
        after_search = service.search(query=expired_marker, case_id=expired_case.id)
        assert not any(item["kind"] == "evidence" for item in after_search["results"])
        assert expired_url not in json.dumps(service.build_dossier(expired_case.id))
        assert expired_url not in json.dumps(service.build_report(expired_case.id))
        assert active_url in json.dumps(service.build_dossier(active_case.id))

        # Watchlist snapshots/change diffs no longer retain expired values.
        watchlist_text = (data_dir / "watchlists.json").read_text(encoding="utf-8")
        for leaked in (expired_marker, expired_url, expired_eid, expired_fid, expired_ent):
            assert leaked not in watchlist_text
        runs = service.list_watchlist_runs(watchlist_id)
        changes = service.list_watchlist_changes(watchlist_id)
        assert active_marker in json.dumps([item.model_dump(mode="json") for item in runs])
        assert active_marker in json.dumps([item.model_dump(mode="json") for item in changes])
        assert expired_marker not in json.dumps([item.model_dump(mode="json") for item in runs])
        assert expired_marker not in json.dumps([item.model_dump(mode="json") for item in changes])

        # Only the expired media cache entry is removed; active media stays usable.
        cache_dir = data_dir / "media_cache"
        meta_names = {path.name for path in (cache_dir / "meta").glob("*.json")}
        assert proxy._meta_key(expired_url) not in {
            name.removesuffix(".json") for name in meta_names
        }
        assert proxy._meta_key(active_url) in {name.removesuffix(".json") for name in meta_names}
        object_names = {path.name for path in (cache_dir / "objects").iterdir()}
        assert hashlib.sha256(expired_png).hexdigest() not in object_names
        assert hashlib.sha256(active_png).hexdigest() in object_names
    finally:
        service.close()
        http_client.close()


def test_redacted_export_redacts_keys_and_operator_fields_and_round_trips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCOUT_REDACTION_PRESETS", "secret,pii_email")
    monkeypatch.delenv("SCOUT_REDACTION_PATTERNS", raising=False)
    key_one = "attribute.one@example.test"
    key_two = "attribute.two@example.test"
    operator_email = "operator.analyst@example.test"
    service = _service(tmp_path)
    try:
        case = service.create_case(
            title="Redacted key export",
            question="What is public?",
            selector="example",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        raw = b"raw evidence"
        digest, size, ref = store.blobs.put(raw)
        evidence = EvidenceRecord(
            id="evi_key_export",
            case_id=case.id,
            source_url=f"https://source.example.test/report?email={key_one}",
            retrieved_at=datetime.now(UTC),
            content_type="text/plain",
            sha256=digest,
            size_bytes=size,
            blob_ref=ref,
            tool_call_id="call_key_export",
            tool_inputs={key_one: "input-one", key_two: "input-two", "query": key_one},
            parser_version="test@0.1.0",
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": evidence.model_dump(mode="json")},
        )
        evidence_node = EvidenceNode(
            id=evidence.id,
            case_id=case.id,
            created_by=Actor.SYSTEM,
            kind="evidence",
            evidence_id=evidence.id,
            summary="key export evidence",
        )
        store.append_event(
            EventType.NODE_ADDED,
            Actor.ANALYST,
            {"node": evidence_node.model_dump(mode="json")},
        )
        entity = EntityNode(
            id="ent_key_export",
            case_id=case.id,
            created_by=Actor.ANALYST,
            kind="entity",
            entity_type=EntityType.PERSON,
            name=f"Entity {key_one}",
            identifiers=[key_two],
            attributes={
                key_one: "value-one",
                key_two: {"nested": f"nested {key_one}"},
                "safe_key": "safe-value",
            },
            platform_evidence={key_one: [evidence.id]},
            evidence_ids=[evidence.id],
        )
        store.append_event(
            EventType.NODE_ADDED,
            Actor.ANALYST,
            {"node": entity.model_dump(mode="json")},
        )
        run = RunRecord(
            id="run_key_export",
            case_id=case.id,
            playbook="person_username",
            mode=AutonomyMode.RESTRICTED,
            status=RunStatus.COMPLETED,
            checkpoint={"user_message": f"Contact {operator_email}"},
            error=f"failed for {operator_email}",
        )
        store.save_run(run)
        approval = ApprovalRecord(
            id="appr_key_export",
            case_id=case.id,
            run_id=run.id,
            tool_id="fixture.active",
            tool_name="active",
            arguments={key_one: "argument-one", "api_key": "supersecret123"},
            rationale=f"approved with {key_one}",
            status=ApprovalStatus.APPROVED,
            resolved_by=operator_email,
            resolution_note=f"note {key_two}",
        )
        store.save_approval(approval)
        store.append_event(
            EventType.APPROVAL_RESOLVED,
            Actor.ANALYST,
            {
                "id": "evt_opaque_id",
                "operator": operator_email,
                "resolved_by": operator_email,
                "source_ids": [key_one, {"note": key_two}],
                "evidence_ids": [evidence.id],
                "status": "approved",
            },
            run_id=run.id,
        )

        unredacted = service.export_case(case.id)
        with zipfile.ZipFile(io.BytesIO(unredacted)) as archive:
            assert key_one.encode() in archive.read("map.json")
            assert operator_email.encode() in archive.read("approvals.json")

        redacted = service.export_case(case.id, redact_evidence=True)
        sensitive_values = (key_one, key_two, operator_email, "supersecret123")
        with zipfile.ZipFile(io.BytesIO(redacted)) as archive:
            names = archive.namelist()
            for name in names:
                text = archive.read(name).decode("utf-8", errors="replace")
                for sensitive in sensitive_values:
                    assert sensitive not in text, (name, sensitive)

            exported_map = json.loads(archive.read("map.json"))
            exported_entity = next(
                node for node in exported_map["nodes"] if node["id"] == entity.id
            )
            exported_attrs = exported_entity["attributes"]
            assert len(exported_attrs) == 3
            assert "safe_key" in exported_attrs
            redacted_keys = sorted(key for key in exported_attrs if key != "safe_key")
            assert redacted_keys[0] == "[REDACTED:email]"
            assert redacted_keys[1] == "[REDACTED:email]__2"
            assert list(exported_entity["platform_evidence"]) == ["[REDACTED:email]"]

            exported_approval = json.loads(archive.read("approvals.json"))[0]
            assert exported_approval["resolved_by"] == "[REDACTED:email]"
            assert exported_approval["id"] == approval.id
            assert exported_approval["status"] == "approved"

            exported_events = [
                json.loads(line)
                for line in archive.read("events.jsonl").decode("utf-8").splitlines()
                if line.strip()
            ]
            resolved_event = next(
                event for event in exported_events if event["payload"].get("id") == "evt_opaque_id"
            )
            payload = resolved_event["payload"]
            assert payload["operator"] == "[REDACTED:email]"
            assert payload["resolved_by"] == "[REDACTED:email]"
            assert payload["evidence_ids"] == [evidence.id]
            assert payload["status"] == "approved"
            assert key_one not in json.dumps(payload)

        target = StoreManager(tmp_path / "redacted-key-target")
        try:
            imported = target.import_case(redacted)
            imported_store = target.get_store(imported.id)
            assert imported_store.verify_event_chain() is True
            imported_map = imported_store.get_map(imported.id)
            imported_entity = next(node for node in imported_map.nodes if node.id == entity.id)
            assert isinstance(imported_entity, EntityNode)
            assert "[REDACTED:email]" in imported_entity.attributes
        finally:
            target.close()
    finally:
        service.close()


def test_prune_preserves_active_entity_media_and_purges_expired_case_media(
    tmp_path: Path,
) -> None:
    expired_png = b"\x89PNG\r\n\x1a\n" + b"\x11" * 48
    active_png = b"\x89PNG\r\n\x1a\n" + b"\x22" * 48

    def handler(request: httpx.Request) -> httpx.Response:
        content = expired_png if "expired" in str(request.url) else active_png
        return httpx.Response(200, headers={"content-type": "image/png"}, content=content)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    data_dir = tmp_path / "prune-owner-media"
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
    client = TestClient(create_app(service))
    try:
        expired_case = service.create_case(
            title="Expired owned media",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
            retention_ttl_days=1,
        )
        active_case = service.create_case(
            title="Active entity media",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
            retention_ttl_days=30,
        )
        expired_evidence = _seed_media_evidence(
            service,
            expired_case.id,
            label="expired",
            expires_at=datetime.now(UTC) - timedelta(hours=1),
        )
        active_evidence = _seed_media_evidence(
            service,
            active_case.id,
            label="active",
            expires_at=datetime.now(UTC) + timedelta(days=30),
        )

        expired_entity_url = "https://cdn.example.org/expired-entity.png"
        expired_owned_url = "https://cdn.example.org/expired-owned.png"
        expired_case_only_url = "https://cdn.example.org/expired-case-only.png"
        active_photo_url = "https://cdn.example.org/active-photo.png"
        active_profile_url = "https://cdn.example.org/active-profile.png"
        active_avatar_url = "https://cdn.example.org/active-avatar.png"
        active_identifier_url = "https://cdn.example.org/active-identifier.png"
        active_owned_url = "https://cdn.example.org/active-owned.png"

        service.add_entity(
            expired_case.id,
            name="Expired Entity",
            entity_type="profile",
            photo_url=expired_entity_url,
        )
        service.add_entity(
            active_case.id,
            name="Active Entity",
            entity_type="profile",
            photo_url=active_photo_url,
            profile_url=active_profile_url,
            identifiers=[active_identifier_url],
            attributes={"avatar_url": active_avatar_url, "nested": {"photo": active_avatar_url}},
        )

        assert service.fetch_media(expired_evidence.source_url).content == expired_png
        assert service.fetch_media(expired_entity_url).content == expired_png
        for api_url, params in (
            (
                expired_owned_url,
                {"case_id": expired_case.id, "evidence_id": expired_evidence.id},
            ),
            (expired_case_only_url, {"case_id": expired_case.id}),
            (active_owned_url, {"case_id": active_case.id}),
        ):
            response = client.get(
                "/api/media",
                params={"url": api_url, **params},
                headers={"X-Scout-Token": "test-token"},
            )
            assert response.status_code == 200, response.text

        for unassociated_active_url in (
            active_photo_url,
            active_profile_url,
            active_avatar_url,
            active_identifier_url,
            active_evidence.source_url,
        ):
            assert service.fetch_media(unassociated_active_url).content == active_png

        prune_now = datetime.now(UTC) + timedelta(minutes=1)
        result = service.prune_expired(now=prune_now, dry_run=False, operator="tester")
        assert result["pruned"] == 1

        cache_dir = data_dir / "media_cache"
        meta_keys = {
            path.name.removesuffix(".json") for path in (cache_dir / "meta").glob("*.json")
        }

        def has_meta(url: str) -> bool:
            return proxy._meta_key(url) in meta_keys

        for pruned_url in (
            expired_evidence.source_url,
            expired_entity_url,
            expired_owned_url,
            expired_case_only_url,
        ):
            assert not has_meta(pruned_url), pruned_url
        for kept_url in (
            active_photo_url,
            active_profile_url,
            active_avatar_url,
            active_identifier_url,
            active_evidence.source_url,
            active_owned_url,
        ):
            assert has_meta(kept_url), kept_url
        object_names = {path.name for path in (cache_dir / "objects").iterdir()}
        assert hashlib.sha256(expired_png).hexdigest() not in object_names
        assert hashlib.sha256(active_png).hexdigest() in object_names
        assert service.manager.get_store(expired_case.id).list_evidence() == []
        assert [
            record.id for record in service.manager.get_store(active_case.id).list_evidence()
        ] == [active_evidence.id]
    finally:
        client.close()
        service.close()
        http_client.close()


def test_prune_purges_evidence_owned_media_while_active_case_media_survives(
    tmp_path: Path,
) -> None:
    expired_png = b"\x89PNG\r\n\x1a\n" + b"\x33" * 48
    active_png = b"\x89PNG\r\n\x1a\n" + b"\x44" * 48

    def handler(request: httpx.Request) -> httpx.Response:
        content = expired_png if "expired" in str(request.url) else active_png
        return httpx.Response(200, headers={"content-type": "image/png"}, content=content)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    data_dir = tmp_path / "prune-evidence-owner-media"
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
    client = TestClient(create_app(service))
    try:
        case = service.create_case(
            title="Partial evidence media ownership",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        expired_evidence = _seed_media_evidence(
            service,
            case.id,
            label="expired",
            expires_at=datetime.now(UTC) - timedelta(hours=1),
        )
        active_evidence = _seed_media_evidence(
            service,
            case.id,
            label="active",
            expires_at=datetime.now(UTC) + timedelta(days=30),
        )
        entity_photo_url = "https://cdn.example.org/active-entity.png"
        owned_expired_url = "https://cdn.example.org/expired-evidence-owned.png"
        owned_active_url = "https://cdn.example.org/active-evidence-owned.png"
        service.add_entity(
            case.id,
            name="Active Entity",
            entity_type="profile",
            photo_url=entity_photo_url,
        )
        for api_url, evidence_id in (
            (owned_expired_url, expired_evidence.id),
            (owned_active_url, active_evidence.id),
        ):
            response = client.get(
                "/api/media",
                params={"url": api_url, "case_id": case.id, "evidence_id": evidence_id},
                headers={"X-Scout-Token": "test-token"},
            )
            assert response.status_code == 200, response.text
        assert service.fetch_media(entity_photo_url).content == active_png

        prune_now = datetime.now(UTC) + timedelta(minutes=1)
        result = service.prune_expired(now=prune_now, dry_run=False, operator="tester")
        assert result["pruned"] == 1
        assert [record.id for record in service.manager.get_store(case.id).list_evidence()] == [
            active_evidence.id
        ]

        cache_dir = data_dir / "media_cache"
        meta_keys = {
            path.name.removesuffix(".json") for path in (cache_dir / "meta").glob("*.json")
        }
        assert proxy._meta_key(owned_expired_url) not in meta_keys
        assert proxy._meta_key(owned_active_url) in meta_keys
        assert proxy._meta_key(entity_photo_url) in meta_keys
        object_names = {path.name for path in (cache_dir / "objects").iterdir()}
        assert hashlib.sha256(expired_png).hexdigest() not in object_names
        assert hashlib.sha256(active_png).hexdigest() in object_names
    finally:
        client.close()
        service.close()
        http_client.close()


def test_prune_purges_expired_case_scoped_media_while_active_media_survives(
    tmp_path: Path,
) -> None:
    expired_png = b"\x89PNG\r\n\x1a\n" + b"\x55" * 48
    active_png = b"\x89PNG\r\n\x1a\n" + b"\x66" * 48

    def handler(request: httpx.Request) -> httpx.Response:
        content = expired_png if "expired" in str(request.url) else active_png
        return httpx.Response(200, headers={"content-type": "image/png"}, content=content)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    data_dir = tmp_path / "prune-case-scoped-media"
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
    client = TestClient(create_app(service))
    try:
        case = service.create_case(
            title="Partially pruned case media",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        expired_evidence = _seed_media_evidence(
            service,
            case.id,
            label="expired",
            expires_at=datetime.now(UTC) - timedelta(hours=1),
        )
        active_evidence = _seed_media_evidence(
            service,
            case.id,
            label="active",
            expires_at=datetime.now(UTC) + timedelta(days=30),
        )
        entity_photo_url = "https://cdn.example.org/active-entity-photo.png"
        entity_profile_url = "https://cdn.example.org/active-entity-profile.png"
        service.add_entity(
            case.id,
            name="Active Entity",
            entity_type="profile",
            photo_url=entity_photo_url,
            profile_url=entity_profile_url,
        )

        # The expired evidence URL is fetched with only the case owner, as the
        # frontend does when it does not know the evidence id.
        expired_response = client.get(
            "/api/media",
            params={"url": expired_evidence.source_url, "case_id": case.id},
            headers={"X-Scout-Token": "test-token"},
        )
        assert expired_response.status_code == 200, expired_response.text
        assert expired_response.content == expired_png
        assert service.fetch_media(active_evidence.source_url).content == active_png
        assert service.fetch_media(entity_photo_url).content == active_png
        assert service.fetch_media(entity_profile_url).content == active_png

        prune_now = datetime.now(UTC) + timedelta(minutes=1)
        result = service.prune_expired(now=prune_now, dry_run=False, operator="tester")
        assert result["pruned"] == 1
        assert [record.id for record in service.manager.get_store(case.id).list_evidence()] == [
            active_evidence.id
        ]

        cache_dir = data_dir / "media_cache"
        meta_keys = {
            path.name.removesuffix(".json") for path in (cache_dir / "meta").glob("*.json")
        }
        assert proxy._meta_key(expired_evidence.source_url) not in meta_keys
        for kept_url in (
            active_evidence.source_url,
            entity_photo_url,
            entity_profile_url,
        ):
            assert proxy._meta_key(kept_url) in meta_keys, kept_url
        object_names = {path.name for path in (cache_dir / "objects").iterdir()}
        assert hashlib.sha256(expired_png).hexdigest() not in object_names
        assert hashlib.sha256(active_png).hexdigest() in object_names
    finally:
        client.close()
        service.close()
        http_client.close()


def test_prune_preserves_shared_media_referenced_by_active_case_over_pruned_evidence(
    tmp_path: Path,
) -> None:
    expired_png = b"\x89PNG\r\n\x1a\n" + b"\x77" * 48
    active_png = b"\x89PNG\r\n\x1a\n" + b"\x88" * 48

    def handler(request: httpx.Request) -> httpx.Response:
        content = expired_png if "expiredonly" in str(request.url) else active_png
        return httpx.Response(200, headers={"content-type": "image/png"}, content=content)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    data_dir = tmp_path / "prune-shared-media"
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
    client = TestClient(create_app(service))
    try:
        expired_case = service.create_case(
            title="Expired case with shared media",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        active_case = service.create_case(
            title="Active case referencing shared media",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        expired_only_evidence = _seed_media_evidence(
            service,
            expired_case.id,
            label="expiredonly",
            expires_at=datetime.now(UTC) - timedelta(hours=1),
        )
        shared_evidence = _seed_media_evidence(
            service,
            expired_case.id,
            label="shared",
            expires_at=datetime.now(UTC) - timedelta(hours=1),
        )
        shared_url = shared_evidence.source_url
        service.add_entity(
            active_case.id,
            name="Active Entity Using Shared Media",
            entity_type="profile",
            photo_url=shared_url,
        )
        for api_url, evidence_id in (
            (expired_only_evidence.source_url, expired_only_evidence.id),
            (shared_url, shared_evidence.id),
        ):
            response = client.get(
                "/api/media",
                params={
                    "url": api_url,
                    "case_id": expired_case.id,
                    "evidence_id": evidence_id,
                },
                headers={"X-Scout-Token": "test-token"},
            )
            assert response.status_code == 200, response.text

        prune_now = datetime.now(UTC) + timedelta(minutes=1)
        result = service.prune_expired(now=prune_now, dry_run=False, operator="tester")
        assert result["pruned"] == 2
        assert service.manager.get_store(expired_case.id).list_evidence() == []
        assert service.manager.get_store(active_case.id).get_case().id == active_case.id

        cache_dir = data_dir / "media_cache"
        meta_keys = {
            path.name.removesuffix(".json") for path in (cache_dir / "meta").glob("*.json")
        }
        assert proxy._meta_key(expired_only_evidence.source_url) not in meta_keys
        assert proxy._meta_key(shared_url) in meta_keys
        object_names = {path.name for path in (cache_dir / "objects").iterdir()}
        assert hashlib.sha256(expired_png).hexdigest() not in object_names
        assert hashlib.sha256(active_png).hexdigest() in object_names
    finally:
        client.close()
        service.close()
        http_client.close()
