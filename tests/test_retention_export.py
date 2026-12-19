from __future__ import annotations

import io
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from scout.domain.policy import AutonomyMode
from scout.providers.demo import DemoProvider
from scout.runtime.redaction import Redactor
from scout.runtime.service import ScoutService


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
