from __future__ import annotations

from pathlib import Path

from scout.backup import create_backup, restore_backup, verify_data_dir
from scout.domain.policy import AutonomyMode
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService


def test_backup_restore_and_verify_integrity(tmp_path: Path) -> None:
    source_dir = tmp_path / "source"
    service = ScoutService(
        data_dir=source_dir,
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Backup case",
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
    finally:
        service.close()

    (source_dir / "api_token").write_text("secret-token\n", encoding="utf-8")
    archive = tmp_path / "backup.zip"
    report = create_backup(source_dir, archive)
    assert report["files"] > 0
    assert case.id in report["case_ids"]
    import zipfile

    with zipfile.ZipFile(archive) as zf:
        names = set(zf.namelist())
        assert "backup_manifest.json" in names
        assert not any(name.endswith("api_token") for name in names)
        assert any(name.endswith("case.sqlite") for name in names)

    target_dir = tmp_path / "target"
    restored = restore_backup(archive, target_dir)
    assert restored["restored_files"] == report["files"]
    assert restored["skipped_files"] == 0
    assert case.id in restored["case_ids"]

    verified = verify_data_dir(target_dir)
    assert verified["ok"] is True
    assert verified["case_count"] == 1
    assert verified["cases"][0]["chain_valid"] is True
    assert verified["cases"][0]["evidence_count"] == 2

    # Second restore without overwrite skips existing files.
    again = restore_backup(archive, target_dir)
    assert again["restored_files"] == 0
    assert again["skipped_files"] == report["files"]

    # Corrupt a blob in the restored dir and ensure verify reports failure.
    target_service = ScoutService(
        data_dir=target_dir,
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        store = target_service.manager.get_store(case.id)
        record = store.list_evidence()[0]
        blob_path = store.blobs.path(record.blob_ref)
        blob_path.write_bytes(b"corrupted")
    finally:
        target_service.close()
    broken = verify_data_dir(target_dir)
    assert broken["ok"] is False
    assert broken["errors"]
    assert broken["cases"][0]["blob_errors"]
