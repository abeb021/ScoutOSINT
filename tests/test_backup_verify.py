from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest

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


def _zip_files(path: Path, files: dict[str, bytes]) -> None:
    import zipfile

    with zipfile.ZipFile(path, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)


def test_restore_rejects_unexpected_entries_and_traversal(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    marker = target / "keep.txt"
    marker.write_text("unchanged", encoding="utf-8")

    for bad_name in (
        "evil.txt",
        "data/evil.txt",
        "data/cases/../evil.txt",
        "data/cases/bad id/file.txt",
        "data/cases/case_ok/../../escape.txt",
        "/absolute/case.sqlite",
    ):
        archive = tmp_path / "bad.zip"
        _zip_files(archive, {bad_name: b"payload"})
        with pytest.raises(ValueError):
            restore_backup(archive, target)
        assert marker.read_text(encoding="utf-8") == "unchanged"
        assert not (tmp_path / "evil.txt").exists()
        assert not (tmp_path / "escape.txt").exists()


@pytest.mark.parametrize(
    ("filename", "payload", "match"),
    [
        (
            "mcp_servers.json",
            '{"id":"bad","command":"python3","env":{"TOKEN":"raw-secret"}}',
            r"mcp_servers|environment reference",
        ),
        (
            "mcp_servers.json",
            '[{"id":"bad","command":"python3","args":["--token=sk-live-1234567890abcdef"]}]',
            r"mcp_servers|literal secret",
        ),
        (
            "mcp_servers.json",
            '[{"id":"bad","command":"python3","env":'
            '{"SEARCH_API_KEY":"${SEARCH_API_KEY:-literal-secret}"}}]',
            r"mcp_servers|literal secret",
        ),
        (
            "team.json",
            '{"version":"1","members":[{"id":"m1","name":"M","role":"admin","token":"plaintext"}]}',
            "team.json",
        ),
        (
            "team.json",
            '{"version":"1","members":[{"id":"m1","name":"M","role":"admin","token_sha256":"not-hex"}]}',
            "token hash",
        ),
        ("settings.json", '["not","an","object"]', "settings.json"),
        ("benchmark_results.json", '{"metrics":[],"tasks":[]}', "benchmark_results.json"),
        ("benchmark_results.json", '{"metrics":{},"tasks":"nope"}', "benchmark_results.json"),
        ("watchlists.json", '{"watchlists":[{"id":"bad"}]}', "watchlists.json"),
        ("watchlists.json", '{"watchlists":"nope"}', "watchlists.json"),
    ],
)
def test_restore_rejects_invalid_json_config_before_mutation(
    tmp_path: Path, filename: str, payload: str, match: str
) -> None:
    target = tmp_path / "target"
    existing = target / "cases" / "case_existing"
    existing.mkdir(parents=True)
    marker = existing / "case.sqlite"
    marker.write_bytes(b"original-db-bytes")
    archive = tmp_path / "bad-config.zip"
    _zip_files(
        archive,
        {
            "data/cases/case_new/blob.txt": b"should-not-be-written",
            f"data/{filename}": payload.encode("utf-8"),
        },
    )
    with pytest.raises(ValueError, match=match):
        restore_backup(archive, target, overwrite=True)
    assert marker.read_bytes() == b"original-db-bytes"
    assert not (target / "cases" / "case_new").exists()
    assert not list(target.glob(".restore-staging-*"))


def _valid_sqlite_bytes(path: Path, label: str) -> bytes:
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE marker (value TEXT NOT NULL)")
        conn.execute("INSERT INTO marker(value) VALUES (?)", (label,))
        conn.commit()
    finally:
        conn.close()
    return path.read_bytes()


def test_restore_rolls_back_midway_failure_and_removes_stale_wal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target"
    case_dir = target / "cases" / "case_existing"
    case_dir.mkdir(parents=True)
    first = case_dir / "case.sqlite"
    second = case_dir / "evidence.json"
    old_db = _valid_sqlite_bytes(tmp_path / "old-build.sqlite", "old-db")
    new_db = _valid_sqlite_bytes(tmp_path / "new-build.sqlite", "new-db")
    first.write_bytes(old_db)
    second.write_text("old-evidence", encoding="utf-8")
    wal = case_dir / "case.sqlite-wal"
    shm = case_dir / "case.sqlite-shm"
    journal = case_dir / "case.sqlite-journal"
    for sidecar in (wal, shm, journal):
        sidecar.write_bytes(b"stale-sidecar")

    archive = tmp_path / "incoming.zip"
    _zip_files(
        archive,
        {
            "data/cases/case_existing/case.sqlite": new_db,
            "data/cases/case_existing/evidence.json": b"new-evidence",
        },
    )

    real_replace = os.replace
    calls = {"count": 0}

    def flaky_replace(source: Any, destination: Any) -> None:
        calls["count"] += 1
        if calls["count"] == 2:
            raise OSError("simulated mid-restore failure")
        real_replace(source, destination)

    monkeypatch.setattr(os, "replace", flaky_replace)
    with pytest.raises(OSError, match="simulated"):
        restore_backup(archive, target, overwrite=True)
    assert first.read_bytes() == old_db
    assert second.read_text(encoding="utf-8") == "old-evidence"
    assert wal.read_bytes() == b"stale-sidecar"
    assert shm.read_bytes() == b"stale-sidecar"
    assert journal.read_bytes() == b"stale-sidecar"
    assert not list(target.glob(".restore-staging-*"))

    # On a successful overwrite, stale sidecars are removed and the DB works.
    monkeypatch.setattr(os, "replace", real_replace)
    restored = restore_backup(archive, target, overwrite=True)
    assert restored["restored_files"] == 2
    assert first.read_bytes() == new_db
    assert second.read_bytes() == b"new-evidence"
    for sidecar in (wal, shm, journal):
        assert not sidecar.exists()


def test_restore_over_existing_sqlite_removes_stale_sidecars_and_db_usable(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "source"
    service = ScoutService(
        data_dir=source_dir,
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="WAL restore case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
    finally:
        service.close()
    archive = tmp_path / "backup.zip"
    create_backup(source_dir, archive)

    target = tmp_path / "target"
    case_dir = target / "cases" / case.id
    case_dir.mkdir(parents=True)
    (case_dir / "case.sqlite").write_bytes(b"stale-target-db")
    (case_dir / "case.sqlite-wal").write_bytes(b"stale-wal-must-be-removed")
    (case_dir / "case.sqlite-shm").write_bytes(b"stale-shm-must-be-removed")
    (case_dir / "case.sqlite-journal").write_bytes(b"stale-journal-must-be-removed")

    restore_backup(archive, target, overwrite=True)
    assert not (case_dir / "case.sqlite-wal").exists()
    assert not (case_dir / "case.sqlite-shm").exists()
    assert not (case_dir / "case.sqlite-journal").exists()
    verified = verify_data_dir(target)
    assert verified["ok"] is True
    assert verified["cases"][0]["case_id"] == case.id


def test_backup_refuses_literal_mcp_secrets_and_hashes_team_tokens(tmp_path: Path) -> None:
    from scout.team import Role

    source = tmp_path / "source"
    service = ScoutService(
        data_dir=source,
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        _member, member_token = service.team.add_member("Backup Viewer", Role.VIEWER)
        service.create_case(
            title="Backup secret case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
    finally:
        service.close()

    archive = tmp_path / "safe.zip"
    report = create_backup(source, archive)
    assert report["files"] > 0
    import json
    import zipfile

    with zipfile.ZipFile(archive) as zf:
        all_bytes = b"".join(zf.read(name) for name in zf.namelist())
        assert member_token.encode() not in all_bytes
        team_payload = json.loads(zf.read("data/team.json"))
        hashes = [item.get("token_sha256") for item in team_payload["members"]]
        assert any(hashes)
        assert all(len(value) == 64 for value in hashes)

    unsafe = json.dumps(
        [
            {
                "id": "bad",
                "command": "python3",
                "args": ["--api-key=sk-live-1234567890abcdef"],
                "env": {},
            }
        ]
    )
    (source / "mcp_servers.json").write_text(unsafe, encoding="utf-8")
    bad_archive = tmp_path / "unsafe.zip"
    with pytest.raises(ValueError, match=r"mcp_servers\.json"):
        create_backup(source, bad_archive)
    assert not bad_archive.exists()


def test_restore_validation_failure_does_not_create_missing_target(tmp_path: Path) -> None:
    archive = tmp_path / "bad.zip"
    _zip_files(archive, {"data/mcp_servers.json": b'{"unexpected": true}'})
    target = tmp_path / "missing-target"
    import scout.security.data_lock as data_lock_module

    anchor = data_lock_module._precreation_anchor(target)
    prelock_path = anchor / data_lock_module._prelock_name(target, anchor)
    with pytest.raises(ValueError, match=r"mcp_servers\.json"):
        restore_backup(archive, target)
    assert not target.exists()
    assert not prelock_path.exists()


def test_restore_handoff_failure_does_not_commit_missing_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scout.security.data_lock as data_lock_module

    archive = tmp_path / "valid.zip"
    _zip_files(archive, {"data/mcp_servers.json": b"[]"})
    target = tmp_path / "nested" / "missing-target"
    anchor = data_lock_module._precreation_anchor(target)
    prelock_path = anchor / data_lock_module._prelock_name(target, anchor)

    def failing_handoff(_self: Any) -> Any:
        raise RuntimeError("simulated handoff failure")

    monkeypatch.setattr(data_lock_module.DataDirLock, "handoff", failing_handoff)
    with pytest.raises(RuntimeError, match=r"simulated handoff failure"):
        restore_backup(archive, target)
    assert not target.exists()
    assert not prelock_path.exists()


def test_restore_commit_failure_removes_created_missing_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scout.security.data_lock as data_lock_module

    archive = tmp_path / "valid.zip"
    _zip_files(archive, {"data/mcp_servers.json": b"[]"})
    target = tmp_path / "nested" / "missing-target"
    anchor = data_lock_module._precreation_anchor(target)
    prelock_path = anchor / data_lock_module._prelock_name(target, anchor)

    def failing_replace(_source: Any, _destination: Any) -> None:
        raise OSError("simulated commit failure")

    monkeypatch.setattr(os, "replace", failing_replace)
    with pytest.raises(OSError, match=r"simulated commit failure"):
        restore_backup(archive, target)
    assert not target.exists()
    assert not (target / ".scout-lock").exists()
    assert not prelock_path.exists()


def test_restore_accepts_valid_settings_benchmark_and_config_formats(tmp_path: Path) -> None:
    import json

    archive = tmp_path / "configs.zip"
    settings_payload = {
        "version": "1",
        "retention_policy": "local-case",
        "retention_ttl_days": 30,
        "auto_prune_expired": False,
        "auto_prune_interval_seconds": 3600.0,
        "redaction_presets": ["secret"],
        "redaction_rules": ["api_key"],
        "local_first": True,
        "telemetry": False,
    }
    benchmark_payload = {
        "generated_at": "2026-01-01T00:00:00Z",
        "benchmark": "osint_playbooks_starter",
        "version": "0.2.0",
        "task_source": "built-in",
        "task_file": None,
        "methodology": "test",
        "metrics": {"task_pass_rate": 1.0},
        "policy_checks": [{"id": "p", "passed": True}],
        "injection_checks": [],
        "adversarial_checks": [],
        "tasks": [{"id": "demo_basic", "passed": True, "extra_field": "ok"}],
    }
    _zip_files(
        archive,
        {
            "data/settings.json": json.dumps(settings_payload).encode(),
            "data/benchmark_results.json": json.dumps(benchmark_payload).encode(),
        },
    )
    target = tmp_path / "target"
    report = restore_backup(archive, target)
    assert report["restored_files"] == 2
    assert report["config_files"] == ["benchmark_results.json", "settings.json"]
    assert json.loads((target / "settings.json").read_text(encoding="utf-8")) == settings_payload


def test_backup_refuses_placeholder_secret_defaults_and_keeps_safe_defaults(
    tmp_path: Path,
) -> None:
    import json
    import zipfile

    source = tmp_path / "source"
    source.mkdir()
    unsafe = [
        {
            "id": "bad",
            "command": "python3",
            "env": {"SEARCH_API_KEY": "${SEARCH_API_KEY:-literal-secret}"},
        }
    ]
    (source / "mcp_servers.json").write_text(json.dumps(unsafe), encoding="utf-8")
    archive = tmp_path / "unsafe-placeholder.zip"
    with pytest.raises(ValueError, match=r"mcp_servers|literal secret"):
        create_backup(source, archive)
    assert not archive.exists()

    safe = [
        {
            "id": "safe",
            "command": "${SCOUT_MCP_PYTHON:-python3}",
            "args": ["--host=${HOST:-127.0.0.1}", "--api-key=${OTHER_TOKEN:-}"],
            "env": {
                "SEARCH_API_KEY": "${SEARCH_API_KEY:-}",
                "HOST": "${HOST:-127.0.0.1}",
            },
        }
    ]
    (source / "mcp_servers.json").write_text(json.dumps(safe), encoding="utf-8")
    safe_archive = tmp_path / "safe-placeholder.zip"
    create_backup(source, safe_archive)
    with zipfile.ZipFile(safe_archive) as zf:
        payload = json.loads(zf.read("data/mcp_servers.json"))
    assert payload[0]["command"] == "${SCOUT_MCP_PYTHON:-python3}"
    assert payload[0]["env"] == {
        "SEARCH_API_KEY": "${SEARCH_API_KEY:-}",
        "HOST": "${HOST:-127.0.0.1}",
    }
    assert payload[0]["args"] == ["--host=${HOST:-127.0.0.1}", "--api-key=${OTHER_TOKEN:-}"]


def test_backup_archive_is_atomic_private_and_cleans_temp_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stat
    import zipfile

    source = tmp_path / "source"
    case_dir = source / "cases" / "case_demo"
    case_dir.mkdir(parents=True)
    (case_dir / "evidence.txt").write_text("payload", encoding="utf-8")

    previous_umask = os.umask(0)
    try:
        archive = tmp_path / "private" / "backup.zip"
        report = create_backup(source, archive)
    finally:
        os.umask(previous_umask)
    assert report["files"] == 1
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    assert not list(archive.parent.glob(".*.tmp"))

    original_write = zipfile.ZipFile.write

    def failing_write(self: Any, *args: Any, **kwargs: Any) -> None:
        raise OSError("simulated archive write failure")

    monkeypatch.setattr(zipfile.ZipFile, "write", failing_write)
    existing = tmp_path / "existing" / "backup.zip"
    existing.parent.mkdir(parents=True)
    existing.write_bytes(b"existing-bytes")
    with pytest.raises(OSError, match="simulated archive write failure"):
        create_backup(source, existing)
    assert existing.read_bytes() == b"existing-bytes"
    assert not list(existing.parent.glob(".*.tmp"))

    missing = tmp_path / "missing" / "backup.zip"
    with pytest.raises(OSError, match="simulated archive write failure"):
        create_backup(source, missing)
    assert not missing.exists()
    assert not list(missing.parent.glob(".*.tmp"))

    monkeypatch.setattr(zipfile.ZipFile, "write", original_write)
