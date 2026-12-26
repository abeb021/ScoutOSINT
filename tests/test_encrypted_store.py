from __future__ import annotations

import json
import os
import sqlite3
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
import sqlcipher3

from scout.backup import create_backup, restore_backup, verify_data_dir
from scout.cli import main as cli_main
from scout.domain.base import Actor
from scout.domain.case import CaseRecord
from scout.domain.events import EventType
from scout.domain.evidence import EvidenceRecord
from scout.domain.research_map import EvidenceNode
from scout.store.blob_store import BlobStore
from scout.store.case_store import (
    CaseStore,
    StoreManager,
    decrypt_data_dir,
    encrypt_data_dir,
    is_case_encrypted,
)
from scout.store.encryption import open_database

SQLITE_HEADER = b"SQLite format 3\x00"
SECRET_TITLE = "Encrypted secret title"
SECRET_PAYLOAD = "confidential-run-payload"
SECRET_BLOB = b"raw evidence secret bytes"


def _standard_key_literal(passphrase: str) -> str:
    return "'" + passphrase.replace("'", "''") + "'"


def _legacy_raw_key_literal(passphrase: str) -> str:
    return "\"x'" + passphrase.encode("utf-8").hex() + "'\""


def _direct_key_fails(db_path: Path, key_literal: str) -> None:
    conn = sqlcipher3.connect(str(db_path), timeout=10)
    try:
        conn.execute(f"PRAGMA key = {key_literal}")
        with pytest.raises(sqlcipher3.DatabaseError):
            conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
    finally:
        conn.close()


def _convert_db_to_legacy_raw_key(db_path: Path, passphrase: str) -> None:
    """Rewrite a plaintext database using the pre-KDF raw-key format."""

    plain = sqlite3.connect(db_path)
    try:
        plain.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        plain.close()
    tmp = db_path.with_name(f".{db_path.name}.legacy.tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        conn = sqlcipher3.connect(str(tmp), timeout=10)
        try:
            conn.execute(f"PRAGMA key = {_legacy_raw_key_literal(passphrase)}")
            escaped_path = _standard_key_literal(str(db_path))
            conn.execute(f"ATTACH DATABASE {escaped_path} AS plaintext KEY ''")
            conn.execute("SELECT sqlcipher_export('main', 'plaintext')").fetchone()
            conn.execute("DETACH DATABASE plaintext")
        finally:
            conn.close()
        tmp.chmod(0o600)
        os.replace(tmp, db_path)
    finally:
        for candidate in (
            tmp,
            Path(f"{tmp}-wal"),
            Path(f"{tmp}-shm"),
            Path(f"{tmp}-journal"),
        ):
            candidate.unlink(missing_ok=True)
    for suffix in ("-wal", "-shm", "-journal"):
        Path(f"{db_path}{suffix}").unlink(missing_ok=True)
    db_path.chmod(0o600)


def _case_db_path(data_dir: Path, case_id: str) -> Path:
    return data_dir / "cases" / case_id / "case.sqlite"


def _create_case(manager: StoreManager) -> CaseRecord:
    return manager.create_case(
        title=SECRET_TITLE,
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )


def _populate(manager: StoreManager) -> tuple[CaseRecord, CaseStore, bytes, str]:
    case = _create_case(manager)
    store = manager.get_store(case.id)
    digest, size, ref = store.blobs.put(SECRET_BLOB)
    record = EvidenceRecord(
        id="evi_encrypted",
        case_id=case.id,
        source_url="mcp://fixture/test",
        retrieved_at=datetime(2026, 12, 20, 12, 0, tzinfo=UTC),
        content_type="text/plain",
        sha256=digest,
        size_bytes=size,
        blob_ref=ref,
        tool_call_id="call_enc",
        parser_version="test@0.1.0",
    )
    node = EvidenceNode(
        id="evi_encrypted",
        evidence_id="evi_encrypted",
        case_id=case.id,
        created_by=Actor.AGENT,
        kind="evidence",
        summary="fixture evidence node",
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json")},
        run_id="run_1",
    )
    store.append_event(
        EventType.NODE_ADDED,
        Actor.AGENT,
        {"node": node.model_dump(mode="json")},
        run_id="run_1",
    )
    store.append_event(
        EventType.RUN_STARTED,
        Actor.SYSTEM,
        {"note": SECRET_PAYLOAD},
        run_id="run_1",
    )
    return case, store, SECRET_BLOB, ref


def _assert_secret_not_in_db(directory: Path) -> None:
    needles = [SECRET_TITLE.encode(), SECRET_PAYLOAD.encode(), SECRET_BLOB]
    for path in directory.glob("case.sqlite*"):
        if not path.is_file():
            continue
        raw = path.read_bytes()
        for needle in needles:
            assert needle not in raw, f"plaintext secret leaked into {path}"


def test_default_plaintext_store_remains_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    manager = StoreManager(tmp_path)
    case = _create_case(manager)
    store = manager.get_store(case.id)
    assert store.passphrase is None
    assert store.encrypted is False
    assert is_case_encrypted(store.db_path) is False
    assert store.db_path.read_bytes().startswith(SQLITE_HEADER)
    conn = sqlite3.connect(store.db_path)
    try:
        row = conn.execute("SELECT data_json FROM case_info").fetchone()
        assert row is not None and SECRET_TITLE in row[0]
    finally:
        conn.close()


def test_encrypted_case_round_trip_and_wrong_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    manager = StoreManager(tmp_path / "explicit", passphrase='p\'ass "word" ünïcode')
    case, store, raw, ref = _populate(manager)
    assert is_case_encrypted(store.db_path) is True
    assert not store.db_path.read_bytes().startswith(SQLITE_HEADER)
    _assert_secret_not_in_db(store.case_dir)
    # Blob remains plaintext by design; the database itself must not leak.
    db_bytes = store.db_path.read_bytes()
    assert SECRET_TITLE.encode() not in db_bytes
    assert SECRET_PAYLOAD.encode() not in db_bytes

    # Standard sqlite3 cannot open the encrypted database.
    with pytest.raises(sqlite3.DatabaseError, match="not a database"):
        sqlite3.connect(store.db_path).execute("SELECT name FROM sqlite_master").fetchall()

    reopened = StoreManager(tmp_path / "explicit", passphrase='p\'ass "word" ünïcode')
    restored_store = reopened.get_store(case.id)
    assert restored_store.passphrase == 'p\'ass "word" ünïcode'
    assert restored_store.verify_event_chain() is True
    assert restored_store.get_case() == case
    assert restored_store.get_map(case.id).nodes
    assert restored_store.get_evidence("evi_encrypted") is not None
    assert restored_store.blobs.get(ref) == raw
    assert reopened.list_cases() == [case]

    wrong = StoreManager(tmp_path / "explicit", passphrase="wrong-passphrase")
    with pytest.raises(RuntimeError) as excinfo:
        wrong.get_store(case.id)
    message = str(excinfo.value).lower()
    assert "passphrase" in message
    assert "encrypted" in message or "sqlcipher" in message
    with pytest.raises(RuntimeError):
        wrong.list_cases()


def test_env_passphrase_and_whitespace_disables_encryption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCOUT_DB_PASSPHRASE", "env-passphrase\n")
    manager = StoreManager(tmp_path / "env")
    case = _create_case(manager)
    store = manager.get_store(case.id)
    assert store.passphrase == "env-passphrase"
    assert is_case_encrypted(store.db_path) is True
    assert StoreManager(tmp_path / "env").get_store(case.id).get_case() == case

    monkeypatch.setenv("SCOUT_DB_PASSPHRASE", "   \t\n")
    plain_manager = StoreManager(tmp_path / "plain")
    plain_case = _create_case(plain_manager)
    plain_store = plain_manager.get_store(plain_case.id)
    assert plain_store.passphrase is None
    assert is_case_encrypted(plain_store.db_path) is False


def test_encrypt_decrypt_data_dir_round_trip_and_idempotency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    data_dir = tmp_path / "data"
    manager = StoreManager(data_dir)
    case, store, raw, ref = _populate(manager)
    original_events = len(store.list_events())
    original_map = store.get_map(case.id)
    assert is_case_encrypted(store.db_path) is False

    result = encrypt_data_dir(data_dir, "migrate-pass")
    assert result["cases"] == 1
    assert result["encrypted"] == 1
    assert result["decrypted"] == 0
    assert result["skipped"] == 0
    assert result["blobs"] == 0
    assert "blobs are not encrypted" in str(result["note"]).lower()
    assert is_case_encrypted(store.db_path) is True
    assert not store.db_path.read_bytes().startswith(SQLITE_HEADER)
    assert SECRET_TITLE.encode() not in store.db_path.read_bytes()
    assert store.db_path.stat().st_mode & 0o777 == 0o600
    assert not list(store.case_dir.glob(".case.sqlite.*.tmp"))

    again = encrypt_data_dir(data_dir, "migrate-pass")
    assert again["encrypted"] == 0
    assert again["skipped"] == 1

    encrypted_manager = StoreManager(data_dir, passphrase="migrate-pass")
    encrypted_store = encrypted_manager.get_store(case.id)
    assert encrypted_store.verify_event_chain() is True
    assert len(encrypted_store.list_events()) == original_events
    assert encrypted_store.get_map(case.id).model_dump(mode="json") == original_map.model_dump(
        mode="json"
    )
    assert encrypted_store.get_evidence("evi_encrypted") is not None
    assert encrypted_store.blobs.get(ref) == raw
    assert encrypted_manager.list_cases() == [case]

    # Bundle export stays a portable plaintext archive.
    bundle = encrypted_manager.export_case(case.id)
    bundle_path = tmp_path / "bundle.zip"
    bundle_path.write_bytes(bundle)
    with zipfile.ZipFile(bundle_path) as archive:
        names = set(archive.namelist())
        assert "case.json" in names
        assert "events.jsonl" in names
        blob_name = f"blobs/sha256/{ref.split('/')[1][:2]}/{ref.split('/')[1]}"
        assert blob_name in names
        assert archive.read(blob_name) == raw
        assert SECRET_TITLE in archive.read("case.json").decode("utf-8")

    decrypted = decrypt_data_dir(data_dir, "migrate-pass")
    assert decrypted["cases"] == 1
    assert decrypted["decrypted"] == 1
    assert decrypted["encrypted"] == 0
    assert decrypted["skipped"] == 0
    assert is_case_encrypted(store.db_path) is False
    assert store.db_path.read_bytes().startswith(SQLITE_HEADER)
    assert store.db_path.stat().st_mode & 0o777 == 0o600

    plain_manager = StoreManager(data_dir)
    plain_store = plain_manager.get_store(case.id)
    assert plain_store.verify_event_chain() is True
    assert len(plain_store.list_events()) == original_events
    assert plain_store.get_map(case.id).model_dump(mode="json") == original_map.model_dump(
        mode="json"
    )
    assert plain_store.get_evidence("evi_encrypted") is not None
    assert plain_store.blobs.get(ref) == raw

    again_decrypt = decrypt_data_dir(data_dir, "migrate-pass")
    assert again_decrypt["decrypted"] == 0
    assert again_decrypt["skipped"] == 1


def test_wrong_passphrase_migration_is_nondestructive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    data_dir = tmp_path / "data"
    manager = StoreManager(data_dir, passphrase="correct")
    case, store, _, _ = _populate(manager)
    before = store.db_path.read_bytes()

    with pytest.raises(RuntimeError):
        encrypt_data_dir(data_dir, "wrong")
    assert store.db_path.read_bytes() == before
    assert is_case_encrypted(store.db_path) is True
    assert not list(store.case_dir.glob(".case.sqlite.*.tmp"))

    with pytest.raises(RuntimeError):
        decrypt_data_dir(data_dir, "wrong")
    assert store.db_path.read_bytes() == before
    assert is_case_encrypted(store.db_path) is True
    assert not list(store.case_dir.glob(".case.sqlite.*.tmp"))

    # Valid decrypt still works after failed attempts.
    result = decrypt_data_dir(data_dir, "correct")
    assert result["decrypted"] == 1
    assert is_case_encrypted(store.db_path) is False
    assert StoreManager(data_dir).get_store(case.id).verify_event_chain() is True


def test_encrypt_and_decrypt_empty_data_dir(tmp_path: Path) -> None:
    data_dir = tmp_path / "empty"
    data_dir.mkdir()
    encrypted = encrypt_data_dir(data_dir, "pass")
    assert encrypted["cases"] == 0
    assert encrypted["encrypted"] == 0
    assert encrypted["skipped"] == 0
    decrypted = decrypt_data_dir(data_dir, "pass")
    assert decrypted["cases"] == 0
    assert decrypted["decrypted"] == 0


def test_encrypted_import_encrypts_at_rest_and_export_portable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    source = StoreManager(tmp_path / "source")
    case = _create_case(source)
    bundle = source.export_case(case.id)

    target = StoreManager(tmp_path / "target", passphrase="target-pass")
    imported = target.import_case(bundle)
    imported_store = target.get_store(imported.id)
    assert is_case_encrypted(imported_store.db_path) is True
    assert SECRET_TITLE.encode() not in imported_store.db_path.read_bytes()
    assert imported_store.verify_event_chain() is True

    reexported = target.export_case(case.id)
    check = StoreManager(tmp_path / "portable")
    check.import_case(reexported)
    assert check.get_store(case.id).get_case() == case


def test_backup_restore_and_verify_encrypted_data_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCOUT_DB_PASSPHRASE", "backup-pass")
    source_dir = tmp_path / "source"
    manager = StoreManager(source_dir)
    case, store, raw, ref = _populate(manager)
    assert is_case_encrypted(store.db_path) is True

    archive = tmp_path / "backup.zip"
    report = create_backup(source_dir, archive)
    assert case.id in report["case_ids"]
    with zipfile.ZipFile(archive) as archive_zip:
        db_member = f"data/cases/{case.id}/case.sqlite"
        assert db_member in archive_zip.namelist()
        assert not archive_zip.read(db_member).startswith(SQLITE_HEADER)

    target_dir = tmp_path / "target"
    restored = restore_backup(archive, target_dir)
    assert restored["restored_files"] == report["files"]
    assert case.id in restored["case_ids"]

    # Verification resolves SCOUT_DB_PASSPHRASE from the environment.
    verified = verify_data_dir(target_dir)
    assert verified["ok"] is True
    assert verified["case_count"] == 1
    assert verified["cases"][0]["chain_valid"] is True
    restored_store = StoreManager(target_dir).get_store(case.id)
    assert restored_store.blobs.get(ref) == raw
    assert restored_store.verify_event_chain() is True

    monkeypatch.setenv("SCOUT_DB_PASSPHRASE", "wrong-backup-pass")
    broken = verify_data_dir(target_dir)
    assert broken["ok"] is False
    assert broken["errors"]
    assert any("passphrase" in error.lower() for error in broken["errors"])

    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    missing = verify_data_dir(target_dir)
    assert missing["ok"] is False
    assert any("passphrase" in error.lower() for error in missing["errors"])


def test_cli_encrypt_decrypt_and_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    data_dir = tmp_path / "data"
    manager = StoreManager(data_dir)
    case, store, _, ref = _populate(manager)
    assert is_case_encrypted(store.db_path) is False

    # Missing env produces a clear error for both commands.
    rc = cli_main(["encrypt", "--data-dir", str(data_dir)])
    assert rc == 1
    captured = capsys.readouterr()
    assert "SCOUT_DB_PASSPHRASE" in captured.err
    assert is_case_encrypted(store.db_path) is False

    monkeypatch.setenv("SCOUT_DB_PASSPHRASE", "cli-pass")
    # Encrypt requires --yes and leaves plaintext data untouched without it.
    rc = cli_main(["encrypt", "--data-dir", str(data_dir)])
    assert rc == 2
    captured = capsys.readouterr()
    assert "--yes" in captured.err
    assert is_case_encrypted(store.db_path) is False

    rc = cli_main(["encrypt", "--data-dir", str(data_dir), "--yes"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["cases"] == 1
    assert payload["encrypted"] == 1
    assert "sqlcipher" in json.dumps(payload).lower() or "encrypted" in json.dumps(payload).lower()
    assert is_case_encrypted(store.db_path) is True

    # Idempotent encrypt skip.
    rc = cli_main(["encrypt", "--data-dir", str(data_dir), "--yes"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["encrypted"] == 0
    assert payload["skipped"] == 1

    # Decrypt without env fails clearly while leaving encrypted data untouched.
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    rc = cli_main(["decrypt", "--data-dir", str(data_dir), "--yes"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "SCOUT_DB_PASSPHRASE" in captured.err
    assert is_case_encrypted(store.db_path) is True

    monkeypatch.setenv("SCOUT_DB_PASSPHRASE", "cli-pass")
    # Decrypt requires --yes and leaves encrypted data untouched without it.
    rc = cli_main(["decrypt", "--data-dir", str(data_dir)])
    assert rc == 2
    captured = capsys.readouterr()
    assert "--yes" in captured.err
    assert is_case_encrypted(store.db_path) is True

    rc = cli_main(["decrypt", "--data-dir", str(data_dir), "--yes"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["decrypted"] == 1
    assert is_case_encrypted(store.db_path) is False
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    assert StoreManager(data_dir).get_store(case.id).blobs.get(ref) == SECRET_BLOB


def test_blob_store_accepts_passphrase_but_is_plaintext_scope(tmp_path: Path) -> None:
    store = BlobStore(tmp_path, passphrase="pass")
    assert store.passphrase == "pass"
    assert "plaintext" in store.encryption_scope
    _, _, ref = store.put(b"hello evidence")
    assert store.get(ref) == b"hello evidence"
    raw_path = store.path(ref)
    assert raw_path.stat().st_mode & 0o777 == 0o600
    assert raw_path.read_bytes() == b"hello evidence"


def test_new_encrypted_db_uses_standard_sqlcipher_passphrase_kdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    passphrase = "correct-pass"
    data_dir = tmp_path / "standard"
    manager = StoreManager(data_dir, passphrase=passphrase)
    case = _create_case(manager)
    db_path = _case_db_path(data_dir, case.id)
    assert is_case_encrypted(db_path) is True

    conn = sqlcipher3.connect(str(db_path), timeout=10)
    try:
        conn.execute("PRAGMA key = 'correct-pass'")
        names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master").fetchall()}
        assert "case_info" in names
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()

    _direct_key_fails(db_path, _standard_key_literal("wrong-pass"))
    _direct_key_fails(db_path, _legacy_raw_key_literal(passphrase))


def test_legacy_raw_key_database_opens_and_migrates_to_standard_kdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    passphrase = "legacy-ü-pass"
    data_dir = tmp_path / "legacy"
    manager = StoreManager(data_dir)
    case = _create_case(manager)
    db_path = _case_db_path(data_dir, case.id)
    _convert_db_to_legacy_raw_key(db_path, passphrase)

    # The legacy database is readable with the old raw-key literal only.
    conn = sqlcipher3.connect(str(db_path), timeout=10)
    try:
        conn.execute(f"PRAGMA key = {_legacy_raw_key_literal(passphrase)}")
        assert conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone() is not None
    finally:
        conn.close()

    # Wrong passphrase must reject before any migration or mutation.
    before = db_path.read_bytes()
    with pytest.raises(RuntimeError):
        open_database(db_path, "wrong-legacy-pass")
    assert db_path.read_bytes() == before
    conn = sqlcipher3.connect(str(db_path), timeout=10)
    try:
        conn.execute(f"PRAGMA key = {_legacy_raw_key_literal(passphrase)}")
        assert conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone() is not None
    finally:
        conn.close()

    # Opening with the correct passphrase transparently migrates in place.
    migrated = open_database(db_path, passphrase)
    try:
        row = migrated.execute(
            "SELECT data_json FROM case_info WHERE id = ?", (case.id,)
        ).fetchone()
        assert row is not None and SECRET_TITLE in row[0]
    finally:
        migrated.close()

    assert db_path.stat().st_mode & 0o777 == 0o600
    assert not list(db_path.parent.glob(".case.sqlite.*.tmp"))
    assert not list(db_path.parent.glob("*.legacy.tmp*"))

    conn = sqlcipher3.connect(str(db_path), timeout=10)
    try:
        conn.execute(f"PRAGMA key = {_standard_key_literal(passphrase)}")
        names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master").fetchall()}
        assert "case_info" in names
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()
    _direct_key_fails(db_path, _legacy_raw_key_literal(passphrase))
    _direct_key_fails(db_path, _standard_key_literal("wrong-pass"))

    reopened = StoreManager(data_dir, passphrase=passphrase).get_store(case.id)
    assert reopened.verify_event_chain() is True
    assert reopened.get_case() == case


def test_encrypt_data_dir_preflight_migrates_legacy_raw_key_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    passphrase = "preflight-pass"
    data_dir = tmp_path / "preflight"
    manager = StoreManager(data_dir)
    case = _create_case(manager)
    db_path = _case_db_path(data_dir, case.id)
    _convert_db_to_legacy_raw_key(db_path, passphrase)

    result = encrypt_data_dir(data_dir, passphrase)
    assert result["cases"] == 1
    assert result["encrypted"] == 0
    assert result["skipped"] == 1
    assert is_case_encrypted(db_path) is True

    conn = sqlcipher3.connect(str(db_path), timeout=10)
    try:
        conn.execute(f"PRAGMA key = {_standard_key_literal(passphrase)}")
        assert conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone() is not None
    finally:
        conn.close()
    _direct_key_fails(db_path, _legacy_raw_key_literal(passphrase))


def test_odd_length_non_ascii_passphrase_round_trips_with_standard_kdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    passphrase = "päss-密码-🔑-'"
    assert len(passphrase) % 2 == 1
    assert len(passphrase.encode("utf-8")) % 2 == 1
    data_dir = tmp_path / "unicode"
    manager = StoreManager(data_dir)
    case = _create_case(manager)
    db_path = _case_db_path(data_dir, case.id)

    result = encrypt_data_dir(data_dir, passphrase)
    assert result["encrypted"] == 1

    conn = sqlcipher3.connect(str(db_path), timeout=10)
    try:
        conn.execute(f"PRAGMA key = {_standard_key_literal(passphrase)}")
        row = conn.execute("SELECT data_json FROM case_info WHERE id = ?", (case.id,)).fetchone()
        assert row is not None and SECRET_TITLE in row[0]
    finally:
        conn.close()

    reopened = open_database(db_path, passphrase)
    try:
        row = reopened.execute(
            "SELECT data_json FROM case_info WHERE id = ?", (case.id,)
        ).fetchone()
        assert row is not None and SECRET_TITLE in row[0]
    finally:
        reopened.close()
    with pytest.raises(RuntimeError):
        open_database(db_path, "wrong-" + passphrase)
