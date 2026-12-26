"""Optional at-rest encryption helpers for local Scout case stores.

Scope
-----
When a passphrase is configured (explicitly or through ``SCOUT_DB_PASSPHRASE``),
each case SQLite database is opened through SQLCipher and encrypted with
AES-256 using a key derived from that passphrase. The schema, append-only event
chain, projections, and bundle export/import all continue to work unchanged.

Evidence blobs under ``blobs/sha256/`` are **not** encrypted by this module: the
project has no approved symmetric-encryption library other than SQLCipher, and
SQLCipher is only suitable for SQLite pages. Blobs remain plaintext on disk,
protected by the private case directory (0700) and 0600 file permissions. They
are still content-addressed and integrity checked by sha256. Because blobs stay
plaintext, exported bundles remain portable plaintext files as well.

This is why the CLI reports database encryption specifically rather than
claiming full-disk or full-store encryption.
"""

from __future__ import annotations

import importlib
import os
import sqlite3
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..security.data_lock import DataDirectoryLockedError, data_dir_lock

PASSPHRASE_ENV = "SCOUT_DB_PASSPHRASE"
_STORE_INVALIDATOR: Callable[[Path], None] | None = None
_SQLITE_HEADER = b"SQLite format 3\x00"
_ENCRYPTION_NOTE = (
    "Case databases are encrypted at rest with SQLCipher using SCOUT_DB_PASSPHRASE. "
    "Evidence blobs are not encrypted and remain plaintext under private case "
    "directory permissions (0600 files)."
)
_DECRYPTION_NOTE = (
    "Case databases were decrypted to plaintext SQLite. Evidence blobs are "
    "unchanged plaintext files under private case directory permissions (0600 files)."
)


def register_store_invalidator(callback: Callable[[Path], None] | None) -> None:
    """Register a callback run before in-place database migrations mutate files.

    The case store uses this to close cached connections/map projections before
    ``encrypt_data_dir``/``decrypt_data_dir`` replace database files in place.
    """

    global _STORE_INVALIDATOR
    _STORE_INVALIDATOR = callback


def _invalidate_stores(data_dir: Path) -> None:
    if _STORE_INVALIDATOR is not None:
        _STORE_INVALIDATOR(data_dir)


def resolve_passphrase(passphrase: str | None = None) -> str | None:
    """Resolve an explicit passphrase or ``SCOUT_DB_PASSPHRASE``.

    Empty or whitespace-only values disable encryption and return ``None``.
    Leading/trailing whitespace is stripped so passphrase files and shell
    exports with a trailing newline do not silently alter the key.
    """

    candidate = passphrase if passphrase is not None else os.environ.get(PASSPHRASE_ENV)
    if candidate is None:
        return None
    stripped = candidate.strip()
    if not stripped:
        return None
    return stripped


def _sqlcipher3() -> Any:
    """Import sqlcipher3 lazily so plaintext stores do not require it."""

    return importlib.import_module("sqlcipher3")


def _sql_string(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _key_literal(passphrase: str) -> str:
    """Return a standard SQLCipher passphrase binding expression.

    SQLCipher derives the encryption key from the passphrase with its standard
    PBKDF2-HMAC-SHA512 KDF and stores the KDF parameters in the database header.
    Escaping through :func:`_sql_string` makes quotes, spaces, and Unicode safe.
    """

    return _sql_string(passphrase)


def _legacy_key_literal(passphrase: str) -> str:
    """Return the pre-KDF raw-key literal emitted by older Scout releases.

    This ``"x'<hex>'"`` form bypassed SQLCipher's KDF and is kept solely to
    open and transparently migrate legacy databases.
    """

    return "\"x'" + passphrase.encode("utf-8").hex() + "'\""


def _open_error(db_path: Path, *, encrypted: bool, exc: BaseException) -> str:
    if encrypted:
        return (
            f"cannot open encrypted case database {db_path}: wrong passphrase or "
            f"the file is not a valid SQLCipher database ({exc})"
        )
    return (
        f"cannot open case database {db_path}: the file may be encrypted "
        f"(set {PASSPHRASE_ENV} with the correct passphrase) or is corrupt/not a "
        f"database ({exc})"
    )


def _connect_standard_key(
    db_path: Path,
    passphrase: str,
    *,
    check_same_thread: bool = True,
) -> Any:
    """Open and authenticate an encrypted database with the standard KDF key."""

    sqlcipher3 = _sqlcipher3()
    conn: Any = sqlcipher3.connect(
        str(db_path),
        timeout=10,
        check_same_thread=check_same_thread,
    )
    try:
        conn.execute(f"PRAGMA key = {_key_literal(passphrase)}")
        conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
    except BaseException:
        conn.close()
        raise
    return conn


def open_database(
    db_path: Path,
    passphrase: str | None,
    *,
    check_same_thread: bool = True,
    allow_legacy_migration: bool = True,
    configure: bool = True,
) -> Any:
    """Open a case database, encrypted when ``passphrase`` is set.

    The key check (``SELECT`` from ``sqlite_master``) runs immediately after
    ``PRAGMA key`` so a wrong passphrase fails with a clear error instead of
    appearing as an empty database. Plaintext databases keep using the standard
    library ``sqlite3`` driver. Legacy raw-key databases are verified with the
    legacy key, transparently migrated to the standard passphrase KDF under the
    data-directory lock (closing cached stores first), and then opened normally.

    ``allow_legacy_migration=False`` and ``configure=False`` are used by
    read-only verification paths so preflight inspection never migrates keys or
    changes journal-mode/schema state.
    """

    if passphrase is None:
        conn: Any = None
        try:
            conn = sqlite3.connect(
                db_path,
                timeout=10,
                check_same_thread=check_same_thread,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
        except sqlite3.DatabaseError as exc:
            if conn is not None:
                conn.close()
            raise RuntimeError(_open_error(db_path, encrypted=False, exc=exc)) from exc
    else:
        sqlcipher3 = _sqlcipher3()
        try:
            conn = _connect_standard_key(
                db_path,
                passphrase,
                check_same_thread=check_same_thread,
            )
        except Exception as exc:
            if not (db_path.exists() and is_case_encrypted(db_path)):
                raise RuntimeError(_open_error(db_path, encrypted=True, exc=exc)) from exc
            if not allow_legacy_migration:
                raise RuntimeError(_open_error(db_path, encrypted=True, exc=exc)) from exc
            try:
                _migrate_legacy_key(db_path, passphrase)
                conn = _connect_standard_key(
                    db_path,
                    passphrase,
                    check_same_thread=check_same_thread,
                )
            except DataDirectoryLockedError:
                raise
            except Exception as legacy_exc:
                raise RuntimeError(_open_error(db_path, encrypted=True, exc=exc)) from legacy_exc
        conn.row_factory = sqlcipher3.Row
    if configure:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
        except Exception:
            conn.close()
            raise
    return conn


def is_case_encrypted(db_path: Path) -> bool:
    """Return True when ``db_path`` looks like a non-plaintext SQLCipher file."""

    candidate = Path(db_path)
    try:
        with candidate.open("rb") as handle:
            header = handle.read(len(_SQLITE_HEADER))
    except OSError:
        return False
    if not header:
        return False
    return header != _SQLITE_HEADER


def _check_plain_db(db_path: Path, *, checkpoint: bool = False) -> None:
    try:
        conn = sqlite3.connect(db_path, timeout=10)
    except sqlite3.DatabaseError as exc:
        raise RuntimeError(f"cannot read plaintext case database {db_path}: {exc}") from exc
    try:
        if checkpoint:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        row = conn.execute("PRAGMA integrity_check").fetchone()
    except sqlite3.DatabaseError as exc:
        raise RuntimeError(f"cannot read plaintext case database {db_path}: {exc}") from exc
    finally:
        conn.close()
    if row is None or str(row[0]).lower() != "ok":
        raise RuntimeError(f"plaintext case database failed integrity check: {db_path}")


def _check_standard_encrypted_db(
    db_path: Path, passphrase: str, *, checkpoint: bool = False
) -> Any:
    conn: Any = None
    try:
        conn = _connect_standard_key(db_path, passphrase)
        if checkpoint:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        row = conn.execute("PRAGMA integrity_check").fetchone()
    except Exception as exc:
        raise RuntimeError(_open_error(db_path, encrypted=True, exc=exc)) from exc
    finally:
        if conn is not None:
            conn.close()
    if row is None or str(row[0]).lower() != "ok":
        raise RuntimeError(f"encrypted case database failed integrity check: {db_path}")
    return row


def _data_root_for_db(db_path: Path) -> Path:
    """Return the owning Scout data root for a case database path."""

    resolved = Path(db_path).expanduser().resolve()
    parent = resolved.parent
    if parent.parent.name == "cases":
        return parent.parent.parent
    return parent


def _fsync_path(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _fsync_parent(path: Path) -> None:
    try:
        fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _migrate_legacy_key(db_path: Path, passphrase: str) -> None:
    """Verify a legacy raw-key database and atomically rewrite it with the KDF.

    The legacy key must decrypt the database and pass an integrity check before
    any temporary file is written, and the migrated database is verified with
    the standard passphrase key before replacing the original. The whole
    replacement runs under the data-directory lock and closes cached stores
    before the original file is replaced.
    """

    data_root = _data_root_for_db(db_path)
    with data_dir_lock(data_root):
        sqlcipher3 = _sqlcipher3()
        conn: Any = None
        tmp_path: Path | None = None
        try:
            conn = sqlcipher3.connect(str(db_path), timeout=10)
            conn.execute(f"PRAGMA key = {_legacy_key_literal(passphrase)}")
            conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
            row = conn.execute("PRAGMA integrity_check").fetchone()
            if row is None or str(row[0]).lower() != "ok":
                raise RuntimeError(
                    f"legacy encrypted case database failed integrity check: {db_path}"
                )
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            tmp_path = _temp_db_path(db_path.parent, db_path.name)
            conn.execute(
                f"ATTACH DATABASE {_sql_string(str(tmp_path))} AS migrated "
                f"KEY {_key_literal(passphrase)}"
            )
            conn.execute("SELECT sqlcipher_export('migrated')").fetchone()
            conn.execute("DETACH DATABASE migrated")
            conn.close()
            conn = None
            if not is_case_encrypted(tmp_path):
                raise RuntimeError(f"migrated database is unexpectedly plaintext: {tmp_path}")
            _check_standard_encrypted_db(tmp_path, passphrase)
            _fsync_path(tmp_path)
            _invalidate_stores(data_root)
            _replace_db(tmp_path, db_path)
            tmp_path = None
        finally:
            if conn is not None:
                conn.close()
            if tmp_path is not None:
                _remove_db_files(tmp_path)


def _check_encrypted_db(db_path: Path, passphrase: str, *, checkpoint: bool = False) -> Any:
    try:
        return _check_standard_encrypted_db(db_path, passphrase, checkpoint=checkpoint)
    except RuntimeError as standard_exc:
        if not is_case_encrypted(db_path):
            raise
        try:
            _migrate_legacy_key(db_path, passphrase)
        except DataDirectoryLockedError:
            raise
        except Exception:
            raise standard_exc from None
        return _check_standard_encrypted_db(db_path, passphrase, checkpoint=checkpoint)


def _verify_plaintext_file(db_path: Path) -> None:
    if is_case_encrypted(db_path):
        raise RuntimeError(f"decrypted database is unexpectedly still encrypted: {db_path}")
    _check_plain_db(db_path)


def _verify_encrypted_file(db_path: Path, passphrase: str) -> None:
    if not is_case_encrypted(db_path):
        raise RuntimeError(f"encrypted database is unexpectedly plaintext: {db_path}")
    _check_encrypted_db(db_path, passphrase)


def _temp_db_path(directory: Path, stem: str) -> Path:
    fd, name = tempfile.mkstemp(dir=directory, prefix=f".{stem}.", suffix=".tmp")
    os.close(fd)
    try:
        os.chmod(name, 0o600)
    except OSError:
        pass
    return Path(name)


def _remove_db_files(path: Path) -> None:
    for candidate in (
        path,
        Path(f"{path}-wal"),
        Path(f"{path}-shm"),
        Path(f"{path}-journal"),
    ):
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass


def _replace_db(tmp_path: Path, target: Path) -> None:
    _fsync_path(tmp_path)
    os.replace(tmp_path, target)
    _fsync_parent(target)
    for suffix in ("-wal", "-shm", "-journal"):
        for candidate in (Path(f"{target}{suffix}"), Path(f"{tmp_path}{suffix}")):
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                pass
    try:
        target.chmod(0o600)
    except OSError:
        pass


def _encrypt_case_db(db_path: Path, passphrase: str) -> None:
    _check_plain_db(db_path, checkpoint=True)
    tmp_path = _temp_db_path(db_path.parent, db_path.name)
    try:
        sqlcipher3 = _sqlcipher3()
        conn: Any = sqlcipher3.connect(str(tmp_path), timeout=10)
        try:
            conn.execute(f"PRAGMA key = {_key_literal(passphrase)}")
            conn.execute(f"ATTACH DATABASE {_sql_string(str(db_path))} AS plaintext KEY ''")
            conn.execute("SELECT sqlcipher_export('main', 'plaintext')").fetchone()
            conn.execute("DETACH DATABASE plaintext")
        finally:
            conn.close()
        _verify_encrypted_file(tmp_path, passphrase)
        _replace_db(tmp_path, db_path)
    except BaseException:
        _remove_db_files(tmp_path)
        raise


def _decrypt_case_db(db_path: Path, passphrase: str) -> None:
    _check_encrypted_db(db_path, passphrase, checkpoint=True)
    tmp_path = _temp_db_path(db_path.parent, db_path.name)
    try:
        sqlcipher3 = _sqlcipher3()
        conn: Any = sqlcipher3.connect(str(tmp_path), timeout=10)
        try:
            conn.execute(
                f"ATTACH DATABASE {_sql_string(str(db_path))} AS encrypted "
                f"KEY {_key_literal(passphrase)}"
            )
            conn.execute("SELECT sqlcipher_export('main', 'encrypted')").fetchone()
            conn.execute("DETACH DATABASE encrypted")
        finally:
            conn.close()
        _verify_plaintext_file(tmp_path)
        _replace_db(tmp_path, db_path)
    except BaseException:
        _remove_db_files(tmp_path)
        raise


def _case_db_paths(data_dir: Path) -> list[Path]:
    cases_root = Path(data_dir).expanduser().resolve() / "cases"
    if not cases_root.exists():
        return []
    return sorted(
        path
        for path in cases_root.glob("*/case.sqlite")
        if path.is_file() and not path.is_symlink()
    )


def _summary(
    *, cases: int, encrypted: int, decrypted: int, skipped: int, note: str
) -> dict[str, Any]:
    return {
        "cases": cases,
        "encrypted": encrypted,
        "decrypted": decrypted,
        "blobs": 0,
        "skipped": skipped,
        "db_encryption": "sqlcipher",
        "blob_encryption": "none",
        "note": note,
    }


def encrypt_data_dir(data_dir: Path, passphrase: str | None = None) -> dict[str, Any]:
    """Encrypt every plaintext case database under ``data_dir`` in place.

    Already-encrypted databases are validated with the passphrase and skipped,
    making repeated encrypt runs idempotent. A wrong passphrase or corrupt
    database raises before any file is replaced. Evidence blobs are left as
    plaintext (see module docstring).
    """

    resolved = resolve_passphrase(passphrase)
    if resolved is None:
        raise ValueError(
            f"encryption passphrase is not set; export {PASSPHRASE_ENV} with a non-empty passphrase"
        )
    with data_dir_lock(data_dir):
        return _encrypt_data_dir_locked(data_dir, resolved)


def _encrypt_data_dir_locked(data_dir: Path, resolved: str) -> dict[str, Any]:
    db_paths = _case_db_paths(data_dir)
    # Preflight all already-encrypted databases so a wrong passphrase fails
    # before any case is mutated.
    encrypted_flags = [is_case_encrypted(path) for path in db_paths]
    for path, encrypted in zip(db_paths, encrypted_flags, strict=True):
        if encrypted:
            _check_encrypted_db(path, resolved)
        else:
            _check_plain_db(path)
    encrypted_count = 0
    skipped = 0
    if any(not flag for flag in encrypted_flags):
        _invalidate_stores(Path(data_dir))
    for path, already_encrypted in zip(db_paths, encrypted_flags, strict=True):
        if already_encrypted:
            skipped += 1
            continue
        _encrypt_case_db(path, resolved)
        encrypted_count += 1
    return _summary(
        cases=len(db_paths),
        encrypted=encrypted_count,
        decrypted=0,
        skipped=skipped,
        note=_ENCRYPTION_NOTE,
    )


def decrypt_data_dir(data_dir: Path, passphrase: str | None = None) -> dict[str, Any]:
    """Decrypt every encrypted case database under ``data_dir`` in place.

    Already-plaintext databases are validated and skipped, making repeated
    decrypt runs idempotent. Every encrypted database is opened with the
    passphrase before any file is replaced, so a wrong passphrase leaves all
    data untouched. Evidence blobs are unchanged plaintext files.
    """

    resolved = resolve_passphrase(passphrase)
    if resolved is None:
        raise ValueError(
            f"decryption passphrase is not set; export {PASSPHRASE_ENV} with the correct passphrase"
        )
    with data_dir_lock(data_dir):
        return _decrypt_data_dir_locked(data_dir, resolved)


def _decrypt_data_dir_locked(data_dir: Path, resolved: str) -> dict[str, Any]:
    db_paths = _case_db_paths(data_dir)
    encrypted_flags = [is_case_encrypted(path) for path in db_paths]
    for path, encrypted in zip(db_paths, encrypted_flags, strict=True):
        if encrypted:
            _check_encrypted_db(path, resolved)
        else:
            _check_plain_db(path)
    decrypted_count = 0
    skipped = 0
    if any(encrypted_flags):
        _invalidate_stores(Path(data_dir))
    for path, encrypted in zip(db_paths, encrypted_flags, strict=True):
        if not encrypted:
            skipped += 1
            continue
        _decrypt_case_db(path, resolved)
        decrypted_count += 1
    return _summary(
        cases=len(db_paths),
        encrypted=0,
        decrypted=decrypted_count,
        skipped=skipped,
        note=_DECRYPTION_NOTE,
    )
