"""Local backup/restore archives and integrity verification helpers.

Backups intentionally exclude local secrets and generated artifacts such as
``api_token``, ``provider_secrets.json``, and logs. ``team.json`` is included but
contains only SHA-256 token hashes (never bearer tokens), and ``mcp_servers.json``
is validated and canonicalized so literal MCP secrets are refused rather than
archived. Restores validate the entire archive and all JSON config files before
mutating the target data directory, then stage files and swap them in
transactionally with rollback on failure.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import shutil
import sqlite3
import stat
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ConfigDict, Field, ValidationError

from .domain.base import NonEmptyStr, ScoutModel, UtcDatetime, utc_now
from .mcp_config import validate_config_for_api, validate_unique_server_ids
from .security.data_lock import DataDirLock, data_dir_lock
from .security.files import secure_write_binary
from .store.case_store import StoreManager
from .store.encryption import is_case_encrypted, open_database, resolve_passphrase
from .store.models import WatchlistChangeRecord, WatchlistRecord, WatchlistRunRecord
from .team import TeamMember
from .tools.gateway import MCPServerConfig

_ALLOWED_TOP_CONFIGS = {
    "mcp_servers.json",
    "team.json",
    "benchmark_results.json",
    "settings.json",
    "watchlists.json",
}
_ARCHIVE_PREFIX = "data/"
MAX_BACKUP_ENTRIES = 50_000
MAX_BACKUP_MEMBER_BYTES = 128_000_000
MAX_BACKUP_UNCOMPRESSED_BYTES = 512_000_000
_SAFE_CASE_ID = re.compile(r"^[A-Za-z0-9_-]+$")
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_SQLITE_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
_SQLITE_HEADER = b"SQLite format 3\x00"


def _is_sqlite_sidecar(name: str) -> bool:
    return name.endswith(_SQLITE_SIDECAR_SUFFIXES)


class _TeamFile(ScoutModel):
    version: NonEmptyStr = "1"
    members: list[TeamMember] = Field(default_factory=list)


class _SettingsFile(ScoutModel):
    version: NonEmptyStr = "1"
    retention_policy: NonEmptyStr | None = None
    retention_ttl_days: int | None = Field(default=None, ge=0)
    auto_prune_expired: bool | None = None
    auto_prune_interval_seconds: float | None = Field(default=None, gt=0)
    redaction_presets: list[str] | None = None
    redaction_rules: list[str] | None = None
    local_first: bool | None = None
    telemetry: bool | None = None


class _BenchmarkTask(ScoutModel):
    model_config = ConfigDict(
        extra="allow",
        validate_assignment=True,
        validate_default=True,
        str_strip_whitespace=True,
    )
    id: NonEmptyStr
    passed: bool


class _BenchmarkFile(ScoutModel):
    generated_at: UtcDatetime | None = None
    benchmark: NonEmptyStr | None = None
    version: NonEmptyStr | None = None
    task_source: NonEmptyStr | None = None
    task_file: dict[str, Any] | None = None
    methodology: str | None = None
    metrics: dict[str, int | float] = Field(default_factory=dict)
    policy_checks: list[dict[str, Any]] = Field(default_factory=list)
    injection_checks: list[dict[str, Any]] = Field(default_factory=list)
    adversarial_checks: list[dict[str, Any]] = Field(default_factory=list)
    tasks: list[_BenchmarkTask] = Field(default_factory=list)


class _WatchlistsFile(ScoutModel):
    version: NonEmptyStr = "1"
    watchlists: list[WatchlistRecord] = Field(default_factory=list)
    runs: list[WatchlistRunRecord] = Field(default_factory=list)
    changes: list[WatchlistChangeRecord] = Field(default_factory=list)


@dataclass(frozen=True)
class _StagedMember:
    rel: str
    staged_path: Path
    kind: str  # "case" or "config"


@dataclass
class _RollbackState:
    applied: list[tuple[Path, Path | None]] = field(default_factory=list)
    restored_sidecars: list[tuple[Path, Path | None]] = field(default_factory=list)
    created_dirs: list[Path] = field(default_factory=list)


def _validation_message(name: str, exc: ValidationError) -> str:
    details = "; ".join(
        f"{'.'.join(str(part) for part in error['loc']) or '<root>'}: {error['msg']}"
        for error in exc.errors(include_url=False, include_input=False)
    )
    return f"invalid {name}: {details}"


def _parse_json(name: str, data: bytes) -> Any:
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid {name}: malformed JSON ({exc})") from exc


def _validate_mcp_config(name: str, data: bytes) -> list[MCPServerConfig]:
    raw = _parse_json(name, data)
    if isinstance(raw, dict):
        if set(raw) != {"servers"}:
            raise ValueError(f"invalid {name}: expected a server list or a 'servers' object")
        items = raw["servers"]
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError(f"invalid {name}: expected a list or a 'servers' object")
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ValueError(f"invalid {name}: every server entry must be a JSON object")
    configs: list[MCPServerConfig] = []
    for item in items:
        try:
            configs.append(MCPServerConfig.model_validate(item))
        except ValidationError as exc:
            raise ValueError(_validation_message(name, exc)) from exc
    try:
        validate_unique_server_ids(configs)
    except ValueError as exc:
        raise ValueError(f"invalid {name}: {exc}") from exc
    for config in configs:
        try:
            validate_config_for_api(config)
        except ValueError as exc:
            raise ValueError(f"invalid {name} ({config.id}): {exc}") from exc
    return configs


def _validate_team_config(name: str, data: bytes) -> _TeamFile:
    raw = _parse_json(name, data)
    try:
        payload = _TeamFile.model_validate(raw)
    except ValidationError as exc:
        raise ValueError(_validation_message(name, exc)) from exc
    if payload.version != "1":
        raise ValueError(f"invalid {name}: unsupported version {payload.version!r}")
    member_ids: set[str] = set()
    member_names: set[str] = set()
    for member in payload.members:
        if member.id in member_ids:
            raise ValueError(f"invalid {name}: duplicate member id {member.id!r}")
        member_ids.add(member.id)
        if member.name.casefold() in member_names:
            raise ValueError(f"invalid {name}: duplicate member name {member.name!r}")
        member_names.add(member.name.casefold())
        if member.token_sha256 is not None and not _SHA256_HEX.fullmatch(member.token_sha256):
            raise ValueError(f"invalid {name}: member {member.id!r} has an invalid token hash")
    return payload


def _validate_settings_config(name: str, data: bytes) -> _SettingsFile:
    raw = _parse_json(name, data)
    try:
        payload = _SettingsFile.model_validate(raw)
    except ValidationError as exc:
        raise ValueError(_validation_message(name, exc)) from exc
    if payload.version != "1":
        raise ValueError(f"invalid {name}: unsupported version {payload.version!r}")
    return payload


def _validate_benchmark_config(name: str, data: bytes) -> _BenchmarkFile:
    raw = _parse_json(name, data)
    try:
        payload = _BenchmarkFile.model_validate(raw)
    except ValidationError as exc:
        raise ValueError(_validation_message(name, exc)) from exc
    return payload


def _validate_watchlists_config(name: str, data: bytes) -> _WatchlistsFile:
    raw = _parse_json(name, data)
    try:
        payload = _WatchlistsFile.model_validate(raw)
    except ValidationError as exc:
        raise ValueError(_validation_message(name, exc)) from exc
    if payload.version != "1":
        raise ValueError(f"invalid {name}: unsupported version {payload.version!r}")
    return payload


def _validate_config_payload(name: str, data: bytes) -> None:
    if name == "mcp_servers.json":
        _validate_mcp_config(name, data)
    elif name == "team.json":
        _validate_team_config(name, data)
    elif name == "settings.json":
        _validate_settings_config(name, data)
    elif name == "benchmark_results.json":
        _validate_benchmark_config(name, data)
    elif name == "watchlists.json":
        _validate_watchlists_config(name, data)
    else:  # pragma: no cover - guarded by allowlist
        raise ValueError(f"unsupported backup config file: {name}")


def _prepare_config_for_backup(name: str, data: bytes) -> bytes:
    if name == "mcp_servers.json":
        configs = _validate_mcp_config(name, data)
        return (
            json.dumps(
                [config.model_dump(mode="json") for config in configs],
                indent=2,
                sort_keys=True,
            )
            + "\n"
        ).encode("utf-8")
    _validate_config_payload(name, data)
    return data


def _snapshot_sqlite_database(source_db: Path, destination: Path, passphrase: str | None) -> None:
    """Write a transactionally consistent copy of a live case database."""

    encrypted = is_case_encrypted(source_db)
    source_key = passphrase if encrypted else None
    if encrypted and source_key is None:
        raise ValueError(
            f"cannot back up encrypted case database {source_db}: SCOUT_DB_PASSPHRASE is not set"
        )
    source = open_database(source_db, source_key)
    destination_conn: Any = None
    try:
        if encrypted:
            destination_conn = open_database(destination, source_key)
        else:
            destination_conn = sqlite3.connect(str(destination), timeout=10)
        source.backup(destination_conn)
        destination_conn.commit()
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"failed to snapshot case database {source_db}: {exc}") from exc
    finally:
        if destination_conn is not None:
            destination_conn.close()
        source.close()
    try:
        destination.chmod(0o600)
    except OSError:
        pass


def _validate_staged_case_database(rel: str, path: Path) -> None:
    """Reject archive members that are not valid readable SQLite databases."""

    try:
        with path.open("rb") as handle:
            header = handle.read(len(_SQLITE_HEADER))
    except OSError as exc:
        raise ValueError(f"invalid case database in backup archive ({rel}): {exc}") from exc
    passphrase = resolve_passphrase()
    connection: Any = None
    try:
        if header == _SQLITE_HEADER:
            connection = sqlite3.connect(str(path), timeout=10)
            row = connection.execute("PRAGMA integrity_check").fetchone()
        else:
            if passphrase is None:
                raise ValueError(
                    f"invalid case database in backup archive ({rel}): not a SQLite "
                    "database (set SCOUT_DB_PASSPHRASE for an encrypted database)"
                )
            sqlcipher3 = importlib.import_module("sqlcipher3")
            connection = sqlcipher3.connect(str(path), timeout=10)
            literal = "'" + passphrase.replace("'", "''") + "'"
            connection.execute(f"PRAGMA key = {literal}")
            row = connection.execute("PRAGMA integrity_check").fetchone()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"invalid case database in backup archive ({rel}): {exc}") from exc
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass
    if row is None or str(row[0]).lower() != "ok":
        raise ValueError(f"invalid case database in backup archive ({rel}): integrity check failed")


class DataDirRestoreSnapshot:
    """Snapshot mutable restore targets so a failed reload can roll back disk state.

    The snapshot captures all files under ``cases/`` plus the safe top-level
    configuration files that a restore can replace or create. Existing files are
    hard-linked into a private staging directory (with a copy fallback) so the
    snapshot is cheap, and rollback removes newly created paths before restoring
    the captured bytes.
    """

    _PREFIX = ".scout-restore-snapshot-"

    def __init__(self, data_dir: str | Path) -> None:
        self.root = Path(data_dir).expanduser().resolve()
        staging_parent = self.root if self.root.exists() else self.root.parent
        staging_parent.mkdir(parents=True, exist_ok=True)
        self.staging_dir = Path(tempfile.mkdtemp(prefix=self._PREFIX, dir=staging_parent))
        try:
            self.staging_dir.chmod(0o700)
        except OSError:
            pass
        self._files: dict[str, Path] = {}
        self._dirs: set[str] = set()
        self._finished = False
        try:
            cases_root = self.root / "cases"
            if cases_root.is_dir():
                self._dirs.add("cases")
                for dirpath, dirnames, filenames in os.walk(cases_root, followlinks=False):
                    current = Path(dirpath)
                    for name in list(dirnames):
                        candidate = current / name
                        if candidate.is_symlink():
                            dirnames.remove(name)
                            continue
                        self._dirs.add(candidate.relative_to(self.root).as_posix())
                    for name in filenames:
                        candidate = current / name
                        if candidate.is_symlink() or not candidate.is_file():
                            continue
                        rel = candidate.relative_to(self.root).as_posix()
                        backup = self.staging_dir / "files" / rel
                        backup.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                        _clone_file(candidate, backup)
                        self._files[rel] = backup
            for name in sorted(_ALLOWED_TOP_CONFIGS):
                candidate = self.root / name
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                backup = self.staging_dir / "files" / name
                backup.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                _clone_file(candidate, backup)
                self._files[name] = backup
        except BaseException:
            shutil.rmtree(self.staging_dir, ignore_errors=True)
            raise

    def commit(self) -> None:
        if self._finished:
            return
        self._finished = True
        shutil.rmtree(self.staging_dir, ignore_errors=True)
        self._files.clear()

    def rollback(self) -> None:
        if self._finished:
            return
        self._finished = True
        try:
            cases_root = self.root / "cases"
            if cases_root.exists():
                entries = sorted(
                    cases_root.rglob("*"),
                    key=lambda item: len(item.parts),
                    reverse=True,
                )
                for path in entries:
                    if path.is_symlink():
                        continue
                    rel = path.relative_to(self.root).as_posix()
                    if path.is_file():
                        if rel not in self._files:
                            path.unlink(missing_ok=True)
                    elif path.is_dir() and rel not in self._dirs:
                        try:
                            path.rmdir()
                        except OSError:
                            pass
            for name in _ALLOWED_TOP_CONFIGS:
                target = self.root / name
                if target.is_symlink():
                    continue
                if target.is_file() and name not in self._files:
                    target.unlink(missing_ok=True)
            if "cases" not in self._dirs and cases_root.exists():
                try:
                    cases_root.rmdir()
                except OSError:
                    pass
            for rel in sorted(self._dirs):
                directory = self.root / rel
                directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            for rel, backup in self._files.items():
                target = self.root / rel
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                if target.exists() and not target.is_file():
                    continue
                fd, tmp_name = tempfile.mkstemp(prefix=".restore-rollback-", dir=str(target.parent))
                os.close(fd)
                try:
                    shutil.copy2(backup, tmp_name)
                    try:
                        os.chmod(tmp_name, 0o600)
                    except OSError:
                        pass
                    os.replace(tmp_name, target)
                finally:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
        finally:
            shutil.rmtree(self.staging_dir, ignore_errors=True)
            self._files.clear()


def create_backup(data_dir: Path, output: Path) -> dict[str, Any]:
    """Create a backup archive while holding the exclusive data-dir lock."""

    with data_dir_lock(data_dir):
        return _create_backup_locked(data_dir, output)


def _create_backup_locked(data_dir: Path, output: Path) -> dict[str, Any]:
    """Create a portable zip backup of cases and safe config (excluding token/logs).

    ``team.json`` is included for local RBAC continuity but only contains hashed
    member tokens (``token_sha256``); raw bearer tokens are never stored there or
    in the archive. ``mcp_servers.json`` is validated and canonicalized so any
    literal secret causes the backup to fail instead of leaking into the zip.
    """

    root = Path(data_dir).expanduser().resolve()
    archive_path = Path(output).expanduser().resolve()
    passphrase = resolve_passphrase()
    case_files: list[Path] = []
    cases_root = root / "cases"
    if cases_root.exists():
        for path in sorted(cases_root.rglob("*")):
            if path.is_symlink():
                continue
            if _is_sqlite_sidecar(path.name):
                continue
            if path.is_file():
                try:
                    path.resolve().relative_to(root)
                except ValueError:
                    continue
                case_files.append(path)
    config_items: list[tuple[str, bytes]] = []
    for name in sorted(_ALLOWED_TOP_CONFIGS):
        candidate = root / name
        if not (candidate.exists() and not candidate.is_symlink() and candidate.is_file()):
            continue
        try:
            candidate.resolve().relative_to(root)
        except ValueError:
            continue
        config_items.append((name, _prepare_config_for_backup(name, candidate.read_bytes())))
    case_ids = sorted(
        {
            path.relative_to(cases_root).parts[0]
            for path in case_files
            if cases_root in path.parents and len(path.relative_to(cases_root).parts) >= 2
        }
    )
    snapshot_dir = Path(tempfile.mkdtemp(prefix=".scout-backup-snapshot-"))
    staged_cases: list[tuple[Path, str, int]] = []
    try:
        try:
            snapshot_dir.chmod(0o700)
        except OSError:
            pass
        for index, path in enumerate(case_files):
            rel = path.relative_to(root).as_posix()
            if path.name == "case.sqlite":
                snapshot_path = snapshot_dir / f"case-{index}.sqlite"
                _snapshot_sqlite_database(path, snapshot_path, passphrase)
                staged_cases.append((snapshot_path, rel, snapshot_path.stat().st_size))
            else:
                staged_cases.append((path, rel, path.stat().st_size))
        total_bytes = sum(size for _, _, size in staged_cases) + sum(
            len(data) for _, data in config_items
        )
        total_files = len(staged_cases) + len(config_items)
        manifest = {
            "version": "1",
            "created_at": utc_now().isoformat(),
            "files": total_files,
            "bytes": total_bytes,
            "case_ids": case_ids,
            "excluded": [
                "api_token",
                "provider_secrets.json",
                "logs/",
                "case.sqlite-wal",
                "case.sqlite-shm",
                "case.sqlite-journal",
            ],
            "notes": (
                "case.sqlite databases are archived as consistent SQLite snapshots; "
                "team.json stores only SHA-256 token hashes; MCP config is validated for secrets"
            ),
        }

        def _write_archive(handle: Any) -> None:
            with zipfile.ZipFile(handle, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(
                    "backup_manifest.json",
                    json.dumps(manifest, indent=2, sort_keys=True),
                )
                for source_path, rel, _size in staged_cases:
                    archive.write(source_path, f"{_ARCHIVE_PREFIX}{rel}")
                for name, data in config_items:
                    archive.writestr(f"{_ARCHIVE_PREFIX}{name}", data)

        secure_write_binary(archive_path, _write_archive, mode=0o600)
        return {
            "output": str(archive_path),
            "files": total_files,
            "bytes": total_bytes,
            "case_ids": case_ids,
        }
    finally:
        shutil.rmtree(snapshot_dir, ignore_errors=True)


def _safe_archive_rel(name: str) -> str | None:
    """Return the allowed relative path for a backup member, or ``None``."""

    try:
        _, rel = _classify_backup_member(name)
    except ValueError:
        return None
    return rel


def _classify_backup_member(name: str) -> tuple[str, str]:
    if not name or "\\" in name or "\x00" in name:
        raise ValueError(f"unsafe path in backup archive: {name!r}")
    if name.startswith("/"):
        raise ValueError(f"unsafe path in backup archive: {name!r}")
    raw_parts = name.split("/")
    if any(part in {"", ".", ".."} for part in raw_parts):
        raise ValueError(f"unsafe path in backup archive: {name!r}")
    if name == "backup_manifest.json":
        return "manifest", name
    if not name.startswith(_ARCHIVE_PREFIX):
        raise ValueError(f"unexpected backup entry: {name}")
    rel = name[len(_ARCHIVE_PREFIX) :]
    parts = rel.split("/")
    if len(parts) == 1 and parts[0] in _ALLOWED_TOP_CONFIGS:
        return "config", rel
    if len(parts) >= 3 and parts[0] == "cases":
        case_id = parts[1]
        if not _SAFE_CASE_ID.fullmatch(case_id):
            raise ValueError(f"unsafe case id in backup archive: {name}")
        if _is_sqlite_sidecar(parts[-1]):
            raise ValueError(f"backup archive must not contain SQLite sidecar entries: {name}")
        return "case", rel
    raise ValueError(f"unexpected backup entry: {name}")


def _validate_manifest(name: str, data: bytes) -> None:
    raw = _parse_json(name, data)
    if not isinstance(raw, dict):
        raise ValueError(f"invalid {name}: expected a JSON object")
    if "version" in raw and not isinstance(raw["version"], str):
        raise ValueError(f"invalid {name}: version must be a string")
    if "files" in raw and not isinstance(raw["files"], int):
        raise ValueError(f"invalid {name}: files must be an integer")
    if "bytes" in raw and not isinstance(raw["bytes"], int):
        raise ValueError(f"invalid {name}: bytes must be an integer")
    if "case_ids" in raw and not isinstance(raw["case_ids"], list):
        raise ValueError(f"invalid {name}: case_ids must be a list")


def _stage_archive(archive: zipfile.ZipFile, staging_dir: Path) -> list[_StagedMember]:
    infos = archive.infolist()
    if len(infos) > MAX_BACKUP_ENTRIES:
        raise ValueError(f"backup archive contains too many entries (max {MAX_BACKUP_ENTRIES})")
    declared_total = sum(max(0, info.file_size) for info in infos)
    if declared_total > MAX_BACKUP_UNCOMPRESSED_BYTES:
        raise ValueError("backup archive exceeds uncompressed size limit")
    staged: list[_StagedMember] = []
    seen_names: set[str] = set()
    actual_total = 0
    for info in infos:
        if info.is_dir():
            dir_name = info.filename.rstrip("/")
            dir_parts = dir_name.split("/")
            if (
                not dir_name
                or "\\" in info.filename
                or "\x00" in info.filename
                or info.filename.startswith("/")
                or any(part in {"", ".", ".."} for part in dir_parts)
            ):
                raise ValueError(f"unsafe path in backup archive: {info.filename!r}")
            continue
        if info.filename in seen_names:
            raise ValueError(f"duplicate backup archive entry: {info.filename}")
        seen_names.add(info.filename)
        if info.file_size > MAX_BACKUP_MEMBER_BYTES:
            raise ValueError(f"backup archive member too large: {info.filename}")
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise ValueError(f"backup archive contains symlink entry: {info.filename}")
        kind, rel = _classify_backup_member(info.filename)
        member_path = staging_dir / "files" / rel
        member_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        member_bytes = 0
        with archive.open(info) as source, member_path.open("wb") as dest:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                member_bytes += len(chunk)
                actual_total += len(chunk)
                if member_bytes > MAX_BACKUP_MEMBER_BYTES:
                    raise ValueError(f"backup archive member too large: {info.filename}")
                if actual_total > MAX_BACKUP_UNCOMPRESSED_BYTES:
                    raise ValueError("backup archive exceeds uncompressed size limit")
                dest.write(chunk)
        try:
            member_path.chmod(0o600)
        except OSError:
            pass
        if kind == "manifest":
            _validate_manifest("backup_manifest.json", member_path.read_bytes())
            continue
        staged.append(_StagedMember(rel=rel, staged_path=member_path, kind=kind))

    for member in staged:
        if member.kind == "config":
            _validate_config_payload(member.rel, member.staged_path.read_bytes())
        elif member.kind == "case" and Path(member.rel).name == "case.sqlite":
            _validate_staged_case_database(member.rel, member.staged_path)
    return staged


def _prepare_safe_parent(root: Path, parent: Path, created_dirs: list[Path]) -> bool:
    try:
        rel_parent = parent.relative_to(root)
    except ValueError:
        return False
    current = root
    for part in rel_parent.parts:
        current = current / part
        if current.is_symlink():
            return False
        if current.exists():
            if not current.is_dir():
                return False
            continue
        try:
            current.mkdir(mode=0o700)
        except OSError:
            return False
        created_dirs.append(current)
    try:
        parent.resolve().relative_to(root)
    except (OSError, ValueError):
        return False
    return True


def _clone_file(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.link(source, destination)
    except OSError:
        shutil.copy2(source, destination)
    try:
        destination.chmod(0o600)
    except OSError:
        pass


def _rollback(state: _RollbackState) -> None:
    for target, backup in reversed(state.applied):
        try:
            if backup is not None and backup.exists():
                os.replace(backup, target)
            else:
                target.unlink(missing_ok=True)
        except OSError:
            pass
    for sidecar, backup in reversed(state.restored_sidecars):
        try:
            if backup is not None and backup.exists():
                os.replace(backup, sidecar)
            else:
                sidecar.unlink(missing_ok=True)
        except OSError:
            pass
    for directory in reversed(state.created_dirs):
        try:
            directory.rmdir()
        except OSError:
            pass


def _commit_staged(
    root: Path,
    staging_dir: Path,
    staged: list[_StagedMember],
    *,
    overwrite: bool,
) -> dict[str, Any]:
    backup_root = staging_dir / "backup"
    backup_root.mkdir(mode=0o700, exist_ok=True)
    state = _RollbackState()
    restored_files = 0
    skipped_files = 0
    case_ids: set[str] = set()
    config_files: list[str] = []
    try:
        for index, member in enumerate(staged):
            target = root / member.rel
            if not _prepare_safe_parent(root, target.parent, state.created_dirs):
                skipped_files += 1
                continue
            if target.is_symlink() or (target.exists() and not target.is_file()):
                skipped_files += 1
                continue
            if target.exists() and not overwrite:
                skipped_files += 1
                continue
            if member.rel.endswith("/case.sqlite"):
                for suffix in _SQLITE_SIDECAR_SUFFIXES:
                    sidecar = target.with_name(target.name + suffix)
                    if sidecar.is_symlink():
                        sidecar.unlink(missing_ok=True)
                        state.restored_sidecars.append((sidecar, None))
                    elif sidecar.exists() and sidecar.is_file():
                        sidecar_backup = backup_root / f"sidecar-{index}{suffix}"
                        _clone_file(sidecar, sidecar_backup)
                        sidecar.unlink()
                        state.restored_sidecars.append((sidecar, sidecar_backup))
            target_backup: Path | None = None
            if target.exists():
                target_backup = backup_root / f"file-{index}"
                _clone_file(target, target_backup)
            os.replace(member.staged_path, target)
            try:
                target.chmod(0o600)
            except OSError:
                pass
            state.applied.append((target, target_backup))
            restored_files += 1
            parts = Path(member.rel).parts
            if member.kind == "case":
                if len(parts) >= 2:
                    case_ids.add(parts[1])
            else:
                config_files.append(member.rel)
    except BaseException:
        _rollback(state)
        raise
    return {
        "restored_files": restored_files,
        "skipped_files": skipped_files,
        "case_ids": sorted(case_ids),
        "config_files": sorted(set(config_files)),
    }


def restore_backup(
    archive_path: Path, data_dir: Path, *, overwrite: bool = False
) -> dict[str, Any]:
    """Safely restore case files and safe config from a backup zip.

    The archive is fully classified, staged, size-checked, and config-validated
    before any target file is touched. Commit uses per-file atomic replacement
    with rollback if any replacement fails, and removes stale SQLite WAL/SHM/journal
    sidecars when a case database is restored over an existing database. The
    exclusive data-dir lock is held for the whole operation so no live service or
    other maintenance process can write concurrently.
    """

    with data_dir_lock(data_dir) as lock:
        return _restore_backup_locked(archive_path, data_dir, overwrite=overwrite, lock=lock)


def _restore_backup_locked(
    archive_path: Path,
    data_dir: Path,
    *,
    overwrite: bool = False,
    lock: DataDirLock | None = None,
) -> dict[str, Any]:
    root = Path(data_dir).expanduser().resolve()
    archive_file = Path(archive_path).expanduser().resolve()
    root_existed = root.exists()
    if root_existed:
        stage_parent = root
    else:
        root.parent.mkdir(parents=True, exist_ok=True)
        stage_parent = root.parent
    staging_dir = Path(tempfile.mkdtemp(prefix=".restore-staging-", dir=stage_parent))
    try:
        staging_dir.chmod(0o700)
    except OSError:
        pass
    try:
        with zipfile.ZipFile(archive_file, "r") as archive:
            staged = _stage_archive(archive, staging_dir)
        if not root_existed:
            root.mkdir(parents=True, exist_ok=True)
        try:
            root.chmod(0o700)
        except OSError:
            pass
        if lock is not None:
            # Prepare/complete the handoff before committing restored files.
            # The in-directory lock is acquired while the pre-creation lock is
            # still held, so any handoff failure happens before target mutation
            # and no committed restore can be left without an anchored lock.
            try:
                lock.handoff()
            except BaseException:
                if not root_existed:
                    try:
                        lock._discard_created_target()
                    finally:
                        try:
                            root.rmdir()
                        except OSError:
                            pass
                raise
        try:
            result = _commit_staged(root, staging_dir, staged, overwrite=overwrite)
        except BaseException:
            if not root_existed:
                try:
                    if lock is not None:
                        lock._discard_created_target()
                finally:
                    try:
                        root.rmdir()
                    except OSError:
                        pass
            raise
        return result
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


def verify_data_dir(data_dir: Path) -> dict[str, Any]:
    """Verify every local case's event chain and evidence blob integrity.

    Verification takes the exclusive data-directory lock (reusing a running
    service's maintenance lock when called from inside that service) so it is
    serialized with restores and other maintenance operations. It opens stores
    in read-only verification mode without running schema/key migrations and
    always closes every opened store/manager before returning.
    """

    root = Path(data_dir).expanduser().resolve()
    with data_dir_lock(root):
        manager = StoreManager(root, create=False, verify_only=True)
        cases_dir = root / "cases"
        case_reports: list[dict[str, Any]] = []
        errors: list[str] = []
        try:
            if cases_dir.exists():
                for case_path in sorted(cases_dir.iterdir()):
                    if not case_path.is_dir():
                        continue
                    case_id = case_path.name
                    if not (case_path / "case.sqlite").exists():
                        continue
                    try:
                        store = manager.get_store(case_id)
                        chain_valid = store.verify_event_chain()
                        blob_errors: list[str] = []
                        evidence = store.list_evidence()
                        for record in evidence:
                            try:
                                content = store.blobs.get(record.blob_ref)
                                if not content and record.size_bytes > 0:
                                    blob_errors.append(f"{record.id}: empty blob")
                            except Exception as exc:
                                blob_errors.append(f"{record.id}: {exc}")
                        if not chain_valid:
                            errors.append(f"{case_id}: event chain invalid")
                        if blob_errors:
                            errors.extend(f"{case_id}: {item}" for item in blob_errors)
                        case_reports.append(
                            {
                                "case_id": case_id,
                                "events": len(store.list_events()),
                                "chain_valid": chain_valid,
                                "evidence_count": len(evidence),
                                "blob_errors": blob_errors,
                            }
                        )
                    except Exception as exc:
                        errors.append(f"{case_id}: {exc}")
        finally:
            manager.close()
        return {
            "ok": not errors,
            "data_dir": str(root),
            "case_count": len(case_reports),
            "cases": case_reports,
            "errors": errors,
            "verified_at": utc_now().isoformat(),
        }
