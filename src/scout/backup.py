"""Local backup/restore archives and integrity verification helpers."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

from .domain.base import utc_now
from .store.case_store import StoreManager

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


def create_backup(data_dir: Path, output: Path) -> dict[str, Any]:
    """Create a portable zip backup of cases and safe config (excluding token/logs)."""

    root = Path(data_dir).expanduser().resolve()
    archive_path = Path(output).expanduser().resolve()
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    files: list[Path] = []
    cases_root = root / "cases"
    if cases_root.exists():
        for path in sorted(cases_root.rglob("*")):
            if path.is_symlink():
                continue
            if path.is_file():
                try:
                    path.resolve().relative_to(root)
                except ValueError:
                    continue
                files.append(path)
    for name in sorted(_ALLOWED_TOP_CONFIGS):
        candidate = root / name
        if candidate.exists() and not candidate.is_symlink() and candidate.is_file():
            try:
                candidate.resolve().relative_to(root)
            except ValueError:
                continue
            files.append(candidate)
    case_ids = sorted(
        {
            path.relative_to(cases_root).parts[0]
            for path in files
            if cases_root in path.parents and len(path.relative_to(cases_root).parts) >= 2
        }
    )
    total_bytes = sum(path.stat().st_size for path in files)
    manifest = {
        "version": "1",
        "created_at": utc_now().isoformat(),
        "files": len(files),
        "bytes": total_bytes,
        "case_ids": case_ids,
    }
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("backup_manifest.json", json.dumps(manifest, indent=2, sort_keys=True))
        for path in files:
            rel = path.relative_to(root).as_posix()
            archive.write(path, f"{_ARCHIVE_PREFIX}{rel}")
    try:
        archive_path.chmod(0o600)
    except OSError:
        pass
    return {
        "output": str(archive_path),
        "files": len(files),
        "bytes": total_bytes,
        "case_ids": case_ids,
    }


def _safe_archive_rel(name: str) -> str | None:
    if not name.startswith(_ARCHIVE_PREFIX):
        return None
    if "\\" in name or "\x00" in name:
        return None
    rel = name[len(_ARCHIVE_PREFIX) :]
    if not rel or rel.startswith("/"):
        return None
    raw_parts = rel.split("/")
    if any(part in {"..", ".", ""} for part in raw_parts):
        return None
    parts = Path(rel).parts
    if any(part in {"..", ""} for part in parts):
        return None
    if parts[0] == "cases":
        if len(parts) < 3:
            return None
        return rel
    if len(parts) == 1 and parts[0] in _ALLOWED_TOP_CONFIGS:
        return rel
    return None


def restore_backup(
    archive_path: Path, data_dir: Path, *, overwrite: bool = False
) -> dict[str, Any]:
    """Safely restore case files and safe config from a backup zip."""

    root = Path(data_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    try:
        root.chmod(0o700)
    except OSError:
        pass
    restored_files = 0
    skipped_files = 0
    case_ids: set[str] = set()
    config_files: list[str] = []
    with zipfile.ZipFile(Path(archive_path).expanduser().resolve(), "r") as archive:
        infos = archive.infolist()
        if len(infos) > MAX_BACKUP_ENTRIES:
            raise ValueError(f"backup archive contains too many entries (max {MAX_BACKUP_ENTRIES})")
        declared_total = sum(max(0, info.file_size) for info in infos)
        if declared_total > MAX_BACKUP_UNCOMPRESSED_BYTES:
            raise ValueError("backup archive exceeds uncompressed size limit")
        for info in infos:
            if info.is_dir():
                continue
            if info.file_size > MAX_BACKUP_MEMBER_BYTES:
                raise ValueError(f"backup archive member too large: {info.filename}")
            rel = _safe_archive_rel(info.filename)
            if rel is None:
                continue
            target = root / rel
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                resolved_parent = target.parent.resolve()
                resolved_parent.relative_to(root)
            except (OSError, ValueError):
                skipped_files += 1
                continue
            if target.is_symlink():
                skipped_files += 1
                continue
            if target.exists() and not overwrite:
                skipped_files += 1
                continue
            with archive.open(info) as handle:
                data = handle.read(MAX_BACKUP_MEMBER_BYTES + 1)
            if len(data) > MAX_BACKUP_MEMBER_BYTES:
                raise ValueError(f"backup archive member too large: {info.filename}")
            target.write_bytes(data)
            try:
                target.chmod(0o600)
            except OSError:
                pass
            restored_files += 1
            parts = Path(rel).parts
            if parts[0] == "cases" and len(parts) >= 2:
                case_ids.add(parts[1])
            else:
                config_files.append(rel)
    return {
        "restored_files": restored_files,
        "skipped_files": skipped_files,
        "case_ids": sorted(case_ids),
        "config_files": sorted(set(config_files)),
    }


def verify_data_dir(data_dir: Path) -> dict[str, Any]:
    """Verify every local case's event chain and evidence blob integrity."""

    root = Path(data_dir).expanduser().resolve()
    manager = StoreManager(root)
    cases_dir = root / "cases"
    case_reports: list[dict[str, Any]] = []
    errors: list[str] = []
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
    return {
        "ok": not errors,
        "data_dir": str(root),
        "case_count": len(case_reports),
        "cases": case_reports,
        "errors": errors,
        "verified_at": utc_now().isoformat(),
    }
