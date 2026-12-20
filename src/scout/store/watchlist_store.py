"""Atomic local JSON storage for watchlists, check runs, and change history."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from .models import WatchlistChangeRecord, WatchlistRecord, WatchlistRunRecord


class WatchlistStore:
    """Persist watchlist state under ``<data_dir>/watchlists.json`` atomically.

    Writes go to a same-directory temporary file, are fsynced, and replace the
    target with :func:`os.replace` while holding a re-entrant lock. The file has
    mode 0600 because selectors and investigation questions are local analyst data.
    """

    VERSION = "1"

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir).expanduser()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.data_dir / "watchlists.json"
        self._lock = threading.RLock()
        self._watchlists: list[WatchlistRecord] = []
        self._runs: list[WatchlistRunRecord] = []
        self._changes: list[WatchlistChangeRecord] = []
        self._load()

    def _load(self) -> None:
        with self._lock:
            if not self.path.exists():
                return
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError(f"invalid watchlist store: {self.path}: {exc}") from exc
            if not isinstance(raw, dict):
                raise ValueError("invalid watchlist store: expected a JSON object")
            watchlists = raw.get("watchlists", [])
            runs = raw.get("runs", [])
            changes = raw.get("changes", [])
            if not (
                isinstance(watchlists, list)
                and isinstance(runs, list)
                and isinstance(changes, list)
            ):
                raise ValueError("invalid watchlist store: lists expected")
            self._watchlists = [
                WatchlistRecord.model_validate(item)
                for item in watchlists
                if isinstance(item, dict)
            ]
            self._runs = [
                WatchlistRunRecord.model_validate(item) for item in runs if isinstance(item, dict)
            ]
            self._changes = [
                WatchlistChangeRecord.model_validate(item)
                for item in changes
                if isinstance(item, dict)
            ]

    def _persist_locked(self) -> None:
        payload: dict[str, Any] = {
            "version": self.VERSION,
            "watchlists": [item.model_dump(mode="json") for item in self._watchlists],
            "runs": [item.model_dump(mode="json") for item in self._runs],
            "changes": [item.model_dump(mode="json") for item in self._changes],
        }
        self.data_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=self.data_dir, prefix=".watchlists-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
            try:
                self.path.chmod(0o600)
            except OSError:
                pass
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

    # ------------------------------------------------------------- watchlists

    def list_watchlists(self) -> list[WatchlistRecord]:
        with self._lock:
            return sorted(
                self._watchlists,
                key=lambda item: (item.created_at, item.id),
                reverse=True,
            )

    def get_watchlist(self, watchlist_id: str) -> WatchlistRecord:
        with self._lock:
            for item in self._watchlists:
                if item.id == watchlist_id:
                    return item
        raise KeyError(f"watchlist not found: {watchlist_id}")

    def save_watchlist(self, record: WatchlistRecord) -> None:
        with self._lock:
            for index, item in enumerate(self._watchlists):
                if item.id == record.id:
                    self._watchlists[index] = record
                    break
            else:
                self._watchlists.append(record)
            self._persist_locked()

    def delete_watchlist(self, watchlist_id: str) -> None:
        with self._lock:
            before = len(self._watchlists)
            self._watchlists = [item for item in self._watchlists if item.id != watchlist_id]
            if len(self._watchlists) == before:
                raise KeyError(f"watchlist not found: {watchlist_id}")
            self._runs = [item for item in self._runs if item.watchlist_id != watchlist_id]
            self._changes = [item for item in self._changes if item.watchlist_id != watchlist_id]
            self._persist_locked()

    # ------------------------------------------------------------------- runs

    def save_run(self, record: WatchlistRunRecord) -> None:
        with self._lock:
            for index, item in enumerate(self._runs):
                if item.id == record.id:
                    self._runs[index] = record
                    break
            else:
                self._runs.append(record)
            self._persist_locked()

    def get_run(self, watchlist_run_id: str) -> WatchlistRunRecord:
        with self._lock:
            for item in self._runs:
                if item.id == watchlist_run_id:
                    return item
        raise KeyError(f"watchlist run not found: {watchlist_run_id}")

    def find_run_by_run_id(self, run_id: str) -> WatchlistRunRecord | None:
        with self._lock:
            for item in reversed(self._runs):
                if item.run_id == run_id:
                    return item
        return None

    def list_runs(
        self, watchlist_id: str | None = None, *, limit: int | None = None
    ) -> list[WatchlistRunRecord]:
        if limit is not None and limit < 0:
            raise ValueError("limit must be non-negative")
        with self._lock:
            items = [
                item
                for item in reversed(self._runs)
                if watchlist_id is None or item.watchlist_id == watchlist_id
            ]
            if limit is not None:
                items = items[:limit]
            return list(items)

    def previous_completed_run(
        self,
        watchlist_id: str,
        *,
        exclude_run_record_id: str,
        case_id: str | None = None,
    ) -> WatchlistRunRecord | None:
        with self._lock:
            for item in reversed(self._runs):
                if (
                    item.watchlist_id == watchlist_id
                    and item.id != exclude_run_record_id
                    and (case_id is None or item.case_id == case_id)
                    and item.status.value == "completed"
                    and item.fingerprint is not None
                ):
                    return item
        return None

    # ---------------------------------------------------------------- changes

    def save_change(self, record: WatchlistChangeRecord) -> None:
        with self._lock:
            for index, item in enumerate(self._changes):
                if item.id == record.id:
                    self._changes[index] = record
                    break
            else:
                self._changes.append(record)
            self._persist_locked()

    def get_change(self, change_id: str) -> WatchlistChangeRecord:
        with self._lock:
            for item in self._changes:
                if item.id == change_id:
                    return item
        raise KeyError(f"watchlist change not found: {change_id}")

    def find_change_by_run_id(self, run_id: str) -> WatchlistChangeRecord | None:
        with self._lock:
            for item in reversed(self._changes):
                if item.run_id == run_id:
                    return item
        return None

    def list_changes(
        self, watchlist_id: str | None = None, *, limit: int | None = None
    ) -> list[WatchlistChangeRecord]:
        if limit is not None and limit < 0:
            raise ValueError("limit must be non-negative")
        with self._lock:
            items = [
                item
                for item in reversed(self._changes)
                if watchlist_id is None or item.watchlist_id == watchlist_id
            ]
            if limit is not None:
                items = items[:limit]
            return list(items)
