"""Atomic local JSON storage for watchlists, check runs, and change history."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from .models import WatchlistChangeRecord, WatchlistRecord, WatchlistRunRecord

MAX_RUNS_PER_WATCHLIST = 100
MAX_CHANGES_PER_WATCHLIST = 100


class WatchlistStore:
    """Persist watchlist state under ``<data_dir>/watchlists.json`` atomically.

    Writes go to a same-directory temporary file, are fsynced, and replace the
    target with :func:`os.replace` while holding a re-entrant lock. The file has
    mode 0600 because selectors and investigation questions are local analyst data.
    """

    VERSION = "1"

    def __init__(
        self,
        data_dir: Path,
        *,
        max_runs_per_watchlist: int = MAX_RUNS_PER_WATCHLIST,
        max_changes_per_watchlist: int = MAX_CHANGES_PER_WATCHLIST,
    ) -> None:
        if max_runs_per_watchlist < 1:
            raise ValueError("max_runs_per_watchlist must be positive")
        if max_changes_per_watchlist < 1:
            raise ValueError("max_changes_per_watchlist must be positive")
        self.data_dir = Path(data_dir).expanduser()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.data_dir / "watchlists.json"
        self.max_runs_per_watchlist = max_runs_per_watchlist
        self.max_changes_per_watchlist = max_changes_per_watchlist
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
                raise ValueError(
                    f"invalid watchlist store {self.path}: expected a JSON object"
                )
            watchlists = raw.get("watchlists", [])
            runs = raw.get("runs", [])
            changes = raw.get("changes", [])
            if not (
                isinstance(watchlists, list)
                and isinstance(runs, list)
                and isinstance(changes, list)
            ):
                raise ValueError(
                    f"invalid watchlist store {self.path}: expected watchlists, runs, "
                    "and changes lists"
                )
            for label, items in (
                ("watchlist", watchlists),
                ("run", runs),
                ("change", changes),
            ):
                if any(not isinstance(item, dict) for item in items):
                    raise ValueError(
                        f"invalid watchlist store {self.path}: every {label} entry "
                        "must be a JSON object"
                    )
            try:
                self._watchlists = [
                    WatchlistRecord.model_validate(item) for item in watchlists
                ]
                self._runs = [
                    WatchlistRunRecord.model_validate(item) for item in runs
                ]
                self._changes = [
                    WatchlistChangeRecord.model_validate(item) for item in changes
                ]
            except ValidationError as exc:
                raise ValueError(
                    f"invalid watchlist store {self.path}: corrupt record ({exc})"
                ) from exc
            before = (len(self._runs), len(self._changes))
            self._prune_history_locked()
            if (len(self._runs), len(self._changes)) != before:
                self._persist_locked()

    @staticmethod
    def _prune_records(
        records: list[Any], limit: int, id_attribute: str
    ) -> list[Any]:
        seen: dict[str, int] = {}
        kept_reversed: list[Any] = []
        for record in reversed(records):
            owner = str(getattr(record, id_attribute))
            count = seen.get(owner, 0)
            if count >= limit:
                continue
            seen[owner] = count + 1
            kept_reversed.append(record)
        kept_reversed.reverse()
        return kept_reversed

    def _prune_history_locked(self) -> None:
        self._runs = self._prune_records(
            self._runs, self.max_runs_per_watchlist, "watchlist_id"
        )
        self._changes = self._prune_records(
            self._changes, self.max_changes_per_watchlist, "watchlist_id"
        )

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
            self._prune_history_locked()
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
            self._prune_history_locked()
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
