"""Atomic local JSON storage for watchlists, check runs, and change history."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from collections.abc import Sequence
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
        self._watchlist_index: dict[str, int] = {}
        self._run_index: dict[str, int] = {}
        self._change_index: dict[str, int] = {}
        self._load()

    @staticmethod
    def _index_records(records: Sequence[Any]) -> dict[str, int]:
        index: dict[str, int] = {}
        for position, record in enumerate(records):
            index.setdefault(str(record.id), position)
        return index

    def _rebuild_indexes_locked(self) -> None:
        self._watchlist_index = self._index_records(self._watchlists)
        self._run_index = self._index_records(self._runs)
        self._change_index = self._index_records(self._changes)

    def _load(self) -> None:
        with self._lock:
            if not self.path.exists():
                return
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError(f"invalid watchlist store: {self.path}: {exc}") from exc
            if not isinstance(raw, dict):
                raise ValueError(f"invalid watchlist store {self.path}: expected a JSON object")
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
                self._watchlists = [WatchlistRecord.model_validate(item) for item in watchlists]
                self._runs = [WatchlistRunRecord.model_validate(item) for item in runs]
                self._changes = [WatchlistChangeRecord.model_validate(item) for item in changes]
            except ValidationError as exc:
                raise ValueError(
                    f"invalid watchlist store {self.path}: corrupt record ({exc})"
                ) from exc
            before = (len(self._runs), len(self._changes))
            self._prune_history_locked()
            if (len(self._runs), len(self._changes)) != before:
                self._persist_locked()
            self._rebuild_indexes_locked()

    @staticmethod
    def _prune_records(records: list[Any], limit: int, id_attribute: str) -> list[Any]:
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
        if len(self._runs) > self.max_runs_per_watchlist:
            self._runs = self._prune_records(
                self._runs, self.max_runs_per_watchlist, "watchlist_id"
            )
            self._run_index = self._index_records(self._runs)
        if len(self._changes) > self.max_changes_per_watchlist:
            self._changes = self._prune_records(
                self._changes, self.max_changes_per_watchlist, "watchlist_id"
            )
            self._change_index = self._index_records(self._changes)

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
                json.dump(payload, handle, separators=(",", ":"), sort_keys=True)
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

    @staticmethod
    def _upsert_locked(
        records: list[Any],
        index: dict[str, int],
        record: Any,
    ) -> bool:
        """Insert or replace ``record`` in ``records``; return whether it was new."""

        record_id = str(record.id)
        position = index.get(record_id)
        if position is not None and position < len(records):
            existing = records[position]
            if existing.id == record_id:
                records[position] = record
                return False
        index[record_id] = len(records)
        records.append(record)
        return True

    def save_batch(
        self,
        *,
        watchlists: Sequence[WatchlistRecord] = (),
        runs: Sequence[WatchlistRunRecord] = (),
        changes: Sequence[WatchlistChangeRecord] = (),
    ) -> None:
        """Apply several record changes and persist them with one atomic write."""

        if not watchlists and not runs and not changes:
            return
        with self._lock:
            old_watchlists = list(self._watchlists)
            old_runs = list(self._runs)
            old_changes = list(self._changes)
            old_watchlist_index = dict(self._watchlist_index)
            old_run_index = dict(self._run_index)
            old_change_index = dict(self._change_index)
            try:
                for watchlist_record in watchlists:
                    self._upsert_locked(self._watchlists, self._watchlist_index, watchlist_record)
                runs_added = False
                for run_record in runs:
                    previous_position = self._run_index.get(str(run_record.id))
                    previous_owner = (
                        self._runs[previous_position].watchlist_id
                        if previous_position is not None and previous_position < len(self._runs)
                        else None
                    )
                    added = self._upsert_locked(self._runs, self._run_index, run_record)
                    runs_added = runs_added or added or previous_owner != run_record.watchlist_id
                changes_added = False
                for change_record in changes:
                    previous_position = self._change_index.get(str(change_record.id))
                    previous_owner = (
                        self._changes[previous_position].watchlist_id
                        if previous_position is not None and previous_position < len(self._changes)
                        else None
                    )
                    added = self._upsert_locked(self._changes, self._change_index, change_record)
                    changes_added = (
                        changes_added or added or previous_owner != change_record.watchlist_id
                    )
                if runs_added or changes_added:
                    self._prune_history_locked()
                self._persist_locked()
            except BaseException:
                self._watchlists = old_watchlists
                self._runs = old_runs
                self._changes = old_changes
                self._watchlist_index = old_watchlist_index
                self._run_index = old_run_index
                self._change_index = old_change_index
                raise

    def scrub_pruned_content(
        self,
        *,
        case_id: str,
        evidence_ids: Sequence[str] = (),
        evidence_urls: Sequence[str] = (),
        finding_ids: Sequence[str] = (),
        entity_ids: Sequence[str] = (),
    ) -> dict[str, int]:
        """Scrub expired evidence/derived content from run snapshots and changes."""

        if not (evidence_ids or evidence_urls or finding_ids or entity_ids):
            return {"runs_scrubbed": 0, "changes_scrubbed": 0}
        from ..runtime.watchlists import (
            scrub_watchlist_change_record,
            scrub_watchlist_snapshot,
        )

        with self._lock:
            updated_runs: list[WatchlistRunRecord] = []
            updated_changes: list[WatchlistChangeRecord] = []
            for watchlist_run in self._runs:
                if watchlist_run.case_id != case_id:
                    continue
                snapshot, snapshot_changed = scrub_watchlist_snapshot(
                    watchlist_run.snapshot,
                    evidence_ids=evidence_ids,
                    evidence_urls=evidence_urls,
                    finding_ids=finding_ids,
                    entity_ids=entity_ids,
                )
                if snapshot_changed:
                    updated_runs.append(watchlist_run.model_copy(update={"snapshot": snapshot}))
            for change in self._changes:
                if change.case_id != case_id:
                    continue
                scrubbed, changed = scrub_watchlist_change_record(
                    change,
                    evidence_ids=evidence_ids,
                    evidence_urls=evidence_urls,
                    finding_ids=finding_ids,
                    entity_ids=entity_ids,
                )
                if changed:
                    updated_changes.append(scrubbed)
            if updated_runs or updated_changes:
                self.save_batch(runs=updated_runs, changes=updated_changes)
            return {
                "runs_scrubbed": len(updated_runs),
                "changes_scrubbed": len(updated_changes),
            }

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
            position = self._watchlist_index.get(watchlist_id)
            if position is not None and position < len(self._watchlists):
                item = self._watchlists[position]
                if item.id == watchlist_id:
                    return item
        raise KeyError(f"watchlist not found: {watchlist_id}")

    def save_watchlist(self, record: WatchlistRecord) -> None:
        self.save_batch(watchlists=[record])

    def delete_watchlist(self, watchlist_id: str) -> None:
        with self._lock:
            position = self._watchlist_index.get(watchlist_id)
            if position is None or position >= len(self._watchlists):
                raise KeyError(f"watchlist not found: {watchlist_id}")
            if self._watchlists[position].id != watchlist_id:
                raise KeyError(f"watchlist not found: {watchlist_id}")
            self._watchlists = [item for item in self._watchlists if item.id != watchlist_id]
            self._runs = [item for item in self._runs if item.watchlist_id != watchlist_id]
            self._changes = [item for item in self._changes if item.watchlist_id != watchlist_id]
            self._rebuild_indexes_locked()
            self._persist_locked()

    # ------------------------------------------------------------------- runs

    def save_run(self, record: WatchlistRunRecord) -> None:
        self.save_batch(runs=[record])

    def get_run(self, watchlist_run_id: str) -> WatchlistRunRecord:
        with self._lock:
            position = self._run_index.get(watchlist_run_id)
            if position is not None and position < len(self._runs):
                item = self._runs[position]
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
        self.save_batch(changes=[record])

    def get_change(self, change_id: str) -> WatchlistChangeRecord:
        with self._lock:
            position = self._change_index.get(change_id)
            if position is not None and position < len(self._changes):
                item = self._changes[position]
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
