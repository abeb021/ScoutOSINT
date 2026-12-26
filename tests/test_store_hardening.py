from __future__ import annotations

import json
from pathlib import Path

import pytest

from scout.store.models import (
    RunStatus,
    WatchlistChangeRecord,
    WatchlistRecord,
    WatchlistRunRecord,
)
from scout.store.watchlist_store import (
    MAX_CHANGES_PER_WATCHLIST,
    MAX_RUNS_PER_WATCHLIST,
    WatchlistStore,
)
from scout.team import Role, TeamManager


def _run(watchlist_id: str, index: int) -> WatchlistRunRecord:
    return WatchlistRunRecord(
        id=f"wrun_{watchlist_id}_{index}",
        watchlist_id=watchlist_id,
        case_id=f"case_{watchlist_id}",
        run_id=f"run_{watchlist_id}_{index}",
    )


def _change(watchlist_id: str, index: int) -> WatchlistChangeRecord:
    return WatchlistChangeRecord(
        id=f"wchg_{watchlist_id}_{index}",
        watchlist_id=watchlist_id,
        run_id=f"run_{watchlist_id}_{index}",
        case_id=f"case_{watchlist_id}",
        fingerprint=(f"{index:064x}")[-64:],
    )


def test_watchlist_store_wraps_corrupt_json_and_invalid_structure(tmp_path: Path) -> None:
    path = tmp_path / "watchlists.json"
    path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid watchlist store") as excinfo:
        WatchlistStore(tmp_path)
    assert str(path) in str(excinfo.value)

    path.write_text(
        json.dumps({"watchlists": [{"id": "bad"}], "runs": [], "changes": []}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="corrupt record"):
        WatchlistStore(tmp_path)

    path.write_text(
        json.dumps({"watchlists": ["not-an-object"], "runs": [], "changes": []}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="JSON object"):
        WatchlistStore(tmp_path)

    path.write_text(json.dumps({"watchlists": {}, "runs": [], "changes": []}))
    with pytest.raises(ValueError, match="lists"):
        WatchlistStore(tmp_path)


def test_watchlist_store_prunes_runs_and_changes_per_watchlist(tmp_path: Path) -> None:
    assert MAX_RUNS_PER_WATCHLIST >= 10
    assert MAX_CHANGES_PER_WATCHLIST >= 10
    store = WatchlistStore(
        tmp_path,
        max_runs_per_watchlist=3,
        max_changes_per_watchlist=2,
    )
    for owner in ("watch_a", "watch_b"):
        for index in range(5):
            store.save_run(_run(owner, index))
            store.save_change(_change(owner, index))

    for owner in ("watch_a", "watch_b"):
        runs = store.list_runs(owner)
        assert [item.run_id for item in runs] == [
            f"run_{owner}_4",
            f"run_{owner}_3",
            f"run_{owner}_2",
        ]
        changes = store.list_changes(owner)
        assert [item.run_id for item in changes] == [
            f"run_{owner}_4",
            f"run_{owner}_3",
        ]

    raw = json.loads((tmp_path / "watchlists.json").read_text(encoding="utf-8"))
    assert len(raw["runs"]) == 6
    assert len(raw["changes"]) == 4

    reloaded = WatchlistStore(
        tmp_path,
        max_runs_per_watchlist=3,
        max_changes_per_watchlist=2,
    )
    assert len(reloaded.list_runs("watch_a")) == 3
    assert len(reloaded.list_changes("watch_b")) == 2

    # Updating an existing record still respects the cap and stays bounded.
    reloaded.save_run(_run("watch_a", 4).model_copy(update={"status": RunStatus.COMPLETED}))
    assert len(reloaded.list_runs("watch_a")) == 3


def test_watchlist_store_load_prunes_legacy_oversized_history(tmp_path: Path) -> None:
    path = tmp_path / "watchlists.json"
    watchlist = WatchlistRecord(
        id="watch_legacy",
        name="Legacy",
        selector="@demo",
        question="q?",
    )
    payload = {
        "version": "1",
        "watchlists": [watchlist.model_dump(mode="json")],
        "runs": [_run("watch_legacy", index).model_dump(mode="json") for index in range(6)],
        "changes": [
            _change("watch_legacy", index).model_dump(mode="json") for index in range(6)
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    store = WatchlistStore(
        tmp_path,
        max_runs_per_watchlist=2,
        max_changes_per_watchlist=2,
    )
    assert [item.run_id for item in store.list_runs("watch_legacy")] == [
        "run_watch_legacy_5",
        "run_watch_legacy_4",
    ]
    assert [item.run_id for item in store.list_changes("watch_legacy")] == [
        "run_watch_legacy_5",
        "run_watch_legacy_4",
    ]
    trimmed = json.loads(path.read_text(encoding="utf-8"))
    assert len(trimmed["runs"]) == 2
    assert len(trimmed["changes"]) == 2


def test_team_manager_wraps_corrupt_json_and_invalid_structure(tmp_path: Path) -> None:
    manager = TeamManager(tmp_path, "owner-token")
    path = manager.path
    path.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid team store") as excinfo:
        TeamManager(tmp_path, "owner-token")
    assert str(path) in str(excinfo.value)

    path.write_text(json.dumps(["not", "an", "object"]), encoding="utf-8")
    with pytest.raises(ValueError, match="expected a JSON object"):
        TeamManager(tmp_path, "owner-token")

    path.write_text(json.dumps({"members": {"id": "bad"}}), encoding="utf-8")
    with pytest.raises(ValueError, match="members to be a list"):
        TeamManager(tmp_path, "owner-token")

    path.write_text(json.dumps({"members": [{"id": "incomplete"}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="corrupt member record"):
        TeamManager(tmp_path, "owner-token")

    path.write_text(
        json.dumps(
            {
                "version": "1",
                "members": [
                    {
                        "id": "member_ok",
                        "name": "Viewer",
                        "role": Role.VIEWER.value,
                        "created_at": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    restored = TeamManager(tmp_path, "owner-token")
    assert [item["name"] for item in restored.list_members()] == ["Local Owner", "Viewer"]
