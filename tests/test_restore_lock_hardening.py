from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import sys
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.backup import create_backup, restore_backup, verify_data_dir
from scout.domain.base import Actor
from scout.domain.events import EventType
from scout.providers.base import LLMProvider, LLMResponse, ProviderUsage
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.security.data_lock import (
    DataDirectoryLockedError,
    DataDirLock,
    data_dir_lock,
)
from scout.store.case_store import StoreManager
from scout.store.encryption import open_database
from scout.team import Role
from scout.tools.gateway import MCPServerConfig, SandboxMode

HEADERS = {"X-Scout-Token": "test-token"}


class BlockingProvider(LLMProvider):
    name = "blocking"
    model = "blocking-v1"

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        self.entered.set()
        self.release.wait(10.0)
        return LLMResponse(
            provider=self.name,
            model=self.model,
            content='{"action":"finish","summary":"released"}',
            usage=ProviderUsage(input_tokens=1, output_tokens=1),
        )


class _FakeGateway:
    def __init__(self) -> None:
        self.closed = 0

    def connect(self) -> None:
        return None

    def list_manifests(self) -> list[Any]:
        return []

    def get_manifest(self, tool_id: str) -> Any:
        raise AssertionError("not used")

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        raise AssertionError("not used")

    def health_snapshot(self) -> list[dict[str, Any]]:
        return []

    def close(self) -> None:
        self.closed += 1


def _precreation_lock_path(target: Path) -> Path:
    import scout.security.data_lock as data_lock_module

    anchor = data_lock_module._precreation_anchor(target)
    return anchor / data_lock_module._prelock_name(target, anchor)


def _create_case(service: ScoutService, title: str = "Case") -> str:
    case = service.create_case(
        title=title,
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )
    return case.id


def _zip_files(path: Path, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)


def _valid_sqlite_bytes(path: Path, label: str) -> bytes:
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE marker (value TEXT NOT NULL)")
        conn.execute("INSERT INTO marker(value) VALUES (?)", (label,))
        conn.commit()
    finally:
        conn.close()
    return path.read_bytes()


def _legacy_key_literal(passphrase: str) -> str:
    return "\"x'" + passphrase.encode("utf-8").hex() + "'\""


def _to_legacy_raw_key(db_path: Path, passphrase: str) -> None:
    import sqlcipher3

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
            conn.execute(f"PRAGMA key = {_legacy_key_literal(passphrase)}")
            escaped = "'" + str(db_path).replace("'", "''") + "'"
            conn.execute(f"ATTACH DATABASE {escaped} AS plaintext KEY ''")
            conn.execute("SELECT sqlcipher_export('main', 'plaintext')").fetchone()
            conn.execute("DETACH DATABASE plaintext")
        finally:
            conn.close()
        tmp.chmod(0o600)
        os.replace(tmp, db_path)
    finally:
        for candidate in (tmp, Path(f"{tmp}-wal"), Path(f"{tmp}-shm"), Path(f"{tmp}-journal")):
            candidate.unlink(missing_ok=True)
    for suffix in ("-wal", "-shm", "-journal"):
        Path(f"{db_path}{suffix}").unlink(missing_ok=True)
    db_path.chmod(0o600)


def test_restore_reload_failure_rolls_back_disk_and_state(tmp_path: Path) -> None:
    source_dir = tmp_path / "source"
    with ScoutService(
        data_dir=source_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    ) as source:
        restored_case_id = _create_case(source, "Restored case")
    broken_config = [
        {
            "id": "broken",
            "command": "definitely-not-a-real-scout-command",
            "args": [],
            "env": {},
            "sandbox": "direct",
        }
    ]
    (source_dir / "mcp_servers.json").write_text(json.dumps(broken_config), encoding="utf-8")
    archive = tmp_path / "restore.zip"
    create_backup(source_dir, archive)

    target = ScoutService(
        data_dir=tmp_path / "target",
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    client = TestClient(create_app(target))
    try:
        old_case_id = _create_case(target, "Old target case")
        old_config = json.dumps(
            [
                {
                    "id": "fixture",
                    "command": sys.executable,
                    "args": ["-m", "scout.mcp_fixture.server"],
                    "env": {},
                    "sandbox": "direct",
                }
            ]
        )
        (target.data_dir / "mcp_servers.json").write_text(old_config, encoding="utf-8")

        response = client.post(
            "/api/restore?overwrite=true",
            headers=HEADERS,
            content=archive.read_bytes(),
        )
        assert response.status_code >= 400
        # Disk and in-memory refs remain consistent with the old data.
        assert target.get_case(old_case_id).id == old_case_id
        with pytest.raises(KeyError):
            target.get_case(restored_case_id)
        assert not (target.data_dir / "cases" / restored_case_id).exists()
        assert (target.data_dir / "mcp_servers.json").read_text(encoding="utf-8") == old_config
        assert target.mcp_config_store.load()[0].id == "fixture"
        assert target.gateway.configs[0].id == "fixture"
        assert target._restoring is False
        assert not list(target.data_dir.glob(".scout-restore-snapshot-*"))
        assert not list(target.data_dir.glob(".restore-staging-*"))
    finally:
        client.close()
        target.close()


def test_data_lock_path_is_stable_and_blocks_restore_to_nonexistent(
    tmp_path: Path,
) -> None:
    target = tmp_path / "not-created-yet"
    first = DataDirLock(target)
    before = first.lock_path
    assert before == target / ".scout-lock"
    assert not target.exists()
    prelock_path = _precreation_lock_path(target)
    first.acquire()
    try:
        assert prelock_path.is_file()
        assert DataDirLock(target).lock_path == before
        assert not target.exists()
        target.mkdir()
        assert DataDirLock(target).lock_path == before
        with pytest.raises(DataDirectoryLockedError):
            ScoutService(
                data_dir=target,
                provider=DemoProvider(),
                token="test-token",
                auto_prune=False,
            )
        with pytest.raises(DataDirectoryLockedError):
            with data_dir_lock(target):
                pass
        first.handoff()
        assert first.anchored_in_data_dir is True
        assert before.exists()
        assert not prelock_path.exists()
    finally:
        first.release()

    # After release a service can start; the same in-dir lock path remains in use.
    service = ScoutService(
        data_dir=target,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        assert service.data_lock.lock_path == before
        assert service.data_lock.anchored_in_data_dir is True
    finally:
        service.close()


def test_data_lock_anchored_to_data_dir_across_tempdir_and_path_aliases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stat
    import tempfile

    import scout.security.data_lock as data_lock_module

    data_dir = tmp_path / "real-data"
    data_dir.mkdir()
    alias = tmp_path / "alias-data"
    alias.symlink_to(data_dir, target_is_directory=True)
    relative_alias = data_dir.parent / "relative-parent"
    relative_alias.mkdir()
    relative_link = relative_alias / "linked-data"
    relative_link.symlink_to(data_dir, target_is_directory=True)
    temp_a = tmp_path / "tmp-a"
    temp_b = tmp_path / "tmp-b"
    temp_a.mkdir()
    temp_b.mkdir()
    monkeypatch.setenv("TMPDIR", str(temp_a))
    monkeypatch.setattr(tempfile, "tempdir", str(temp_a))
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(temp_a))

    holder = DataDirLock(data_dir)
    holder.acquire()
    try:
        assert holder.lock_path == data_dir / ".scout-lock"
        assert holder.anchored_in_data_dir is True
        lock_file = data_dir / ".scout-lock"
        assert lock_file.is_file()
        assert stat.S_IMODE(lock_file.stat().st_mode) == 0o600
        assert not list(temp_a.glob("*scout-lock*"))
        assert not list(data_dir.parent.glob(".scout-lock-pre-*"))

        # Changing TMPDIR / tempdir must not move or bypass the lock.
        monkeypatch.setenv("TMPDIR", str(temp_b))
        monkeypatch.setattr(tempfile, "tempdir", str(temp_b))
        monkeypatch.setattr(tempfile, "gettempdir", lambda: str(temp_b))
        monkeypatch.chdir(relative_alias)
        with pytest.raises(DataDirectoryLockedError):
            DataDirLock(alias).acquire()
        with pytest.raises(DataDirectoryLockedError):
            DataDirLock(Path("linked-data")).acquire()
        # Drop the in-process registry entry to prove the OS flock itself is
        # shared by symlink/relative aliases on the same directory inode.
        data_lock_module._ACTIVE_LOCKS.pop(data_dir, None)
        with pytest.raises(DataDirectoryLockedError):
            DataDirLock(alias).acquire()
        with pytest.raises(DataDirectoryLockedError):
            DataDirLock(relative_link).acquire()
        assert not list(temp_b.glob("*scout-lock*"))
    finally:
        holder.release()


def test_precreation_lock_hands_off_in_dir_without_gap(tmp_path: Path) -> None:
    import scout.security.data_lock as data_lock_module

    target = tmp_path / "fresh-data"
    first = DataDirLock(target)
    prelock_path = _precreation_lock_path(target)
    first.acquire()
    try:
        assert prelock_path == first._prelock_path
        assert prelock_path.is_file()
        assert first.lock_path == target / ".scout-lock"
        assert first.anchored_in_data_dir is False
        assert not target.exists()

        # Target created without a handoff (simulating an external creator):
        # the ancestor pre-creation lock still blocks a new existing-dir owner.
        target.mkdir()
        data_lock_module._ACTIVE_LOCKS.pop(target, None)
        with pytest.raises(DataDirectoryLockedError):
            DataDirLock(target).acquire()

        first.handoff()
        assert first.anchored_in_data_dir is True
        assert (target / ".scout-lock").is_file()
        assert not prelock_path.exists()

        # After handoff the in-directory flock blocks new owners with no gap.
        data_lock_module._ACTIVE_LOCKS.pop(target, None)
        with pytest.raises(DataDirectoryLockedError):
            DataDirLock(target).acquire()
    finally:
        first.release()
    assert not first.held
    assert not first.anchored_in_data_dir

    reopened = DataDirLock(target)
    reopened.acquire()
    try:
        assert reopened.anchored_in_data_dir is True
    finally:
        reopened.release()


def test_precreation_lock_cleans_up_when_target_never_created(tmp_path: Path) -> None:
    target = tmp_path / "never-created"
    prelock_path = _precreation_lock_path(target)
    lock = DataDirLock(target)
    lock.acquire()
    assert not target.exists()
    assert prelock_path.is_file()
    lock.release()
    assert not target.exists()
    assert not prelock_path.exists()


def test_precreation_lock_stays_stable_after_intermediate_parents_created(
    tmp_path: Path,
) -> None:
    import scout.security.data_lock as data_lock_module

    base = tmp_path / "base"
    base.mkdir()
    target = base / "a" / "b" / "data"
    prelock_path = _precreation_lock_path(target)
    first = DataDirLock(target)
    first.acquire()
    try:
        assert first._prelock_path == prelock_path
        assert prelock_path.is_file()
        assert data_lock_module._precreation_anchor(target) == prelock_path.parent

        # Creating the missing intermediate parents changes the nearest existing
        # ancestor, but must not move or split the stable pre-creation lock.
        (base / "a" / "b").mkdir(parents=True)
        assert data_lock_module._precreation_anchor(target) == prelock_path.parent
        assert data_lock_module._nearest_existing_ancestor(target) == base / "a" / "b"

        # Drop the in-process registry entry to prove the OS flock itself blocks
        # a second owner using the same path now that the parents exist.
        data_lock_module._ACTIVE_LOCKS.pop(target, None)
        second = DataDirLock(target)
        with pytest.raises(DataDirectoryLockedError):
            second.acquire()
        assert not second.held
        assert not second.anchored_in_data_dir
        assert prelock_path.is_file()

        # The second attempt must not remove the first owner's prelock.
        assert not target.exists()
    finally:
        first.release()
    assert not prelock_path.exists()

    # Once released, the same target can be acquired despite existing parents.
    reopened = DataDirLock(target)
    reopened.acquire()
    try:
        assert reopened._prelock_path == prelock_path
        assert prelock_path.is_file()
    finally:
        reopened.release()
    assert not prelock_path.exists()


def test_precreation_anchor_stays_stable_under_root_owned_writable_ancestor(
    tmp_path: Path,
) -> None:
    import scout.security.data_lock as data_lock_module

    # /tmp is commonly root-owned but writable (sticky bit): creating a
    # user-owned intermediate directory under it must not move the anchor.
    base = Path("/tmp")
    if not base.is_dir() or not os.access(base, os.W_OK | os.X_OK):
        pytest.skip("requires a writable /tmp directory")
    newbase = base / f".scout-prelock-anchor-test-{os.getpid()}-{time.time_ns()}"
    target = newbase / "nested" / "data"
    anchor_before = data_lock_module._precreation_anchor(target)
    prelock_path = anchor_before / data_lock_module._prelock_name(target, anchor_before)
    created_dirs: list[Path] = []
    first = DataDirLock(target)
    try:
        first.acquire()
        assert first._prelock_path == prelock_path
        assert prelock_path.is_file()
        assert anchor_before != newbase

        newbase.mkdir()
        created_dirs.append(newbase)
        assert data_lock_module._precreation_anchor(target) == anchor_before
        data_lock_module._ACTIVE_LOCKS.pop(target, None)
        second = DataDirLock(target)
        with pytest.raises(DataDirectoryLockedError):
            second.acquire()
        assert not second.held
        assert prelock_path.is_file()

        nested = newbase / "nested"
        nested.mkdir()
        created_dirs.append(nested)
        assert data_lock_module._precreation_anchor(target) == anchor_before
        data_lock_module._ACTIVE_LOCKS.pop(target, None)
        with pytest.raises(DataDirectoryLockedError):
            DataDirLock(target).acquire()
        assert prelock_path.is_file()
    finally:
        first.release()
        for directory in reversed(created_dirs):
            try:
                directory.rmdir()
            except OSError:
                pass
    assert not prelock_path.exists()


def test_precreation_lock_concurrent_intermediate_parent_race(tmp_path: Path) -> None:
    import scout.security.data_lock as data_lock_module

    base = tmp_path / "race-base"
    base.mkdir()
    target = base / "one" / "two" / "data"
    prelock_path = _precreation_lock_path(target)
    holders: list[DataDirLock] = []
    failures: list[BaseException] = []
    ready = threading.Event()
    go = threading.Event()
    parents_created = threading.Event()

    def owner() -> None:
        lock = DataDirLock(target)
        try:
            lock.acquire()
        except BaseException as exc:  # pragma: no cover - asserted below
            failures.append(exc)
            ready.set()
            parents_created.set()
            return
        holders.append(lock)
        ready.set()
        assert go.wait(5.0)
        (base / "one" / "two").mkdir(parents=True, exist_ok=True)
        parents_created.set()

    def contender() -> None:
        assert ready.wait(5.0)
        assert go.wait(5.0)
        assert parents_created.wait(5.0)
        try:
            DataDirLock(target).acquire()
        except DataDirectoryLockedError:
            failures.append(DataDirectoryLockedError(target))
        else:  # pragma: no cover - asserted below
            failures.append(AssertionError("second owner acquired the target"))

    with ThreadPoolExecutor(max_workers=3) as pool:
        owner_future = pool.submit(owner)
        contender_future = pool.submit(contender)
        assert ready.wait(5.0)
        data_lock_module._ACTIVE_LOCKS.pop(target, None)
        go.set()
        owner_future.result(timeout=5.0)
        contender_future.result(timeout=5.0)
    try:
        assert len(holders) == 1
        assert len(failures) == 1
        assert isinstance(failures[0], DataDirectoryLockedError)
    finally:
        for holder in holders:
            holder.release()
    assert not prelock_path.exists()


def test_data_lock_rejects_unsafe_lock_file_and_tightens_permissions(
    tmp_path: Path,
) -> None:
    import stat

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("not-a-lock", encoding="utf-8")
    lock_path = data_dir / ".scout-lock"
    lock_path.symlink_to(outside)
    with pytest.raises(DataDirectoryLockedError):
        DataDirLock(data_dir).acquire()
    assert outside.read_text(encoding="utf-8") == "not-a-lock"

    lock_path.unlink()
    lock_path.write_text("", encoding="utf-8")
    lock_path.chmod(0o644)
    lock = DataDirLock(data_dir)
    lock.acquire()
    try:
        assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600
    finally:
        lock.release()


def test_data_lock_reentrant_maintenance_reuses_held_lock_via_alias(tmp_path: Path) -> None:
    data_dir = tmp_path / "maintenance-data"
    data_dir.mkdir()
    alias = tmp_path / "maintenance-alias"
    alias.symlink_to(data_dir, target_is_directory=True)
    lock = DataDirLock(data_dir)
    lock.acquire()
    lock.acquire()
    try:
        with lock.maintenance():
            with data_dir_lock(alias) as first_reused:
                assert first_reused is lock
                with data_dir_lock(data_dir) as second_reused:
                    assert second_reused is lock
        with pytest.raises(DataDirectoryLockedError):
            with data_dir_lock(alias):
                pass
    finally:
        lock.release()
        lock.release()
    assert not lock.held


def test_simultaneous_first_time_startups_have_single_owner(tmp_path: Path) -> None:
    data_dir = tmp_path / "first-start"
    barrier = threading.Barrier(2)
    services: list[ScoutService] = []
    errors: list[BaseException] = []

    def start() -> None:
        barrier.wait(3.0)
        try:
            services.append(
                ScoutService(
                    data_dir=data_dir,
                    provider=DemoProvider(),
                    token="test-token",
                    auto_prune=False,
                )
            )
        except BaseException as exc:  # pragma: no cover - asserted below
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(start) for _ in range(2)]
        for future in futures:
            future.result(timeout=5.0)
    try:
        assert len(services) == 1
        assert len(errors) == 1
        assert isinstance(errors[0], DataDirectoryLockedError)
    finally:
        for service in services:
            service.close()


def test_close_waits_for_blocking_mutation_before_releasing_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "close-mutation"
    service = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    entered = threading.Event()
    release = threading.Event()
    original_create = service.manager.create_case

    def slow_create(**kwargs: Any) -> Any:
        entered.set()
        assert release.wait(5.0)
        return original_create(**kwargs)

    monkeypatch.setattr(service.manager, "create_case", slow_create)
    outcome: dict[str, Any] = {}

    def create() -> None:
        outcome["case"] = service.create_case(
            title="Blocked mutation",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )

    worker = threading.Thread(target=create, daemon=True)
    worker.start()
    assert entered.wait(3.0)
    close_thread = threading.Thread(target=service.close, daemon=True)
    close_thread.start()
    time.sleep(0.1)
    assert close_thread.is_alive()
    assert service.data_lock.held is True
    with pytest.raises(DataDirectoryLockedError):
        ScoutService(
            data_dir=data_dir,
            provider=DemoProvider(),
            token="test-token",
            auto_prune=False,
        )
    release.set()
    worker.join(timeout=3.0)
    close_thread.join(timeout=3.0)
    assert not close_thread.is_alive()
    assert service.data_lock.held is False
    assert "case" in outcome

    reopened = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        assert reopened.get_case(outcome["case"].id).id == outcome["case"].id
    finally:
        reopened.close()


def test_close_during_restore_aborts_swap_and_releases_lock_after(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scout.backup as backup_module

    data_dir = tmp_path / "close-restore"
    service = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    old_case_id = _create_case(service, "Old restore case")
    archive = tmp_path / "restore.zip"
    service.create_backup_archive(archive)
    app = create_app(service)

    started = threading.Event()
    release = threading.Event()

    def slow_restore(
        archive_path: Path, data_dir_arg: Path, *, overwrite: bool = False
    ) -> dict[str, Any]:
        started.set()
        assert release.wait(5.0)
        return {
            "restored_files": 0,
            "skipped_files": 0,
            "case_ids": [],
            "config_files": [],
        }

    monkeypatch.setattr(backup_module, "restore_backup", slow_restore)

    async def scenario() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            task = asyncio.create_task(
                client.post("/api/restore", headers=HEADERS, content=archive.read_bytes())
            )
            await asyncio.wait_for(asyncio.to_thread(started.wait, 3.0), timeout=4.0)
            health = await client.get("/api/health")
            assert health.status_code == 503
            close_thread = threading.Thread(target=service.close, daemon=True)
            close_thread.start()
            await asyncio.sleep(0.1)
            assert service.data_lock.held is True
            with pytest.raises(DataDirectoryLockedError):
                ScoutService(
                    data_dir=data_dir,
                    provider=DemoProvider(),
                    token="test-token",
                    auto_prune=False,
                )
            release.set()
            response = await asyncio.wait_for(task, timeout=5.0)
            assert response.status_code == 503
            await asyncio.to_thread(close_thread.join, 3.0)
            assert not close_thread.is_alive()
            assert service.data_lock.held is False
            assert service._restoring is False

    try:
        asyncio.run(scenario())
    finally:
        release.set()
        service.close()

    reopened = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        assert reopened.get_case(old_case_id).id == old_case_id
    finally:
        reopened.close()


def test_begin_restore_waits_for_run_due_watchlists_tick(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = ScoutService(
        data_dir=tmp_path / "scheduler-tick",
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        service.create_watchlist(
            name="Tick gate",
            selector="@demo",
            question="Anything changed?",
            interval_seconds=None,
        )
        entered = threading.Event()
        release = threading.Event()
        original_run = service.run_watchlist

        def slow_run(watchlist_id: str, *, background: bool = False) -> dict[str, Any]:
            entered.set()
            assert release.wait(5.0)
            return original_run(watchlist_id, background=background)

        monkeypatch.setattr(service, "run_watchlist", slow_run)
        tick_done = threading.Event()
        tick_errors: list[BaseException] = []

        def run_tick() -> None:
            try:
                service.run_due_watchlists(background=True)
            except BaseException as exc:  # pragma: no cover - asserted below
                tick_errors.append(exc)
            finally:
                tick_done.set()

        tick = threading.Thread(target=run_tick, daemon=True)
        tick.start()
        assert entered.wait(3.0)
        restore_started = threading.Event()
        restore_done = threading.Event()

        def run_restore() -> None:
            restore_started.set()
            service.begin_restore()
            service.finish_restore()
            restore_done.set()

        restorer = threading.Thread(target=run_restore, daemon=True)
        restorer.start()
        time.sleep(0.15)
        assert restore_started.is_set()
        assert not restore_done.is_set()
        assert not tick_done.is_set()
        release.set()
        tick.join(timeout=3.0)
        restorer.join(timeout=3.0)
        assert not tick.is_alive()
        assert not restorer.is_alive()
        assert not tick_errors
        assert restore_done.is_set()
    finally:
        release.set() if "release" in locals() else None
        service.close()


def test_writers_are_gated_during_restore(tmp_path: Path) -> None:
    service = ScoutService(
        data_dir=tmp_path / "writer-gate",
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        case_id = _create_case(service, "Writer gate case")
        service.begin_restore()
        outcomes: dict[str, Any] = {}

        def team_add() -> None:
            member, _token = service.add_team_member("Blocked Member", Role.VIEWER)
            outcomes["team"] = member["id"]

        def reload() -> None:
            outcomes["reload"] = service.reload_gateway()

        def report() -> None:
            outcomes["report"] = service.build_report(case_id, record_event=True)

        def backup() -> None:
            outcomes["backup"] = service.create_backup_archive(tmp_path / "blocked.zip")

        def verify() -> None:
            outcomes["verify"] = service.verify_data()

        threads = [
            threading.Thread(target=fn, daemon=True)
            for fn in (team_add, reload, report, backup, verify)
        ]
        for thread in threads:
            thread.start()
        time.sleep(0.15)
        assert all(thread.is_alive() for thread in threads)
        service.finish_restore()
        for thread in threads:
            thread.join(timeout=5.0)
            assert not thread.is_alive()
        assert {"team", "reload", "report", "backup", "verify"} <= set(outcomes)
        assert outcomes["verify"]["ok"] is True
    finally:
        service.close()


def test_live_backup_uses_consistent_sqlite_snapshot_without_sidecars(
    tmp_path: Path,
) -> None:
    data_dir = tmp_path / "live-backup"
    service = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        case_id = _create_case(service, "Live backup case")
        store = service.manager.get_store(case_id)
        stop = threading.Event()
        errors: list[BaseException] = []

        def writer() -> None:
            try:
                index = 0
                while not stop.is_set():
                    store.append_event(
                        EventType.ANALYST_DECISION,
                        Actor.ANALYST,
                        {"index": index, "note": "concurrent append"},
                    )
                    if index % 3 == 0:
                        conn = store._connection()
                        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                    index += 1
                    time.sleep(0.005)
            except BaseException as exc:  # pragma: no cover - asserted below
                errors.append(exc)

        writer_thread = threading.Thread(target=writer, daemon=True)
        writer_thread.start()
        archives: list[Path] = []
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                archive = tmp_path / f"live-{len(archives)}.zip"
                service.create_backup_archive(archive)
                with zipfile.ZipFile(archive) as zf:
                    names = zf.namelist()
                assert not any(name.endswith(("-wal", "-shm", "-journal")) for name in names)
                archives.append(archive)
                if len(archives) >= 3:
                    break
                time.sleep(0.02)
        finally:
            stop.set()
            writer_thread.join(timeout=3.0)
        assert not errors
        for index, archive in enumerate(archives):
            target = tmp_path / f"restored-{index}"
            restore_backup(archive, target, overwrite=True)
            verified = verify_data_dir(target)
            assert verified["ok"] is True
            assert verified["cases"][0]["chain_valid"] is True
    finally:
        service.close()


def test_restore_rejects_sidecar_only_archives_without_touching_data(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    case_dir = target / "cases" / "case_existing"
    case_dir.mkdir(parents=True)
    db = case_dir / "case.sqlite"
    original = _valid_sqlite_bytes(tmp_path / "original.sqlite", "original")
    db.write_bytes(original)

    wal_only = tmp_path / "wal-only.zip"
    _zip_files(wal_only, {"data/cases/case_existing/case.sqlite-wal": b"stale-wal"})
    with pytest.raises(ValueError, match="sidecar"):
        restore_backup(wal_only, target, overwrite=True)
    assert db.read_bytes() == original
    assert not (case_dir / "case.sqlite-wal").exists()

    mixed = tmp_path / "mixed.zip"
    _zip_files(
        mixed,
        {
            "data/cases/case_existing/case.sqlite": original,
            "data/cases/case_existing/case.sqlite-wal": b"stale-wal",
        },
    )
    with pytest.raises(ValueError, match="sidecar"):
        restore_backup(mixed, target, overwrite=True)
    assert db.read_bytes() == original


def test_restore_rejects_invalid_database_member_before_mutation(tmp_path: Path) -> None:
    target = tmp_path / "target"
    marker = target / "cases" / "case_existing" / "case.sqlite"
    marker.parent.mkdir(parents=True)
    original = _valid_sqlite_bytes(tmp_path / "original.sqlite", "original")
    marker.write_bytes(original)

    invalid = tmp_path / "invalid-db.zip"
    _zip_files(
        invalid,
        {
            "data/cases/case_new/case.sqlite": b"this is not sqlite",
            "data/cases/case_new/extra.txt": b"payload",
        },
    )
    with pytest.raises(ValueError, match="invalid case database"):
        restore_backup(invalid, target, overwrite=True)
    assert marker.read_bytes() == original
    assert not (target / "cases" / "case_new").exists()
    assert not list(target.glob(".restore-staging-*"))


def test_legacy_migration_requires_lock_and_invalidates_cached_stores(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)
    data_dir = tmp_path / "legacy-lock"
    manager = StoreManager(data_dir)
    case = manager.create_case(
        title="Legacy case",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )
    cached = manager.get_store(case.id)
    db_path = data_dir / "cases" / case.id / "case.sqlite"
    _to_legacy_raw_key(db_path, "legacy-pass")
    assert cached.closed is False

    older = StoreManager(data_dir, passphrase="legacy-pass")
    lock_entered = threading.Event()
    lock_release = threading.Event()

    def hold_lock() -> None:
        with data_dir_lock(data_dir):
            lock_entered.set()
            lock_release.wait(5.0)

    holder = threading.Thread(target=hold_lock, daemon=True)
    holder.start()
    assert lock_entered.wait(3.0)
    try:
        with pytest.raises(DataDirectoryLockedError):
            open_database(db_path, "legacy-pass")
    finally:
        lock_release.set()
        holder.join(timeout=3.0)

    before_bytes = db_path.read_bytes()
    # Verification must not migrate the legacy key or mutate the database.
    monkeypatch.setenv("SCOUT_DB_PASSPHRASE", "legacy-pass")
    verified = verify_data_dir(data_dir)
    assert verified["ok"] is False
    assert db_path.read_bytes() == before_bytes
    monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)

    migrated = open_database(db_path, "legacy-pass")
    try:
        row = migrated.execute(
            "SELECT data_json FROM case_info WHERE id = ?", (case.id,)
        ).fetchone()
        assert row is not None and "Legacy case" in row[0]
    finally:
        migrated.close()
    assert cached.closed is True
    assert manager._stores == {}
    assert not list(db_path.parent.glob(".case.sqlite.*.tmp"))
    reopened = older.get_store(case.id)
    try:
        assert reopened.verify_event_chain() is True
    finally:
        older.close()
        manager.close()


def test_verify_during_restore_is_serialized_and_closes_stores(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scout.backup as backup_module
    import scout.store.case_store as case_store_module

    data_dir = tmp_path / "verify-restore"
    service = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    case_id = _create_case(service, "Verify case")
    archive = tmp_path / "restore.zip"
    service.create_backup_archive(archive)
    app = create_app(service)
    started = threading.Event()
    release = threading.Event()

    def slow_restore(
        archive_path: Path, data_dir_arg: Path, *, overwrite: bool = False
    ) -> dict[str, Any]:
        started.set()
        assert release.wait(5.0)
        return {
            "restored_files": 0,
            "skipped_files": 0,
            "case_ids": [],
            "config_files": [],
        }

    monkeypatch.setattr(backup_module, "restore_backup", slow_restore)

    async def scenario() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            restore_task = asyncio.create_task(
                client.post("/api/restore", headers=HEADERS, content=archive.read_bytes())
            )
            await asyncio.wait_for(asyncio.to_thread(started.wait, 3.0), timeout=4.0)
            verify_task = asyncio.create_task(client.get("/api/verify", headers=HEADERS))
            await asyncio.sleep(0.1)
            assert not verify_task.done()
            release.set()
            restore_response = await asyncio.wait_for(restore_task, timeout=5.0)
            verify_response = await asyncio.wait_for(verify_task, timeout=5.0)
            assert restore_response.status_code == 200
            assert verify_response.status_code == 200
            assert verify_response.json()["ok"] is True

    try:
        asyncio.run(scenario())
    finally:
        release.set()
        service.close()

    # Standalone verification leaves no live open stores/managers behind.
    report = verify_data_dir(data_dir)
    assert report["ok"] is True
    assert report["case_count"] == 1
    for store in list(case_store_module._LIVE_STORES):
        try:
            if store.db_path.resolve().is_relative_to(data_dir):
                assert store.closed is True
        except Exception:
            continue
    reopened = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        assert reopened.get_case(case_id).id == case_id
    finally:
        reopened.close()


def test_restore_success_does_not_restart_stopped_scheduler(tmp_path: Path) -> None:
    service = ScoutService(
        data_dir=tmp_path / "scheduler-state",
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        service.watchlist_scheduler_interval = 0.05
        service.start_watchlist_scheduler(0.05)
        assert service.watchlist_scheduler_running is True
        service.stop_watchlist_scheduler()
        assert service.watchlist_scheduler_running is False

        service.begin_restore()
        service.finish_restore()
        assert service.watchlist_scheduler_running is False
        assert service._restore_previous_scheduler_interval is None
        assert service._restore_scheduler_was_running is False
        assert service._restore_auto_prune_was_running is False

        # A scheduler that was running before restore is restarted as before.
        service.start_watchlist_scheduler(0.05)
        assert service.watchlist_scheduler_running is True
        service.begin_restore()
        service.finish_restore()
        assert service.watchlist_scheduler_running is True
    finally:
        service.close()


def test_mcp_reload_rolls_back_gateway_and_config_on_post_swap_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _FakeGateway()
    service = ScoutService(
        data_dir=tmp_path / "mcp-post-swap",
        provider=DemoProvider(),
        gateway=fake,  # type: ignore[arg-type]
        token="test-token",
        auto_prune=False,
    )
    try:
        valid = MCPServerConfig(
            id="fixture",
            command=sys.executable,
            args=["-m", "scout.mcp_fixture.server"],
            sandbox=SandboxMode.DIRECT,
        )
        original_config_path = service.mcp_config_store.path
        old_gateway = service.gateway
        monkeypatch.setattr(
            service,
            "get_mcp_config",
            lambda: (_ for _ in ()).throw(RuntimeError("post-swap health failure")),
        )
        with pytest.raises(RuntimeError, match="post-swap health failure"):
            service.save_mcp_server(valid)
        assert service.gateway is old_gateway
        assert fake.closed == 0
        assert not original_config_path.exists()

        # Rollback file-write failures are logged and surfaced cleanly.
        logged: list[tuple[str, str]] = []

        def fake_log(level: str, event: str, **fields: Any) -> dict[str, Any]:
            logged.append((level, event))
            return {}

        monkeypatch.setattr(service.diagnostics, "log", fake_log)

        def fail_write(*args: Any, **kwargs: Any) -> None:
            raise OSError("simulated rollback write failure")

        monkeypatch.setattr("scout.runtime.service.secure_write_text", fail_write)
        with pytest.raises(RuntimeError, match="rollback"):
            service._restore_mcp_config_text("previous config")
        assert ("error", "mcp_config_rollback_failed") in logged
    finally:
        service.close()


def test_health_returns_503_when_degraded_and_operator_default_matches_docs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = ScoutService(
        data_dir=tmp_path / "health-degraded",
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    client = TestClient(create_app(service))
    try:
        healthy = client.get("/api/health")
        assert healthy.status_code == 200
        assert healthy.json()["ready"] is True
        service.data_dir.chmod(0o500)
        try:
            degraded = client.get("/api/health")
            assert degraded.status_code == 503
            payload = degraded.json()
            assert payload["ready"] is False
            assert payload["status"] == "degraded"
            assert {"status", "ready", "service", "version", "schema_version"} <= set(payload)
        finally:
            service.data_dir.chmod(0o700)
        service.begin_restore()
        try:
            restoring = client.get("/api/health")
            assert restoring.status_code == 503
            assert restoring.json()["ready"] is False
        finally:
            service.finish_restore()
    finally:
        client.close()
        service.close()

    from scout.mcp_server import server as mcp_server

    monkeypatch.delenv(mcp_server.OPERATOR_ENV, raising=False)
    assert mcp_server._operator() == "mcp-operator"
