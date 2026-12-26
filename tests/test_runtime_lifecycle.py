from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from scout.api.app import create_app
from scout.backup import create_backup, restore_backup
from scout.cli import main as cli_main
from scout.domain.events import EventType
from scout.domain.policy import AutonomyMode
from scout.providers.base import LLMProvider, LLMResponse, ProviderUsage
from scout.providers.demo import DemoProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime.engine import RunEngine
from scout.runtime.service import ScoutService, _ServiceGatewayProxy
from scout.security.data_lock import DataDirectoryLockedError
from scout.store.case_store import decrypt_data_dir, encrypt_data_dir
from scout.store.models import ApprovalStatus, RunStatus
from scout.tools.gateway import MCPGateway, MCPServerConfig, SandboxMode, ToolCallResult


def _create_case(service: ScoutService, title: str = "Lifecycle case") -> str:
    case = service.create_case(
        title=title,
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )
    return case.id


class BlockingProvider(LLMProvider):
    name = "blocking"
    model = "blocking-v1"

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self.closed = False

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

    def close(self) -> None:
        self.closed = True


def test_data_lock_blocks_second_service_and_maintenance_flows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data_dir = tmp_path / "data"
    service = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        case_id = _create_case(service)
        with pytest.raises(DataDirectoryLockedError):
            ScoutService(
                data_dir=data_dir,
                provider=DemoProvider(),
                token="test-token",
            )
        archive = tmp_path / "backup.zip"
        with pytest.raises(DataDirectoryLockedError):
            create_backup(data_dir, archive)
        with pytest.raises(DataDirectoryLockedError):
            restore_backup(archive, data_dir)
        with pytest.raises(DataDirectoryLockedError):
            encrypt_data_dir(data_dir, "passphrase")
        with pytest.raises(DataDirectoryLockedError):
            decrypt_data_dir(data_dir, "passphrase")

        monkeypatch.setenv("SCOUT_DB_PASSPHRASE", "passphrase")
        assert cli_main(["encrypt", "--data-dir", str(data_dir), "--yes"]) == 1
        assert "Error:" in capsys.readouterr().err
        assert cli_main(["backup", str(archive), "--data-dir", str(data_dir)]) == 1
        assert "Error:" in capsys.readouterr().err
        assert cli_main(["prune", "--yes", "--data-dir", str(data_dir)]) == 1
        assert "Error:" in capsys.readouterr().err
        assert cli_main(["init", "--data-dir", str(data_dir)]) == 1
        assert "Error:" in capsys.readouterr().err
        assert cli_main(["serve", "--data-dir", str(data_dir), "--port", "0"]) == 1
        assert "Error:" in capsys.readouterr().err
        assert (
            cli_main(
                [
                    "restore",
                    str(archive),
                    "--data-dir",
                    str(data_dir),
                    "--overwrite",
                ]
            )
            == 1
        )
        assert "Error:" in capsys.readouterr().err
        monkeypatch.delenv("SCOUT_DB_PASSPHRASE", raising=False)

        # The running service's own backup route reuses its held lock.
        from fastapi.testclient import TestClient

        client = TestClient(create_app(service))
        try:
            response = client.get("/api/backup", headers={"X-Scout-Token": "test-token"})
            assert response.status_code == 200, response.text
            archive.write_bytes(response.content)
        finally:
            client.close()
        assert service.get_case(case_id).id == case_id
    finally:
        service.close()

    assert service.data_lock.held is False
    # The lock is released after close: maintenance and a new service work.
    report = create_backup(data_dir, archive)
    assert report["files"] > 0
    reopened = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        assert reopened.data_lock.held is True
        assert reopened.get_case(case_id).id == case_id
    finally:
        reopened.close()


def test_close_cancels_joins_blocked_worker_and_releases_lock(tmp_path: Path) -> None:
    data_dir = tmp_path / "shutdown"
    provider = BlockingProvider()
    service = ScoutService(
        data_dir=data_dir,
        provider=provider,
        token="test-token",
        auto_prune=False,
    )
    service._shutdown_timeout = 0.2
    try:
        case_id = _create_case(service)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=2,
            background=True,
        )
        assert provider.entered.wait(3.0)
        started = time.monotonic()
        service.close()
        elapsed = time.monotonic() - started
        assert elapsed < 1.5
        assert provider.closed is True
        assert service.data_lock.held is False
    finally:
        provider.release.set()

    reopened = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        current = reopened.get_run(case_id, run.id)
        assert current.status is RunStatus.CANCELLED
        store = reopened.manager.get_store(case_id)
        assert store.verify_event_chain() is True
    finally:
        reopened.close()
    # Idempotent close and late worker return do not raise or reopen writes.
    time.sleep(0.05)
    service.close()


def test_watchlist_scheduler_background_dedupe_and_stops_on_shutdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCOUT_WATCHLIST_INTERVAL_SECONDS", "0.05")
    provider = BlockingProvider()
    service = ScoutService(
        data_dir=tmp_path / "scheduler",
        provider=provider,
        token="test-token",
        auto_prune=False,
    )
    service._shutdown_timeout = 0.2
    try:
        watchlist = service.create_watchlist(
            name="Background watch",
            selector="@demo",
            question="Anything changed?",
            interval_seconds=None,
        )
        assert service.watchlist_scheduler_running is True
        assert provider.entered.wait(3.0)
        first = service.run_due_watchlists(background=True)
        assert first["errors"] == []
        # The active background run deduplicates immediate scheduler ticks.
        second = service.run_due_watchlists(background=True)
        assert second["errors"] == []
        runs = service.list_watchlist_runs(watchlist.id)
        assert len(runs) == 1
        assert runs[0].status is RunStatus.RUNNING
        service.stop_watchlist_scheduler()
        assert service.watchlist_scheduler_running is False
    finally:
        provider.release.set()
        service.close()
    assert service.watchlist_scheduler_running is False
    assert service.data_lock.held is False


def test_cancel_during_wrap_up_does_not_overwrite_cancelled_status(tmp_path: Path) -> None:
    service_ref: dict[str, ScoutService] = {}
    case_ref: dict[str, str] = {}

    class CancelOnWrapUpProvider(LLMProvider):
        name = "cancel-wrapup"
        model = "cancel-wrapup-v1"

        def __init__(self) -> None:
            self.calls = 0

        def complete(
            self,
            messages: list[dict[str, str]],
            *,
            metadata: dict[str, Any] | None = None,
            response_schema: dict[str, Any] | None = None,
        ) -> LLMResponse:
            self.calls += 1
            if self.calls == 1:
                content = json.dumps(
                    {
                        "action": "record_gap",
                        "question": "Still missing?",
                        "reason": "Need more evidence",
                    }
                )
            else:
                run_id = str((metadata or {}).get("run_id") or "")
                service_ref["s"].cancel_run(case_ref["c"], run_id)
                content = '{"action":"finish","summary":"cancelled answer"}'
            return LLMResponse(
                provider=self.name,
                model=self.model,
                content=content,
                usage=ProviderUsage(input_tokens=1, output_tokens=1),
            )

    service = ScoutService(
        data_dir=tmp_path / "wrapup",
        provider=CancelOnWrapUpProvider(),
        token="test-token",
        auto_prune=False,
    )
    service_ref["s"] = service
    try:
        case_id = _create_case(service)
        case_ref["c"] = case_id
        run = service.start_run(case_id, mode=AutonomyMode.UNRESTRICTED, max_steps=1)
        assert run.status is RunStatus.CANCELLED
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        assert [event.type for event in events].count(EventType.RUN_COMPLETED) == 1
        assert not any(event.type is EventType.REPORT_GENERATED for event in events)
        assert store.verify_event_chain() is True
    finally:
        service.close()


def test_concurrent_approval_resolves_emit_one_decision_and_resume(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "@demo"},
            },
            {"action": "finish", "summary": "Done after approval."},
        ]
    )
    with ScoutService(
        data_dir=tmp_path / "approval-race",
        provider=provider,
        token="test-token",
        auto_prune=False,
    ) as service:
        case_id = _create_case(service)
        run = service.start_run(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6)
        assert run.status is RunStatus.AWAITING_APPROVAL
        approval = service.list_approvals(case_id, status=ApprovalStatus.PENDING)[0]
        barrier = threading.Barrier(2)

        def resolve() -> Any:
            barrier.wait(3.0)
            return service.resolve_approval(case_id, approval.id, approved=True, background=False)

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(resolve) for _ in range(2)]
            outcomes = []
            for future in futures:
                try:
                    outcomes.append(("ok", future.result(timeout=5.0)))
                except ValueError as exc:
                    outcomes.append(("error", str(exc)))
        assert [item[0] for item in outcomes].count("ok") == 1
        assert [item[0] for item in outcomes].count("error") == 1
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        assert [e.type for e in events].count(EventType.APPROVAL_RESOLVED) == 1
        assert [e.type for e in events].count(EventType.TOOL_CALL_APPROVED) == 1
        assert service.get_run(case_id, run.id).status is RunStatus.COMPLETED
        assert store.verify_event_chain() is True


def test_cancelled_run_is_not_resurrected_to_awaiting_approval(tmp_path: Path) -> None:
    with ScoutService(
        data_dir=tmp_path / "approval-cancel",
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    ) as service:
        case_id = _create_case(service)
        run = service.create_run_record(case_id, mode=AutonomyMode.RESTRICTED)
        store = service.manager.get_store(case_id)
        cancelled = service.cancel_run(case_id, run.id)
        assert cancelled.status is RunStatus.CANCELLED

        from scout.store.models import ApprovalRecord

        approval = ApprovalRecord(
            id="appr_pending",
            case_id=case_id,
            run_id=run.id,
            tool_id="fixture.active_probe",
            tool_name="active_probe",
        )
        paused, current = store.save_approval_and_pause_run(
            approval,
            run.id,
            {"pending_action": {"approval_id": approval.id}},
            allowed_run_statuses={RunStatus.RUNNING},
        )
        assert paused is False
        assert current is not None
        assert current.status is RunStatus.CANCELLED

        engine = RunEngine(store, DemoProvider(), MCPGateway([]))
        resumed = engine.execute(run.id)
        assert resumed.status is RunStatus.CANCELLED
        still = store.get_run(run.id)
        assert still is not None
        assert still.status is RunStatus.CANCELLED


def test_failed_background_run_appends_terminal_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = ScoutService(
        data_dir=tmp_path / "failed-background",
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        case_id = _create_case(service)

        def boom(cid: str, rid: str) -> Any:
            raise RuntimeError("engine crashed before terminal event")

        monkeypatch.setattr(service, "_execute_run", boom)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=2,
            background=True,
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            current = service.get_run(case_id, run.id)
            if current.status is not RunStatus.RUNNING:
                break
            time.sleep(0.01)
        store = service.manager.get_store(case_id)
        stored_run = store.get_run(run.id)
        assert stored_run is not None
        assert stored_run.status is RunStatus.FAILED
        assert "engine crashed" in (stored_run.error or "")
        terminal = [
            event
            for event in store.list_events(run_id=run.id)
            if event.type is EventType.RUN_COMPLETED
        ]
        assert len(terminal) == 1
        assert terminal[0].payload["status"] == "failed"
        assert store.verify_event_chain() is True
    finally:
        service.close()


def test_restore_hooks_quiesce_active_work_and_restart_scheduler(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source_dir = tmp_path / "restore-source"
    source = ScoutService(
        data_dir=source_dir,
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        restored_case = _create_case(source, title="Restored source case")
    finally:
        source.close()
    archive = tmp_path / "restore.zip"
    create_backup(source_dir, archive)

    monkeypatch.setenv("SCOUT_WATCHLIST_INTERVAL_SECONDS", "0.05")
    provider = BlockingProvider()
    target = ScoutService(
        data_dir=tmp_path / "restore-target",
        provider=provider,
        token="test-token",
        auto_prune=False,
    )
    target._shutdown_timeout = 0.2
    try:
        old_case = _create_case(target, title="Old target case")
        run = target.start_run(
            old_case,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=2,
            background=True,
        )
        assert provider.entered.wait(3.0)
        old_store = target.manager.get_store(old_case)
        assert not old_store.closed
        assert target.watchlist_scheduler_running is True

        target.begin_restore()
        assert old_store.closed
        assert target.manager._stores == {}
        assert target.watchlist_scheduler_running is False

        mutation_done = threading.Event()
        mutation_result: dict[str, Any] = {}

        def mutate() -> None:
            case = target.create_case(
                title="Created after restore",
                question="Post restore?",
                selector="@demo",
                scope="Synthetic fixture only",
                authorization="Synthetic fixture data",
            )
            mutation_result["case_id"] = case.id
            mutation_done.set()

        worker = threading.Thread(target=mutate, daemon=True)
        worker.start()
        time.sleep(0.05)
        assert not mutation_done.is_set()

        restore_backup(archive, target.data_dir, overwrite=True)
        target.finish_restore()
        assert mutation_done.wait(3.0)
        assert target.watchlist_scheduler_running is True
        cases = {case.id for case in target.list_cases()}
        assert restored_case in cases
        assert mutation_result["case_id"] in cases
        assert target.get_run(old_case, run.id).status is RunStatus.CANCELLED
    finally:
        provider.release.set()
        target.close()


def test_restore_reload_failure_rolls_back_service_refs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = ScoutService(
        data_dir=tmp_path / "restore-fail",
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        case_id = _create_case(service)
        old_gateway = service.gateway
        old_manager = service.manager
        service.begin_restore()

        def fail_reload() -> dict[str, Any]:
            raise ValueError("MCP reload failed: simulated")

        monkeypatch.setattr(service, "reload_gateway", fail_reload)
        with pytest.raises(ValueError, match="simulated"):
            service.finish_restore()
        assert service.gateway is old_gateway
        assert service.manager is old_manager
        assert service._restoring is False
        assert service.get_case(case_id).id == case_id
    finally:
        service.close()


def test_save_mcp_server_rolls_back_file_on_reload_failure_and_reload_keeps_gateway(
    tmp_path: Path,
) -> None:
    service = ScoutService(
        data_dir=tmp_path / "mcp-rollback",
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    try:
        config_path = service.mcp_config_store.path
        old_gateway = service.gateway
        broken = MCPServerConfig(
            id="broken",
            command="definitely-not-a-real-command",
            sandbox=SandboxMode.DIRECT,
        )
        with pytest.raises(ValueError, match="MCP reload failed"):
            service.save_mcp_server(broken)
        assert not config_path.exists()
        assert service.gateway is old_gateway

        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(ValueError, match="MCP reload failed"):
            service.reload_gateway()
        assert service.gateway is old_gateway
    finally:
        service.close()


class _ConcurrentFakeGateway:
    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self.active = 0
        self.max_active = 0
        self.closed = 0
        self._lock = threading.Lock()

    def connect(self) -> None:
        return None

    def list_manifests(self) -> list[Any]:
        return []

    def get_manifest(self, tool_id: str) -> Any:
        raise AssertionError("not used")

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> ToolCallResult:
        with self._lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        if tool_id == "fake.slow":
            self.entered.set()
            self.release.wait(5.0)
        time.sleep(0.05)
        with self._lock:
            self.active -= 1
        return ToolCallResult(
            tool_id=tool_id,
            tool_name=tool_id.split(".")[-1],
            server_id="fake",
            raw_text="{}",
            content_type="application/json",
            parsed_json={},
            duration_ms=1.0,
        )

    def health_snapshot(self) -> list[dict[str, Any]]:
        return []

    def close(self) -> None:
        self.closed += 1


def test_gateway_proxy_allows_concurrent_calls_and_defers_retired_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _ConcurrentFakeGateway()
    service = ScoutService(
        data_dir=tmp_path / "gateway-concurrency",
        provider=DemoProvider(),
        gateway=fake,  # type: ignore[arg-type]
        token="test-token",
        auto_prune=False,
    )
    try:
        proxy = _ServiceGatewayProxy(service)
        # Two calls may run concurrently (no service-wide call lock).
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(proxy.call_tool, "fake.one", {}),
                pool.submit(proxy.call_tool, "fake.two", {}),
            ]
            for future in futures:
                future.result(timeout=3.0)
        assert fake.max_active == 2

        monkeypatch.setattr(service.mcp_config_store, "load", lambda: [])
        slow = threading.Thread(target=lambda: proxy.call_tool("fake.slow", {}), daemon=True)
        slow.start()
        assert fake.entered.wait(3.0)
        started = time.monotonic()
        service.reload_gateway()
        assert time.monotonic() - started < 1.5
        assert fake.closed == 0
        fake.release.set()
        slow.join(timeout=3.0)
        assert not slow.is_alive()
        assert fake.closed == 1
    finally:
        fake.release.set()
        service.close()


def test_restore_during_sync_start_run_and_watchlist_is_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SCOUT_WATCHLIST_INTERVAL_SECONDS", raising=False)
    provider = BlockingProvider()
    service = ScoutService(
        data_dir=tmp_path / "restore-sync-start",
        provider=provider,
        token="test-token",
        auto_prune=False,
    )
    service._shutdown_timeout = 0.2
    try:
        case_id = _create_case(service)
        run_result: dict[str, Any] = {}

        def run_sync() -> None:
            try:
                run_result["run"] = service.start_run(
                    case_id,
                    mode=AutonomyMode.UNRESTRICTED,
                    max_steps=2,
                    background=False,
                )
            except BaseException as exc:
                run_result["error"] = type(exc).__name__

        thread = threading.Thread(target=run_sync, daemon=True)
        thread.start()
        assert provider.entered.wait(3.0)
        run_id = service.list_runs(case_id)[0].id
        started = time.monotonic()
        service.begin_restore()
        assert time.monotonic() - started < 1.5
        service.finish_restore()
        provider.release.set()
        thread.join(timeout=3.0)
        assert not thread.is_alive()
        assert service.get_run(case_id, run_id).status is RunStatus.CANCELLED
    finally:
        provider.release.set()
        service.close()

    watch_provider = BlockingProvider()
    watch_service = ScoutService(
        data_dir=tmp_path / "restore-sync-watchlist",
        provider=watch_provider,
        token="test-token",
        auto_prune=False,
    )
    watch_service._shutdown_timeout = 0.2
    try:
        watchlist = watch_service.create_watchlist(
            name="Restore watch",
            selector="@demo",
            question="Anything changed?",
            interval_seconds=60,
        )
        watch_result: dict[str, Any] = {}

        def run_watch() -> None:
            try:
                watch_result["outcome"] = watch_service.run_watchlist(
                    watchlist.id, background=False
                )
            except BaseException as exc:
                watch_result["error"] = type(exc).__name__

        watch_thread = threading.Thread(target=run_watch, daemon=True)
        watch_thread.start()
        assert watch_provider.entered.wait(3.0)
        started = time.monotonic()
        watch_service.begin_restore()
        assert time.monotonic() - started < 1.5
        watch_service.finish_restore()
        watch_provider.release.set()
        watch_thread.join(timeout=3.0)
        assert not watch_thread.is_alive()
        assert watch_service.get_watchlist(watchlist.id).last_run_status is RunStatus.CANCELLED
    finally:
        watch_provider.release.set()
        watch_service.close()


def test_restore_during_benchmark_compute_is_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scout.benchmarks.runner as benchmark_module

    started = threading.Event()
    release = threading.Event()

    def slow_benchmark() -> dict[str, Any]:
        started.set()
        assert release.wait(5.0)
        return {"tasks": [], "metrics": {"task_pass_rate": 1.0}}

    monkeypatch.setattr(benchmark_module, "run_benchmark", slow_benchmark)
    service = ScoutService(
        data_dir=tmp_path / "restore-benchmark",
        provider=DemoProvider(),
        token="test-token",
        auto_prune=False,
    )
    service._shutdown_timeout = 0.2
    try:
        result: dict[str, Any] = {}

        def run_benchmark() -> None:
            try:
                result["value"] = service.run_benchmark()
            except BaseException as exc:
                result["error"] = type(exc).__name__

        thread = threading.Thread(target=run_benchmark, daemon=True)
        thread.start()
        assert started.wait(3.0)
        began = time.monotonic()
        service.begin_restore()
        assert time.monotonic() - began < 1.5
        release.set()
        thread.join(timeout=1.5)
        assert not thread.is_alive()
        assert "error" not in result
        assert result["value"]["metrics"]["task_pass_rate"] == 1.0
        assert service.latest_benchmark_results() is None
        service.finish_restore()
    finally:
        release.set()
        service.close()
