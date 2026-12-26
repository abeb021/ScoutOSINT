from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Iterator
from contextlib import aclosing, contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.domain.base import Actor, utc_now
from scout.domain.events import EventEnvelope, EventType
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.store.models import RunRecord, RunStatus
from scout.streaming import (
    DEFAULT_EVENT_BATCH_LIMIT,
    CaseEventHub,
    format_sse_event,
    format_sse_heartbeat,
    sse_event_stream,
)

HEADERS = {"X-Scout-Token": "test-token"}
CASE_PAYLOAD = {
    "title": "Streaming case",
    "question": "Which profiles belong to @demo?",
    "selector": "@demo",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


@contextmanager
def make_env(tmp_path: Path) -> Iterator[tuple[TestClient, ScoutService]]:
    service = ScoutService(
        data_dir=tmp_path / f"stream-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client, service
    finally:
        client.close()
        service.close()


def _event(
    seq: int,
    *,
    event_type: EventType = EventType.NODE_ADDED,
    run_id: str | None = None,
    payload: dict[str, Any] | None = None,
) -> EventEnvelope:
    return EventEnvelope(
        id=f"evt_{seq}",
        case_id="case_1",
        run_id=run_id,
        seq=seq,
        type=event_type,
        actor=Actor.SYSTEM,
        timestamp=utc_now(),
        payload=payload or {},
    )


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


def _collect(gen: Any) -> list[str]:
    async def runner() -> list[str]:
        return [frame async for frame in gen]

    return asyncio.run(runner())


def _parse_frames(body: str) -> list[tuple[str, dict[str, Any]]]:
    frames: list[tuple[str, dict[str, Any]]] = []
    for block in body.split("\n\n"):
        if not block.strip():
            continue
        lines = block.splitlines()
        event_name = next(line[len("event: ") :] for line in lines if line.startswith("event: "))
        data_line = next(line[len("data: ") :] for line in lines if line.startswith("data: "))
        frames.append((event_name, json.loads(data_line)))
    return frames


def test_sse_generator_streams_heartbeats_and_times_out() -> None:
    clock = FakeClock()
    events = [_event(1), _event(2)]

    def fetch(after_seq: int, run_id: str | None) -> list[EventEnvelope]:
        assert run_id is None
        return [event for event in events if event.seq > after_seq]

    frames = _collect(
        sse_event_stream(
            fetch,
            after_seq=0,
            timeout_seconds=25.0,
            heartbeat_interval=10.0,
            poll_interval=1.0,
            clock=clock,
            sleep=clock.sleep,
        )
    )
    assert len([frame for frame in frames if frame.startswith("event: event")]) == 2
    heartbeats = [frame for frame in frames if frame.startswith("event: heartbeat")]
    assert len(heartbeats) >= 2
    assert heartbeats[0] == format_sse_heartbeat(2)
    assert frames[0] == format_sse_event(events[0])
    assert clock.now >= 25.0


def test_sse_generator_filters_run_and_stops_on_terminal_event() -> None:
    clock = FakeClock()
    events = [
        _event(1, run_id="run_a"),
        _event(2, event_type=EventType.RUN_COMPLETED, run_id="run_b", payload={"run_id": "run_b"}),
        _event(3, run_id="run_a"),
    ]

    def fetch(after_seq: int, run_id: str | None) -> list[EventEnvelope]:
        return [event for event in events if event.seq > after_seq and event.run_id == run_id]

    frames = _collect(
        sse_event_stream(
            fetch,
            after_seq=0,
            run_id="run_b",
            timeout_seconds=60.0,
            clock=clock,
            sleep=clock.sleep,
        )
    )
    assert len(frames) == 1
    assert frames[0] == format_sse_event(events[1])
    assert clock.now == 0.0


def test_sse_generator_terminal_check_disconnect_and_validation() -> None:
    clock = FakeClock()

    def empty_fetch(after_seq: int, run_id: str | None) -> list[EventEnvelope]:
        return []

    frames = _collect(
        sse_event_stream(
            empty_fetch,
            timeout_seconds=60.0,
            terminal_check=lambda: True,
            clock=clock,
            sleep=clock.sleep,
        )
    )
    assert frames == []
    assert clock.now == 0.0

    calls = 0

    async def disconnected() -> bool:
        nonlocal calls
        calls += 1
        return calls >= 2

    frames = _collect(
        sse_event_stream(
            empty_fetch,
            timeout_seconds=60.0,
            poll_interval=1.0,
            clock=clock,
            sleep=clock.sleep,
            disconnected=disconnected,
        )
    )
    assert frames == []
    assert clock.now <= 1.0

    with pytest.raises(ValueError):
        _collect(sse_event_stream(empty_fetch, after_seq=-1))
    with pytest.raises(ValueError):
        _collect(sse_event_stream(empty_fetch, timeout_seconds=301.0))


def test_stream_endpoint_events_headers_auth_and_terminal_stop(tmp_path: Path) -> None:
    with make_env(tmp_path) as (client, service):
        assert (
            client.get("/api/cases/case_missing/events/stream", headers=HEADERS).status_code == 404
        )
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        assert client.get(f"/api/cases/{case_id}/events/stream", headers={}).status_code == 401
        assert (
            client.get(
                f"/api/cases/{case_id}/events/stream?timeout_seconds=301",
                headers=HEADERS,
            ).status_code
            == 400
        )
        assert (
            client.get(
                f"/api/cases/{case_id}/events/stream?after_seq=-1",
                headers=HEADERS,
            ).status_code
            == 400
        )
        assert (
            client.get(
                f"/api/cases/{case_id}/events/stream?run_id=run_missing",
                headers=HEADERS,
            ).status_code
            == 404
        )

        run = service.start_run(
            case_id,
            max_steps=8,
            background=False,
        )
        assert run.status.value == "completed"

        terminal_stream = client.get(
            f"/api/cases/{case_id}/events/stream?run_id={run.id}&timeout_seconds=5",
            headers=HEADERS,
        )
        assert terminal_stream.status_code == 200
        assert terminal_stream.headers["content-type"].startswith("text/event-stream")
        assert terminal_stream.headers["cache-control"] == "no-store"
        assert terminal_stream.headers["x-accel-buffering"] == "no"
        terminal_frames = _parse_frames(terminal_stream.text)
        assert terminal_frames
        assert all(name == "event" for name, _ in terminal_frames)
        assert all(data["run_id"] == run.id for _, data in terminal_frames)
        assert terminal_frames[-1][1]["type"] == "run_completed"

        timeout_stream = client.get(
            f"/api/cases/{case_id}/events/stream?after_seq=0&timeout_seconds=0.05",
            headers=HEADERS,
        )
        assert timeout_stream.status_code == 200
        timeout_frames = _parse_frames(timeout_stream.text)
        assert [data["seq"] for _, data in timeout_frames[:3]] == [1, 2, 3]
        assert timeout_frames[0][1]["type"] == "case_created"


def test_sse_generator_drains_bounded_batches_without_waiting() -> None:
    clock = FakeClock()
    events = [
        _event(
            seq,
            event_type=(EventType.RUN_COMPLETED if seq == 450 else EventType.NODE_ADDED),
            run_id="run_batch",
        )
        for seq in range(1, 451)
    ]
    fetch_limits: list[int] = []

    def fetch(after_seq: int, run_id: str | None) -> list[EventEnvelope]:
        assert run_id == "run_batch"
        batch = [event for event in events if event.seq > after_seq][:200]
        fetch_limits.append(len(batch))
        return batch

    async def should_not_wait(version: int, wait_seconds: float) -> None:
        raise AssertionError("generator waited before draining bounded batches")

    frames = _collect(
        sse_event_stream(
            fetch,
            after_seq=0,
            run_id="run_batch",
            timeout_seconds=10.0,
            batch_limit=200,
            event_version=lambda: 0,
            wait_for_change=should_not_wait,
            clock=clock,
            sleep=clock.sleep,
        )
    )
    assert len(frames) == 450
    assert fetch_limits == [200, 200, 50]
    assert json.loads(frames[-1].split("data: ", 1)[1])["seq"] == 450


def test_sse_generator_uses_event_notification_wait() -> None:
    clock = FakeClock()
    events: list[EventEnvelope] = []
    version = {"value": 0}
    wait_calls: list[tuple[int, float]] = []

    def fetch(after_seq: int, run_id: str | None) -> list[EventEnvelope]:
        return [event for event in events if event.seq > after_seq]

    async def wait_for_change(current_version: int, wait_seconds: float) -> None:
        wait_calls.append((current_version, wait_seconds))
        if len(wait_calls) == 1:
            events.append(_event(1))
            version["value"] += 1
            return
        clock.now += wait_seconds

    frames = _collect(
        sse_event_stream(
            fetch,
            after_seq=0,
            timeout_seconds=0.4,
            event_version=lambda: version["value"],
            wait_for_change=wait_for_change,
            clock=clock,
            sleep=clock.sleep,
        )
    )
    assert len(frames) == 1
    assert frames[0] == format_sse_event(events[0])
    assert wait_calls[0] == (0, 0.4)
    assert wait_calls[-1][0] == 1


def test_case_store_event_version_notifies_waiters_and_subscribers(tmp_path: Path) -> None:
    with make_env(tmp_path) as (_client, service):
        case = service.create_case(
            title="Notify case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        manager_version = service.manager.event_version(case.id)
        assert manager_version == store.event_version()
        assert service.case_event_version(case.id) == manager_version
        seen_versions: list[int] = []
        unsubscribe = service.subscribe_case_events(case.id, seen_versions.append)
        waiter_result: list[tuple[int, float]] = []

        def waiter() -> None:
            started = time.monotonic()
            new_version = store.wait_for_event_change(manager_version, 3.0)
            waiter_result.append((new_version, time.monotonic() - started))

        thread = threading.Thread(target=waiter)
        thread.start()
        time.sleep(0.05)
        store.append_event(EventType.USER_MESSAGE, Actor.ANALYST, {"content": "wake"})
        thread.join(timeout=3.0)
        unsubscribe()
        assert not thread.is_alive()
        assert waiter_result
        new_version, elapsed = waiter_result[0]
        assert new_version == manager_version + 1
        assert elapsed < 2.0
        assert seen_versions == [new_version]
        assert store.wait_for_event_change(new_version, 0.01) == new_version
        assert store.event_version() == new_version


def test_stream_endpoint_bounded_reads_and_indexed_terminal_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with make_env(tmp_path) as (client, service):
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        run = service.start_run(case_id, max_steps=8, background=False)
        assert run.status.value == "completed"
        store = service.manager.get_store(case_id)
        latest = store.latest_seq()
        list_limits: list[int | None] = []
        original_list = store.list_events
        original_terminal = store.has_terminal_event_for_run
        terminal_checks = 0

        def counting_list(
            *, after_seq: int = 0, run_id: str | None = None, limit: int | None = None
        ) -> Any:
            list_limits.append(limit)
            return original_list(after_seq=after_seq, run_id=run_id, limit=limit)

        def counting_terminal(run_id: str, event_types: Any) -> bool:
            nonlocal terminal_checks
            terminal_checks += 1
            return original_terminal(run_id, event_types)

        monkeypatch.setattr(store, "list_events", counting_list)
        monkeypatch.setattr(store, "has_terminal_event_for_run", counting_terminal)
        response = client.get(
            f"/api/cases/{case_id}/events/stream"
            f"?run_id={run.id}&after_seq={latest}&timeout_seconds=2",
            headers=HEADERS,
        )
        assert response.status_code == 200
        assert list_limits and all(limit == DEFAULT_EVENT_BATCH_LIMIT for limit in list_limits)
        assert terminal_checks == 1
        assert _parse_frames(response.text) == []


def test_stream_endpoint_terminal_fallback_for_null_run_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with make_env(tmp_path) as (client, service):
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        store = service.manager.get_store(case_id)
        run = RunRecord(
            id="run_legacy_terminal",
            case_id=case_id,
            status=RunStatus.FAILED,
            error="failed before terminal event",
        )
        store.save_run(run)
        terminal_event = store.append_event(
            EventType.RUN_COMPLETED,
            Actor.SYSTEM,
            {"run_id": run.id, "status": "failed", "error": run.error},
            run_id=None,
        )
        response = client.get(
            f"/api/cases/{case_id}/events/stream"
            f"?run_id={run.id}&after_seq={terminal_event.seq}&timeout_seconds=2",
            headers=HEADERS,
        )
        assert response.status_code == 200
        assert _parse_frames(response.text) == []


def test_stream_endpoint_wakes_on_append_and_health_stays_responsive(
    tmp_path: Path,
) -> None:
    with make_env(tmp_path) as (client, service):
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        store = service.manager.get_store(case_id)
        after = store.latest_seq()
        stream_opened = threading.Event()
        received: dict[str, Any] = {}
        stream_errors: list[BaseException] = []

        def stream_reader() -> None:
            try:
                with client.stream(
                    "GET",
                    f"/api/cases/{case_id}/events/stream?after_seq={after}&timeout_seconds=5",
                    headers=HEADERS,
                ) as response:
                    assert response.status_code == 200
                    stream_opened.set()
                    for line in response.iter_lines():
                        if line.startswith("data: "):
                            received["event"] = json.loads(line[6:])
                            return
            except BaseException as exc:  # pragma: no cover - surfaced by assertion
                stream_errors.append(exc)
                stream_opened.set()

        thread = threading.Thread(target=stream_reader)
        thread.start()
        try:
            assert stream_opened.wait(2.0)
            time.sleep(0.1)
            health_started = time.monotonic()
            health = client.get("/api/health")
            assert health.status_code == 200
            assert time.monotonic() - health_started < 1.0
            appended_at = time.monotonic()
            store.append_event(
                EventType.USER_MESSAGE,
                Actor.ANALYST,
                {"content": "wake stream"},
            )
            thread.join(timeout=3.0)
            assert not thread.is_alive()
            assert not stream_errors
            assert received["event"]["type"] == "user_message"
            assert time.monotonic() - appended_at < 1.5
        finally:
            if thread.is_alive():
                store.append_event(
                    EventType.USER_MESSAGE,
                    Actor.ANALYST,
                    {"content": "cleanup wake"},
                )
                thread.join(timeout=2.0)


def test_sse_generator_awaits_async_callbacks_and_applies_backpressure() -> None:
    clock = FakeClock()
    events = [_event(seq) for seq in range(1, 4)]
    fetch_calls: list[int] = []
    version_calls: list[int] = []

    async def fetch(after_seq: int, run_id: str | None) -> list[EventEnvelope]:
        fetch_calls.append(after_seq)
        return [event for event in events if event.seq > after_seq][:2]

    async def event_version() -> int:
        version_calls.append(1)
        return len(fetch_calls)

    async def terminal_check() -> bool:
        return False

    async def runner() -> None:
        async with aclosing(
            sse_event_stream(
                fetch,
                after_seq=0,
                timeout_seconds=10.0,
                terminal_check=terminal_check,
                event_version=event_version,
                batch_limit=2,
                clock=clock,
                sleep=clock.sleep,
            )
        ) as generator:
            first = await anext(generator)
            assert json.loads(first.split("data: ", 1)[1])["seq"] == 1
            assert fetch_calls == [0]
            assert len(version_calls) == 1
            # No second batch fetch happens while the consumer is paused.
            time.sleep(0.05)
            assert fetch_calls == [0]
            second = await anext(generator)
            assert json.loads(second.split("data: ", 1)[1])["seq"] == 2
            assert fetch_calls == [0]
            third = await anext(generator)
            assert json.loads(third.split("data: ", 1)[1])["seq"] == 3
            assert fetch_calls == [0, 2]

    asyncio.run(runner())

    terminal_calls: list[int] = []

    async def empty_fetch(after_seq: int, run_id: str | None) -> list[EventEnvelope]:
        return []

    async def stop_now() -> bool:
        terminal_calls.append(1)
        return True

    frames = _collect(
        sse_event_stream(
            empty_fetch,
            timeout_seconds=5.0,
            terminal_check=stop_now,
            clock=clock,
            sleep=clock.sleep,
        )
    )
    assert frames == []
    assert terminal_calls == [1]


def test_case_event_hub_wakes_waiters_on_multiple_event_loops() -> None:
    version = {"value": 0}
    subscribers: list[Any] = []

    def subscribe(callback: Any) -> Any:
        subscribers.append(callback)

        def unsubscribe() -> None:
            subscribers.remove(callback)

        return unsubscribe

    def emit(new_version: int) -> None:
        version["value"] = new_version
        for callback in list(subscribers):
            callback(new_version)

    async def create_hub() -> CaseEventHub:
        return CaseEventHub(
            event_version=lambda: version["value"],
            subscribe=subscribe,
        )

    # The hub is created on one event loop but waiters may live on others
    # (for example concurrent TestClient requests or embedded ASGI servers).
    hub = asyncio.run(create_hub())
    ready = [threading.Event(), threading.Event()]
    woke = [threading.Event(), threading.Event()]

    async def wait_for_event(index: int) -> None:
        ready[index].set()
        await hub.wait_for_change(0, 5.0)
        woke[index].set()

    def run_waiter(index: int) -> None:
        asyncio.run(wait_for_event(index))

    threads = [threading.Thread(target=run_waiter, args=(index,)) for index in range(2)]
    for thread in threads:
        thread.start()
    assert all(event.wait(2.0) for event in ready)
    deadline = time.monotonic() + 2.0
    while len(hub._waiters) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(hub._waiters) == 2
    emit(1)
    assert all(event.wait(2.0) for event in woke)
    for thread in threads:
        thread.join(timeout=2.0)
        assert not thread.is_alive()
    hub.close()


def test_stream_offloads_slow_list_events_for_multiple_clients_and_health(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with make_env(tmp_path) as (client, service):
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        store = service.manager.get_store(case_id)
        latest = store.latest_seq()
        original_list = store.list_events
        entered = threading.Event()

        def slow_list(
            *,
            after_seq: int = 0,
            run_id: str | None = None,
            limit: int | None = None,
        ) -> Any:
            entered.set()
            time.sleep(0.8)
            return original_list(after_seq=after_seq, run_id=run_id, limit=limit)

        monkeypatch.setattr(store, "list_events", slow_list)
        errors: list[BaseException] = []

        def reader() -> None:
            try:
                response = client.get(
                    f"/api/cases/{case_id}/events/stream?after_seq={latest}&timeout_seconds=0.1",
                    headers=HEADERS,
                )
                assert response.status_code == 200
            except BaseException as exc:  # pragma: no cover - surfaced by assertion
                errors.append(exc)

        threads = [threading.Thread(target=reader) for _ in range(3)]
        for thread in threads:
            thread.start()
        try:
            assert entered.wait(2.0)
            health_started = time.monotonic()
            health = client.get("/api/health")
            health_elapsed = time.monotonic() - health_started
            assert health.status_code == 200
            assert health_elapsed < 0.35
        finally:
            for thread in threads:
                thread.join(timeout=3.0)
                assert not thread.is_alive()
        assert not errors


def test_stream_offloads_initial_and_terminal_run_lookups(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with make_env(tmp_path) as (client, service):
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        run = service.start_run(case_id, max_steps=8, background=False)
        assert run.status.value == "completed"
        store = service.manager.get_store(case_id)
        latest = store.latest_seq()
        original_get_run = store.get_run
        original_terminal = store.has_terminal_event_for_run
        get_run_entered = [threading.Event(), threading.Event()]
        terminal_entered = threading.Event()
        get_run_calls = 0

        def slow_get_run(run_id: str) -> Any:
            nonlocal get_run_calls
            if get_run_calls < len(get_run_entered):
                get_run_entered[get_run_calls].set()
            get_run_calls += 1
            time.sleep(0.6)
            return original_get_run(run_id)

        def slow_terminal(run_id: str, event_types: Any) -> bool:
            terminal_entered.set()
            time.sleep(0.6)
            return original_terminal(run_id, event_types)

        monkeypatch.setattr(store, "get_run", slow_get_run)
        monkeypatch.setattr(store, "has_terminal_event_for_run", slow_terminal)
        errors: list[BaseException] = []

        def reader() -> None:
            try:
                response = client.get(
                    f"/api/cases/{case_id}/events/stream"
                    f"?run_id={run.id}&after_seq={latest}&timeout_seconds=5",
                    headers=HEADERS,
                )
                assert response.status_code == 200
                assert _parse_frames(response.text) == []
            except BaseException as exc:  # pragma: no cover - surfaced by assertion
                errors.append(exc)

        thread = threading.Thread(target=reader)
        thread.start()
        try:
            assert get_run_entered[0].wait(2.0)
            health_started = time.monotonic()
            health = client.get("/api/health")
            assert health.status_code == 200
            assert time.monotonic() - health_started < 0.4

            assert get_run_entered[1].wait(3.0)
            health_started = time.monotonic()
            health = client.get("/api/health")
            assert health.status_code == 200
            assert time.monotonic() - health_started < 0.4

            assert terminal_entered.wait(3.0)
            health_started = time.monotonic()
            health = client.get("/api/health")
            assert health.status_code == 200
            assert time.monotonic() - health_started < 0.4
        finally:
            thread.join(timeout=4.0)
            assert not thread.is_alive()
        assert not errors


def test_stream_shares_wakeups_and_terminal_cache_without_dropped_events(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with make_env(tmp_path) as (client, service):
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        store = service.manager.get_store(case_id)
        run = RunRecord(
            id="run_live_shared",
            case_id=case_id,
            status=RunStatus.RUNNING,
        )
        store.save_run(run)
        after = store.latest_seq()
        original_get_run = store.get_run
        get_run_count = 0

        def counting_get_run(run_id: str) -> Any:
            nonlocal get_run_count
            get_run_count += 1
            return original_get_run(run_id)

        monkeypatch.setattr(store, "get_run", counting_get_run)
        clients = 3
        opened = [threading.Event() for _ in range(clients)]
        results: list[list[dict[str, Any]]] = [[] for _ in range(clients)]
        errors: list[BaseException] = []

        def reader(index: int) -> None:
            try:
                with client.stream(
                    "GET",
                    f"/api/cases/{case_id}/events/stream"
                    f"?run_id={run.id}&after_seq={after}&timeout_seconds=10",
                    headers=HEADERS,
                ) as response:
                    assert response.status_code == 200
                    opened[index].set()
                    for line in response.iter_lines():
                        if line.startswith("data: "):
                            results[index].append(json.loads(line[6:]))
            except BaseException as exc:  # pragma: no cover - surfaced by assertion
                errors.append(exc)
                opened[index].set()

        threads = [threading.Thread(target=reader, args=(index,)) for index in range(clients)]
        for thread in threads:
            thread.start()
        try:
            for event in opened:
                assert event.wait(5.0)
            # One initial get_run per stream plus one shared terminal status lookup.
            deadline = time.monotonic() + 5.0
            while get_run_count < clients + 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            assert get_run_count == clients + 1
            time.sleep(0.1)
            assert get_run_count == clients + 1

            terminal_seq: list[int] = []

            def writer() -> None:
                for index in range(5):
                    store.append_event(
                        EventType.USER_MESSAGE,
                        Actor.ANALYST,
                        {"content": f"live {index}"},
                        run_id=run.id,
                    )
                terminal = store.append_event(
                    EventType.RUN_COMPLETED,
                    Actor.SYSTEM,
                    {"run_id": run.id, "status": "completed"},
                    run_id=run.id,
                )
                terminal_seq.append(terminal.seq)

            writer_thread = threading.Thread(target=writer)
            writer_thread.start()
            writer_thread.join(timeout=8.0)
            assert not writer_thread.is_alive()
            for thread in threads:
                thread.join(timeout=8.0)
                assert not thread.is_alive()
            assert terminal_seq
            expected_seqs = list(range(after + 1, terminal_seq[0] + 1))
            assert expected_seqs == list(range(after + 1, after + 7))
            for collected in results:
                assert [item["seq"] for item in collected] == expected_seqs
                assert collected[-1]["type"] == "run_completed"
        finally:
            if any(thread.is_alive() for thread in threads):
                try:
                    store.append_event(
                        EventType.RUN_CANCELLED,
                        Actor.SYSTEM,
                        {"run_id": run.id, "status": "cancelled"},
                        run_id=run.id,
                    )
                except Exception:
                    pass
                for thread in threads:
                    thread.join(timeout=2.0)
        assert not errors


def test_stream_exits_promptly_when_service_closes(tmp_path: Path) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"stream-close-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        store = service.manager.get_store(case_id)
        after = store.latest_seq()
        opened = threading.Event()
        done = threading.Event()
        errors: list[BaseException] = []

        def reader() -> None:
            try:
                with client.stream(
                    "GET",
                    f"/api/cases/{case_id}/events/stream?after_seq={after}&timeout_seconds=60",
                    headers=HEADERS,
                ) as response:
                    assert response.status_code == 200
                    opened.set()
                    for _ in response.iter_lines():
                        pass
            except BaseException as exc:  # pragma: no cover - surfaced by assertion
                errors.append(exc)
                opened.set()
            finally:
                done.set()

        thread = threading.Thread(target=reader)
        thread.start()
        try:
            assert opened.wait(2.0)
            time.sleep(0.1)
            assert service.stopping is False
            assert service.closed is False
            started = time.monotonic()
            service.close()
            assert done.wait(2.0), "SSE stream did not exit after service close"
            elapsed = time.monotonic() - started
            assert service.stopping is True
            assert service.closed is True
            assert elapsed < 1.5
            thread.join(timeout=1.0)
            assert not thread.is_alive()
        finally:
            if thread.is_alive():
                try:
                    store.append_event(
                        EventType.USER_MESSAGE,
                        Actor.ANALYST,
                        {"content": "cleanup wake"},
                    )
                except Exception:
                    pass
                thread.join(timeout=2.0)
        assert not errors
    finally:
        client.close()
        service.close()
