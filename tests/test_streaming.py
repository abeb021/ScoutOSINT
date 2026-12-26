from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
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
