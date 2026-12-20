from __future__ import annotations

import asyncio
import json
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
from scout.streaming import (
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
        return [
            event
            for event in events
            if event.seq > after_seq and event.run_id == run_id
        ]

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
            client.get("/api/cases/case_missing/events/stream", headers=HEADERS).status_code
            == 404
        )
        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
        case_id = case["id"]
        assert (
            client.get(f"/api/cases/{case_id}/events/stream", headers={}).status_code == 401
        )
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
        assert terminal_stream.headers["cache-control"] == "no-cache"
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
