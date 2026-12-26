"""Server-sent event (SSE) streaming helpers for live case and run updates."""

from __future__ import annotations

import asyncio
import inspect
import json
import math
import threading
import time
from collections.abc import AsyncGenerator, Awaitable, Callable, Sequence
from typing import cast

from .domain.events import EventEnvelope, EventType

DEFAULT_STREAM_TIMEOUT = 60.0
MAX_STREAM_TIMEOUT = 300.0
DEFAULT_HEARTBEAT_INTERVAL = 10.0
DEFAULT_POLL_INTERVAL = 0.25
DEFAULT_FALLBACK_POLL_INTERVAL = 1.0
DEFAULT_EVENT_BATCH_LIMIT = 200

TERMINAL_EVENT_TYPES = frozenset({EventType.RUN_COMPLETED, EventType.RUN_CANCELLED})


async def _resolve[T](value: T | Awaitable[T]) -> T:
    """Await async callbacks while keeping synchronous callers supported."""

    if inspect.isawaitable(value):
        return await cast(Awaitable[T], value)
    return value


class CaseEventHub:
    """Share one store event subscription and version wake-ups per case.

    Multiple SSE clients can wait on the same hub instead of each subscribing
    and polling independently. Appends wake every registered waiter; each client
    still tracks its own ``after_seq`` cursor for exact ordering and duplicates.
    """

    def __init__(
        self,
        *,
        event_version: Callable[[], int],
        subscribe: Callable[[Callable[[int], None]], Callable[[], None]],
    ) -> None:
        self._lock = threading.Lock()
        self._version = 0
        self._closed = False
        self._waiters: set[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = set()
        self._unsubscribe = subscribe(self._on_event)
        self._observe_version(event_version())

    def _observe_version(self, version: int) -> None:
        with self._lock:
            if version > self._version:
                self._version = version

    def _on_event(self, version: int) -> None:
        with self._lock:
            if version <= self._version or self._closed:
                return
            self._version = version
        self._wake_waiters()

    def _wake_waiters(self) -> None:
        with self._lock:
            waiters = tuple(self._waiters)
        for loop, waiter in waiters:
            try:
                loop.call_soon_threadsafe(waiter.set)
            except RuntimeError:
                continue

    def current_version(self) -> int:
        with self._lock:
            return self._version

    async def wait_for_change(
        self,
        version: int,
        wait_seconds: float,
        *,
        stop_check: Callable[[], bool] | None = None,
        stop_poll_interval: float = 0.1,
    ) -> None:
        """Wait for a version change, timeout, or service stop."""

        if wait_seconds <= 0 or self.current_version() != version:
            return
        loop = asyncio.get_running_loop()
        waiter = asyncio.Event()
        entry = (loop, waiter)
        with self._lock:
            if self._closed:
                return
            self._waiters.add(entry)
        try:
            if self.current_version() != version:
                return
            deadline = loop.time() + wait_seconds
            while True:
                if waiter.is_set() or self.current_version() != version:
                    return
                if stop_check is not None and stop_check():
                    return
                remaining = deadline - loop.time()
                if remaining <= 0:
                    return
                timeout = remaining
                if stop_check is not None:
                    timeout = min(timeout, stop_poll_interval)
                try:
                    await asyncio.wait_for(waiter.wait(), timeout)
                except TimeoutError:
                    continue
        finally:
            with self._lock:
                self._waiters.discard(entry)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        try:
            self._unsubscribe()
        except Exception:
            pass
        self._wake_waiters()


def validate_stream_params(
    *,
    after_seq: int,
    timeout_seconds: float,
) -> tuple[int, float]:
    """Validate SSE stream cursor and timeout parameters."""

    if after_seq < 0:
        raise ValueError("after_seq must be >= 0")
    if (
        not math.isfinite(timeout_seconds)
        or timeout_seconds < 0
        or timeout_seconds > MAX_STREAM_TIMEOUT
    ):
        raise ValueError(f"timeout_seconds must be between 0 and {MAX_STREAM_TIMEOUT:g}")
    return after_seq, float(timeout_seconds)


def format_sse_event(event: EventEnvelope) -> str:
    """Serialize an event envelope as an SSE ``event`` frame."""

    return f"event: event\ndata: {event.model_dump_json()}\n\n"


def format_sse_heartbeat(seq: int) -> str:
    """Serialize a heartbeat SSE frame with the latest sequence number."""

    payload = json.dumps({"seq": seq}, separators=(",", ":"))
    return f"event: heartbeat\ndata: {payload}\n\n"


def _is_terminal_for_run(event: EventEnvelope, run_id: str | None) -> bool:
    if run_id is None or event.type not in TERMINAL_EVENT_TYPES:
        return False
    if event.run_id == run_id:
        return True
    return event.payload.get("run_id") == run_id


async def sse_event_stream(
    fetch_events: Callable[
        [int, str | None],
        Sequence[EventEnvelope] | Awaitable[Sequence[EventEnvelope]],
    ],
    *,
    after_seq: int = 0,
    run_id: str | None = None,
    timeout_seconds: float = DEFAULT_STREAM_TIMEOUT,
    terminal_check: Callable[[], bool | Awaitable[bool]] | None = None,
    heartbeat_interval: float = DEFAULT_HEARTBEAT_INTERVAL,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    fallback_poll_interval: float = DEFAULT_FALLBACK_POLL_INTERVAL,
    event_version: Callable[[], int | Awaitable[int]] | None = None,
    wait_for_change: Callable[[int, float], Awaitable[None]] | None = None,
    batch_limit: int | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    disconnected: Callable[[], Awaitable[bool]] | None = None,
) -> AsyncGenerator[str, None]:
    """Yield SSE frames for events after ``after_seq`` until terminal/timeout.

    The generator uses the supplied ``fetch_events(after_seq, run_id)`` callback
    (draining bounded batches when ``batch_limit`` is set), emits heartbeat frames
    roughly every ``heartbeat_interval`` seconds, and exits cleanly on client
    disconnect, timeout, or a terminal run event when ``run_id`` is supplied.

    When ``wait_for_change`` is provided the loop sleeps on event notifications
    (with ``fallback_poll_interval`` catching cross-process writes) instead of
    hot polling; otherwise it falls back to ``poll_interval`` polling.
    """

    validate_stream_params(after_seq=after_seq, timeout_seconds=timeout_seconds)
    started = clock()
    deadline = started + timeout_seconds
    last_heartbeat = started
    last_seq = after_seq
    try:
        while True:
            if disconnected is not None and await disconnected():
                return
            version = await _resolve(event_version()) if event_version is not None else None
            while True:
                batch = await _resolve(fetch_events(last_seq, run_id))
                batch_size = len(batch)
                if batch_size == 0:
                    break
                emitted = False
                for event in batch:
                    if event.seq <= last_seq:
                        continue
                    yield format_sse_event(event)
                    last_seq = event.seq
                    emitted = True
                    if _is_terminal_for_run(event, run_id):
                        return
                if not emitted:
                    break
                if batch_limit is None or batch_size < batch_limit:
                    break
            if terminal_check is not None and await _resolve(terminal_check()):
                return
            now = clock()
            if now >= deadline:
                return
            if now - last_heartbeat >= heartbeat_interval:
                yield format_sse_heartbeat(last_seq)
                last_heartbeat = now
                continue
            if disconnected is not None and await disconnected():
                return
            remaining = deadline - now
            until_heartbeat = max(0.0, heartbeat_interval - (now - last_heartbeat))
            if wait_for_change is not None:
                wait = min(fallback_poll_interval, remaining)
                if until_heartbeat > 0:
                    wait = min(wait, until_heartbeat)
                if wait > 0:
                    await wait_for_change(version if version is not None else 0, wait)
            else:
                wait = min(poll_interval, remaining)
                if until_heartbeat > 0:
                    wait = min(wait, until_heartbeat)
                if wait > 0:
                    await sleep(wait)
    except asyncio.CancelledError:
        return
