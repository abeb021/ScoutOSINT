"""Local structured diagnostics log (separate from the authoritative event log)."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from .domain.base import utc_now
from .security.files import ensure_private_dir

MAX_LOG_BYTES = 1_000_000
_READ_BLOCK_BYTES = 64 * 1024


class LocalDiagnostics:
    """Bounded append-only local JSONL diagnostics log with no network/telemetry."""

    def __init__(self, path: Path, *, max_bytes: int = MAX_LOG_BYTES) -> None:
        if max_bytes < 128:
            raise ValueError("max_bytes must be at least 128")
        self.path = Path(path)
        self.max_bytes = max_bytes
        ensure_private_dir(self.path.parent)
        if not self.path.exists():
            try:
                self.path.touch(mode=0o600, exist_ok=True)
            except OSError:
                pass
        else:
            try:
                self.path.chmod(0o600)
            except OSError:
                pass
        self._lock = threading.Lock()

    def _append_locked(self, line_bytes: bytes) -> None:
        if len(line_bytes) > self.max_bytes:
            return
        try:
            size = self.path.stat().st_size
        except OSError:
            size = 0
        if size + len(line_bytes) <= self.max_bytes:
            fd = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            with os.fdopen(fd, "ab") as handle:
                handle.write(line_bytes)
            return
        keep = max(0, self.max_bytes - len(line_bytes))
        tail = b""
        if keep > 0 and self.path.exists():
            with self.path.open("rb") as handle:
                handle.seek(max(0, size - keep))
                tail = handle.read(keep)
            boundary = tail.find(b"\n")
            if boundary != -1:
                tail = tail[boundary + 1 :]
            elif size > keep:
                # Never keep a truncated partial JSON record.
                tail = b""
        data = tail + line_bytes
        fd, tmp_name = tempfile.mkstemp(
            dir=self.path.parent, prefix=".scout-log-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            os.replace(tmp_name, self.path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

    def log(self, level: str, event: str, **fields: Any) -> dict[str, Any]:
        record: dict[str, Any] = {
            "timestamp": utc_now().isoformat(),
            "level": level,
            "event": event,
            **fields,
        }
        line = json.dumps(record, sort_keys=True, default=str)
        line_bytes = (line + "\n").encode("utf-8")
        if len(line_bytes) > self.max_bytes:
            fallback = {
                "timestamp": record["timestamp"],
                "level": str(level)[:64],
                "event": str(event)[:200],
                "truncated": True,
            }
            line_bytes = (
                json.dumps(fallback, sort_keys=True, default=str) + "\n"
            ).encode("utf-8")
        with self._lock:
            self._append_locked(line_bytes)
        return record

    def _tail_bytes(self, max_lines: int) -> bytes:
        if not self.path.exists():
            return b""
        with self.path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            position = size
            chunks: list[bytes] = []
            newlines = 0
            target = max_lines + 1
            while position > 0 and newlines < target:
                read_size = min(_READ_BLOCK_BYTES, position)
                position -= read_size
                handle.seek(position)
                chunk = handle.read(read_size)
                chunks.append(chunk)
                newlines += chunk.count(b"\n")
            data = b"".join(reversed(chunks))
            if position > 0:
                boundary = data.find(b"\n")
                if boundary != -1:
                    data = data[boundary + 1 :]
            return data

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        if limit <= 0 or not self.path.exists():
            return []
        data = self._tail_bytes(limit)
        if not data:
            return []
        lines = data.decode("utf-8", errors="replace").splitlines()[-limit:]
        records: list[dict[str, Any]] = []
        for line in lines:
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                records.append(parsed)
        return records

    def line_count(self) -> int:
        if not self.path.exists():
            return 0
        count = 0
        last_byte = b""
        with self.path.open("rb") as handle:
            while True:
                chunk = handle.read(_READ_BLOCK_BYTES)
                if not chunk:
                    break
                count += chunk.count(b"\n")
                last_byte = chunk[-1:]
        if last_byte and last_byte != b"\n":
            count += 1
        return count

    def record_count(self, limit: int = 50) -> int:
        return len(self.recent(limit))
