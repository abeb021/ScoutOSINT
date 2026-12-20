"""Local structured diagnostics log (separate from the authoritative event log)."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from .domain.base import utc_now
from .security.files import ensure_private_dir


class LocalDiagnostics:
    """Append-only local JSONL diagnostics log with no network/telemetry."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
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

    def log(self, level: str, event: str, **fields: Any) -> dict[str, Any]:
        record: dict[str, Any] = {
            "timestamp": utc_now().isoformat(),
            "level": level,
            "event": event,
            **fields,
        }
        line = json.dumps(record, sort_keys=True, default=str)
        with self._lock:
            fd = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        return record

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        records: list[dict[str, Any]] = []
        for line in lines[-limit:]:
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
        with self.path.open("r", encoding="utf-8") as handle:
            return sum(1 for _ in handle)

    def record_count(self, limit: int = 50) -> int:
        return len(self.recent(limit))
