from __future__ import annotations

import json
from pathlib import Path

import pytest

from scout.observability import MAX_LOG_BYTES, LocalDiagnostics


def test_diagnostics_recent_returns_last_n_across_tail_reads(tmp_path: Path) -> None:
    diagnostics = LocalDiagnostics(tmp_path / "logs" / "scout.jsonl")
    for index in range(250):
        diagnostics.log("info", "event", index=index, payload="x" * 40)
    assert diagnostics.line_count() == 250
    recent = diagnostics.recent(7)
    assert [item["index"] for item in recent] == list(range(243, 250))
    assert diagnostics.record_count(7) == 7
    assert diagnostics.recent(0) == []
    assert len(diagnostics.recent(1000)) == 250


def test_diagnostics_log_is_bounded_and_preserves_valid_records(tmp_path: Path) -> None:
    path = tmp_path / "logs" / "scout.jsonl"
    diagnostics = LocalDiagnostics(path, max_bytes=600)
    for index in range(40):
        diagnostics.log("info", "event", index=index, payload="y" * 30)
    assert path.stat().st_size <= 600
    assert MAX_LOG_BYTES >= 600
    count = diagnostics.line_count()
    assert 0 < count < 40
    recent = diagnostics.recent(count)
    assert len(recent) == count
    assert recent[-1]["index"] == 39
    assert [item["index"] for item in recent] == list(range(39 - count + 1, 40))
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    assert len(raw_lines) == count
    for line in raw_lines:
        assert isinstance(json.loads(line), dict)


def test_diagnostics_oversized_record_is_truncated_to_valid_json(tmp_path: Path) -> None:
    path = tmp_path / "logs" / "scout.jsonl"
    diagnostics = LocalDiagnostics(path, max_bytes=256)
    record = diagnostics.log("info", "huge", payload="z" * 5000)
    assert record["payload"] == "z" * 5000
    assert path.stat().st_size <= 256
    recent = diagnostics.recent(10)
    assert len(recent) == 1
    assert recent[0]["truncated"] is True
    assert recent[0]["event"] == "huge"


def test_diagnostics_rejects_tiny_limit(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        LocalDiagnostics(tmp_path / "log.jsonl", max_bytes=10)
