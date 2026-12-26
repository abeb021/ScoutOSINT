from __future__ import annotations

import json
import os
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


def test_diagnostics_log_redacts_sensitive_values_before_persistence(tmp_path: Path) -> None:
    path = tmp_path / "logs" / "scout.jsonl"
    diagnostics = LocalDiagnostics(path)
    bearer_secret = "bearer-secret-token-xyz"
    api_secret = "sk-live-secret-xyz"
    query_secret = "query-secret-value-xyz"
    json_secret = "nested-json-secret-xyz"
    list_secret = "list-token-secret-xyz"
    exception_secret = "exception-api-key-secret-xyz"
    session_secret = "session-secret-value-xyz"
    passphrase_secret = "passphrase-secret-value-xyz"
    email = "analyst@example.com"
    phone = "+1-555-123-4567"

    record = diagnostics.log(
        "warning",
        "case_created",
        selector=email,
        selector_phone=phone,
        authorization=f"Bearer {bearer_secret}",
        api_key=api_secret,
        error=(f"upstream rejected Authorization: Bearer {bearer_secret}; api_key={api_secret}"),
        nested={
            "headers": {"Authorization": f"Bearer {bearer_secret}", "X-Trace": "keep-me"},
            "items": [
                {"token": list_secret},
                {"label": f"email {email}", "status": "ok"},
            ],
        },
        error_json=f'{{"password": "{json_secret}", "detail": "failed"}}',
        url=f"https://example.test/api?token={query_secret}&page=2",
        extra=(f"session_id={session_secret}; passphrase={passphrase_secret}"),
        safe_note="nothing sensitive here",
        count=7,
    )

    raw_text = path.read_text(encoding="utf-8")
    recent = diagnostics.recent(10)
    assert len(recent) == 1
    recent_text = json.dumps(recent)
    for text in (raw_text, recent_text, json.dumps(record)):
        for secret in (
            bearer_secret,
            api_secret,
            query_secret,
            json_secret,
            list_secret,
            exception_secret,
            session_secret,
            passphrase_secret,
            email,
            phone,
        ):
            assert secret not in text

    for marker in (
        "[REDACTED:email]",
        "[REDACTED:phone]",
        "[REDACTED:sensitive_field]",
        "[REDACTED:bearer_token]",
        "[REDACTED:api_key]",
        "[REDACTED:diagnostic_secret]",
    ):
        assert marker in raw_text
        assert marker in recent_text

    entry = recent[0]
    assert entry["event"] == "case_created"
    assert entry["level"] == "warning"
    assert entry["safe_note"] == "nothing sensitive here"
    assert entry["count"] == 7
    assert entry["selector"] == "[REDACTED:email]"
    assert entry["selector_phone"] == "[REDACTED:phone]"
    assert entry["authorization"] == "[REDACTED:sensitive_field]"
    assert entry["api_key"] == "[REDACTED:sensitive_field]"
    assert entry["nested"]["headers"]["Authorization"] == "[REDACTED:sensitive_field]"
    assert entry["nested"]["headers"]["X-Trace"] == "keep-me"
    assert entry["nested"]["items"][0]["token"] == "[REDACTED:sensitive_field]"
    assert entry["nested"]["items"][1]["label"] == "email [REDACTED:email]"
    assert entry["nested"]["items"][1]["status"] == "ok"
    assert "[REDACTED:api_key]" in entry["url"]
    assert "page=2" in entry["url"]
    assert "[REDACTED:api_key]" in entry["error_json"]
    assert "detail" in entry["error_json"]
    assert entry["extra"].count("[REDACTED:diagnostic_secret]") == 2

    diagnostics.log(
        "error",
        "failure",
        error=RuntimeError(f"call failed with api_key={exception_secret}"),
    )
    failure_text = path.read_text(encoding="utf-8")
    assert exception_secret not in failure_text
    assert "[REDACTED:api_key]" in failure_text


def test_diagnostics_redaction_preserves_bounds_and_bounds_large_fields(
    tmp_path: Path,
) -> None:
    path = tmp_path / "logs" / "scout.jsonl"
    diagnostics = LocalDiagnostics(path)
    secret = "bearer-secret-token-xyz"
    diagnostics.log(
        "info",
        "long",
        payload="x" * 9999,
        detail=f"Authorization: Bearer {secret}",
    )
    assert path.stat().st_size <= diagnostics.max_bytes
    raw_text = path.read_text(encoding="utf-8")
    assert secret not in raw_text
    entry = diagnostics.recent(10)[0]
    assert len(entry["payload"]) < 9999
    assert "[TRUNCATED]" in entry["payload"]
    assert "[REDACTED:bearer_token]" in entry["detail"]

    small_path = tmp_path / "small" / "scout.jsonl"
    small = LocalDiagnostics(small_path, max_bytes=256)
    small.log(
        "info",
        "many",
        detail=f"Bearer {secret}",
        nested={"api_key": "sk-live-secret-xyz"},
        payload="x" * 5000,
    )
    assert small_path.stat().st_size <= 256
    small_text = small_path.read_text(encoding="utf-8")
    assert secret not in small_text
    assert "sk-live-secret-xyz" not in small_text
    lines = small_text.splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["truncated"] is True
    assert small.recent(10)[0] == parsed


def test_diagnostics_compaction_is_amortized_after_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "logs" / "scout.jsonl"
    diagnostics = LocalDiagnostics(path, max_bytes=2048)
    replace_calls = 0
    real_replace = os.replace

    def counted_replace(src: str, dst: str) -> None:
        nonlocal replace_calls
        replace_calls += 1
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", counted_replace)
    for index in range(500):
        diagnostics.log("info", "event", index=index, payload="x" * 100)

    assert replace_calls > 0
    # Old behavior rewrote on nearly every post-cap line (~490 replacements).
    # Compacting to half-full then appending gives amortized O(N) I/O.
    assert replace_calls < 200
    assert path.stat().st_size <= diagnostics.max_bytes
    assert path.stat().st_mode & 0o777 == 0o600
    assert not list(path.parent.glob(".scout-log-*.tmp"))
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines
    parsed = [json.loads(line) for line in lines]
    assert parsed[-1]["index"] == 499
    assert [item["index"] for item in diagnostics.recent(len(parsed))] == [
        item["index"] for item in parsed
    ]
