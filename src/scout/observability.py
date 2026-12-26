"""Local structured diagnostics log (separate from the authoritative event log)."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .domain.base import utc_now
from .runtime.redaction import REDACTION_PRESETS, RedactionRule, Redactor
from .security.files import ensure_private_dir

MAX_LOG_BYTES = 1_000_000
MAX_FIELD_CHARS = 8_000
_READ_BLOCK_BYTES = 64 * 1024
_TRUNCATION_SUFFIX = "...[TRUNCATED]"
_MAX_SANITIZE_DEPTH = 20
_DIAGNOSTIC_PRESETS = ("secret", "pii_email", "pii_phone", "credit_card")

# The shared api_key rule already covers quoted JSON keys, URL query
# parameters, cookies, and token/authorization-style names. Diagnostics only
# add credential names that the shared rule does not recognize, avoiding
# overlapping patterns that would emit inconsistent markers.
_DIAGNOSTIC_EXTRA_RULES: tuple[RedactionRule, ...] = (
    RedactionRule(
        name="diagnostic_secret",
        pattern=(
            r"(?i)(?<![A-Za-z0-9_-])"
            r"[\"']?(?:passphrase|session[_-]?id|sessionid|signature|sig|"
            r"private[_-]?key|auth)[\"']?"
            r"\s*[:=]\s*[\"']?"
            r"(?!\[REDACTED:)[^\s\"'&,;}\]]+[\"']?"
        ),
    ),
)

_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "authorization",
        "proxy_authorization",
        "cookie",
        "set_cookie",
        "api_key",
        "apikey",
        "x_api_key",
        "x_scout_token",
        "key",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "passphrase",
        "session",
        "session_id",
        "sessionid",
        "signature",
        "sig",
    }
)
_SENSITIVE_FIELD_SUFFIXES = (
    "_secret",
    "_token",
    "_password",
    "_passwd",
    "_api_key",
    "_key",
)


def _is_sensitive_field(key: str) -> bool:
    normalized = key.strip().lower().replace("-", "_")
    if normalized in _SENSITIVE_FIELD_NAMES:
        return True
    return normalized.endswith(_SENSITIVE_FIELD_SUFFIXES)


def _build_diagnostics_redactor() -> Redactor:
    rules_by_name: dict[str, RedactionRule] = {}
    for preset in _DIAGNOSTIC_PRESETS:
        for rule in REDACTION_PRESETS[preset]:
            rules_by_name.setdefault(rule.name, rule)
    try:
        env_redactor = Redactor.from_env()
    except ValueError:
        env_rules: list[RedactionRule] = []
    else:
        env_rules = [
            RedactionRule(name=name, pattern=pattern.pattern)
            for name, pattern in env_redactor.rules
        ]
    for rule in env_rules:
        rules_by_name[rule.name] = rule
    for rule in _DIAGNOSTIC_EXTRA_RULES:
        rules_by_name.setdefault(rule.name, rule)
    return Redactor(list(rules_by_name.values()))


class LocalDiagnostics:
    """Bounded append-only local JSONL diagnostics log with no network/telemetry."""

    def __init__(
        self,
        path: Path,
        *,
        max_bytes: int = MAX_LOG_BYTES,
        redactor: Redactor | None = None,
    ) -> None:
        if max_bytes < 128:
            raise ValueError("max_bytes must be at least 128")
        self.path = Path(path)
        self.max_bytes = max_bytes
        self.redactor = redactor if redactor is not None else _build_diagnostics_redactor()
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
        # Compact down to roughly half the limit instead of trimming just
        # enough for one line. That leaves headroom for many cheap appends and
        # makes repeated post-cap logging amortized O(N) I/O rather than
        # rewriting a near-full file on every record.
        keep = max(0, self.max_bytes // 2 - len(line_bytes))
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
        fd, tmp_name = tempfile.mkstemp(dir=self.path.parent, prefix=".scout-log-", suffix=".tmp")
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

    def _sanitize_string(self, value: str) -> str:
        redacted, _ = self.redactor.redact(value)
        if len(redacted) > MAX_FIELD_CHARS:
            keep = max(0, MAX_FIELD_CHARS - len(_TRUNCATION_SUFFIX))
            redacted = redacted[:keep] + _TRUNCATION_SUFFIX
        return redacted

    def _sanitize_field(self, key: str, value: Any, depth: int) -> Any:
        if _is_sensitive_field(key) and value is not None and value != "":
            return "[REDACTED:sensitive_field]"
        return self._sanitize_value(value, depth)

    def _sanitize_mapping(self, value: Mapping[Any, Any], depth: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for raw_key, raw_value in value.items():
            key = self._sanitize_string(str(raw_key))
            result[key] = self._sanitize_field(str(raw_key), raw_value, depth + 1)
        return result

    def _sanitize_value(self, value: Any, depth: int = 0) -> Any:
        if depth > _MAX_SANITIZE_DEPTH:
            return "[TRUNCATED:max_depth]"
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            return self._sanitize_string(value)
        if isinstance(value, BaseException):
            return self._sanitize_string(f"{type(value).__name__}: {value}")
        if isinstance(value, Mapping):
            return self._sanitize_mapping(value, depth)
        if isinstance(value, (list, tuple, set, frozenset)):
            return [self._sanitize_value(item, depth + 1) for item in value]
        return self._sanitize_string(str(value))

    def log(self, level: str, event: str, **fields: Any) -> dict[str, Any]:
        timestamp = utc_now().isoformat()
        sanitized_level = self._sanitize_string(str(level))
        sanitized_event = self._sanitize_string(str(event))
        sanitized_fields: dict[str, Any] = {}
        for key, value in fields.items():
            field_key = self._sanitize_string(str(key))
            sanitized_fields[field_key] = self._sanitize_field(str(key), value, 1)
        record: dict[str, Any] = {
            "timestamp": timestamp,
            "level": sanitized_level,
            "event": sanitized_event,
            **sanitized_fields,
        }
        line = json.dumps(record, sort_keys=True, default=str)
        line_bytes = (line + "\n").encode("utf-8")
        if len(line_bytes) > self.max_bytes:
            fallback = {
                "timestamp": timestamp,
                "level": sanitized_level[:64],
                "event": sanitized_event[:200],
                "truncated": True,
            }
            line_bytes = (json.dumps(fallback, sort_keys=True, default=str) + "\n").encode("utf-8")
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
