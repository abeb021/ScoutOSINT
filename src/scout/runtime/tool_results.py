"""Deterministic classification of MCP tool result payloads.

MCP servers can return a JSON-RPC success whose payload nevertheless reports a
provider failure (for example ``web_search`` returns ``{"results": [],
"errors": [...]}`` when every upstream search provider failed).  The runtime
must not present such a payload to the planner as a successful observation.

This module keeps that decision deterministic and testable:
- explicit ``error``/``errors`` (or failure status flags) with no usable result
  content -> ``error``;
- explicit errors alongside usable result content -> ``partial``;
- legitimate negative/empty results without failure markers (for example WHOIS
  ``found: false``) -> ``ok`` with a short note so it is not confused with a
  failed tool call.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal

ToolResultStatus = Literal["ok", "partial", "error"]

_MAX_ERROR_CHARS = 400
_MAX_NOTE_CHARS = 300

# Keys that describe the request/response envelope or an error rather than a
# usable result value.  Used both by error extraction and usable-content checks.
_METADATA_KEYS = frozenset(
    {
        "error",
        "errors",
        "query",
        "providers",
        "provider",
        "normalized_username",
        "normalized_query",
        "domain",
        "ip",
        "url",
        "target",
        "selector",
        "source",
        "synthetic",
        "found",
        "message",
        "note",
        "kind",
        "tool",
        "reason",
        "how_to_enable",
        "noise",
        "selectors_checked",
        "record_name",
        "record_type",
        "status",
        "status_code",
        "error_code",
        "errorCode",
        "detail",
        "details",
        "code",
        "type",
        "request_id",
        "success",
        "ok",
        "isError",
        "is_error",
        "http_status",
    }
)

# Failure markers besides top-level error/errors.
_BOOL_FAILURE_KEYS = ("success", "ok", "isError", "is_error")
_FAILURE_STATUS_VALUES = frozenset({"error", "failed", "failure", "unavailable"})


@dataclass(frozen=True)
class ToolResultClassification:
    status: ToolResultStatus
    error: str | None = None
    note: str | None = None


def _clip(value: str, limit: int) -> str:
    text = " ".join(value.split())
    if len(text) <= limit:
        return text
    if limit <= 1:
        return text[:limit]
    return text[: limit - 1].rstrip() + "…"


def _stringify(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, dict):
        for key in ("message", "error", "detail", "details", "title", "description", "code"):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
        try:
            return json.dumps(value, sort_keys=True, ensure_ascii=False)
        except (TypeError, ValueError):
            return str(value)
    if isinstance(value, list):
        parts = [_stringify(item) for item in value]
        return "; ".join(part for part in parts if part)
    return str(value).strip()


def _format_error_item(item: Any) -> str:
    if isinstance(item, dict):
        provider = (
            item.get("provider") or item.get("name") or item.get("tool") or item.get("source")
        )
        detail = ""

        for key in ("error", "message", "detail", "details", "reason"):
            value = item.get(key)
            text = _stringify(value)
            if text:
                detail = text
                break
        if not detail:
            detail = _stringify(item)
        provider_text = _stringify(provider)
        if provider_text and detail and provider_text.lower() not in detail.lower():
            return f"{provider_text}: {detail}"
        return detail or provider_text
    return _stringify(item)


def _prefix(prefix: str, text: str) -> str:
    return f"{prefix}: {text}" if prefix else text


def _collect_errors(payload: Any, *, prefix: str = "", depth: int = 0) -> list[str]:
    if depth > 5 or not isinstance(payload, dict):
        return []
    found: list[str] = []
    raw_error = payload.get("error")
    if raw_error not in (None, "", [], {}):
        text = _stringify(raw_error)
        if text:
            found.append(_prefix(prefix, text))
    raw_errors = payload.get("errors")
    if raw_errors not in (None, "", [], {}):
        if isinstance(raw_errors, list):
            for item in raw_errors:
                text = _format_error_item(item)
                if text:
                    found.append(_prefix(prefix, text))
        else:
            text = _format_error_item(raw_errors)
            if text:
                found.append(_prefix(prefix, text))
    for key in _BOOL_FAILURE_KEYS:
        if payload.get(key) is False:
            found.append(_prefix(prefix, f"{key}=false"))
    status = payload.get("status")
    if isinstance(status, str) and status.strip().lower() in _FAILURE_STATUS_VALUES:
        found.append(_prefix(prefix, f"status={status.strip()}"))
    for key, value in payload.items():
        if key in {"error", "errors"} or key in _BOOL_FAILURE_KEYS or key == "status":
            continue
        if isinstance(value, dict):
            found.extend(
                _collect_errors(
                    value,
                    prefix=f"{prefix}.{key}" if prefix else str(key),
                    depth=depth + 1,
                )
            )
    return found


def _summarize_errors(errors: list[str]) -> str:
    unique: list[str] = []
    seen: set[str] = set()
    for item in errors:
        cleaned = _clip(item, 200)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            unique.append(cleaned)
    if not unique:
        return "tool reported an unspecified error"
    shown = "; ".join(unique[:3])
    if len(unique) > 3:
        shown += f" (+{len(unique) - 3} more)"
    return _clip(shown, _MAX_ERROR_CHARS)


def _has_usable_content(value: Any, *, key: str | None = None, depth: int = 0) -> bool:
    """Return True when a payload carries any non-metadata result content."""

    if depth > 6:
        return False
    if isinstance(value, dict):
        for child_key, child_value in value.items():
            if child_key in {"error", "errors"}:
                continue
            if _has_usable_content(child_value, key=str(child_key), depth=depth + 1):
                return True
        return False
    if isinstance(value, list):
        if key in _METADATA_KEYS:
            return False
        return bool(value)
    if isinstance(value, str):
        if key in _METADATA_KEYS:
            return False
        return bool(value.strip())
    if isinstance(value, bool):
        return value and key not in _METADATA_KEYS
    if isinstance(value, (int, float)):
        return key not in _METADATA_KEYS
    return False


def _empty_collection_keys(payload: dict[str, Any]) -> list[str]:
    keys: list[str] = []
    for key, value in payload.items():
        if key in _METADATA_KEYS:
            continue
        if isinstance(value, (list, dict)) and not value:
            keys.append(str(key))
    return sorted(keys)


def classify_tool_result(
    raw_text: str,
    parsed_json: Any | None = None,
) -> ToolResultClassification:
    """Classify a tool result as ``ok``, ``partial``, or ``error``."""

    parsed = parsed_json
    if parsed is None:
        text = (raw_text or "").strip()
        if not text:
            return ToolResultClassification(status="error", error="tool returned an empty response")
        try:
            parsed = json.loads(text)
        except (json.JSONDecodeError, TypeError, ValueError):
            return ToolResultClassification(status="ok")
    if isinstance(parsed, dict):
        if not parsed:
            return ToolResultClassification(
                status="error", error="tool returned an empty JSON object"
            )
        errors = _collect_errors(parsed)
        if errors:
            summary = _summarize_errors(errors)
            if _has_usable_content(parsed):
                return ToolResultClassification(
                    status="partial",
                    error=summary,
                    note="partial result set returned alongside provider errors",
                )
            return ToolResultClassification(status="error", error=summary)
        if parsed.get("found") is False:
            note = "negative result (found=false)"
            message = parsed.get("message")
            if isinstance(message, str) and message.strip():
                note += f": {_clip(message, _MAX_NOTE_CHARS - len(note) - 2)}"
            return ToolResultClassification(status="ok", note=note)
        empty_keys = _empty_collection_keys(parsed)
        if empty_keys:
            shown = ", ".join(f"{key}=[]" for key in empty_keys[:4])
            if len(empty_keys) > 4:
                shown += f" (+{len(empty_keys) - 4} more)"
            return ToolResultClassification(
                status="ok",
                note=_clip(f"empty result set ({shown})", _MAX_NOTE_CHARS),
            )
        return ToolResultClassification(status="ok")
    return ToolResultClassification(status="ok")


__all__ = [
    "ToolResultClassification",
    "ToolResultStatus",
    "classify_tool_result",
]
