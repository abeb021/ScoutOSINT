"""Opaque cursor pagination helpers for local API list endpoints."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Iterable, Sequence
from typing import Any

DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200


def validate_page_limit(
    limit: int | None,
    *,
    default: int = DEFAULT_PAGE_LIMIT,
    maximum: int = MAX_PAGE_LIMIT,
) -> int:
    """Validate an optional page size and apply the default when omitted."""

    if limit is None:
        return default
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > maximum:
        raise ValueError(f"limit must be between 1 and {maximum}")
    return limit


def encode_cursor(payload: dict[str, Any]) -> str:
    """Encode a JSON cursor payload as an opaque URL-safe token."""

    raw = json.dumps({"v": 1, **payload}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(cursor: str) -> dict[str, Any]:
    """Decode and validate an opaque pagination cursor."""

    if not isinstance(cursor, str) or not cursor.strip():
        raise ValueError("invalid cursor")
    token = cursor.strip()
    padding = "=" * (-len(token) % 4)
    try:
        raw = base64.urlsafe_b64decode((token + padding).encode("ascii"))
        payload = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError("invalid cursor") from exc
    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise ValueError("invalid cursor")
    return payload


def page_envelope(
    items: Sequence[Any],
    *,
    limit: int,
    next_cursor: str | None,
    has_more: bool,
) -> dict[str, Any]:
    """Build the standard paginated response envelope."""

    return {
        "items": list(items),
        "limit": limit,
        "has_more": has_more,
        "next_cursor": next_cursor,
    }


def paginate_by_key[T](
    items: Iterable[T],
    *,
    limit: int,
    cursor: str | None,
    key_func: Callable[[T], tuple[str, ...]],
    reverse: bool = False,
) -> tuple[list[T], str | None]:
    """Deterministically sort, cursor-filter, and slice in-memory records."""

    ordered = sorted(items, key=key_func, reverse=reverse)
    cursor_key: tuple[str, ...] | None = None
    if cursor is not None:
        payload = decode_cursor(cursor)
        raw_key = payload.get("key")
        if (
            not isinstance(raw_key, list)
            or not raw_key
            or not all(isinstance(part, str) for part in raw_key)
        ):
            raise ValueError("invalid cursor")
        cursor_key = tuple(raw_key)
    filtered: list[T] = []
    for item in ordered:
        item_key = key_func(item)
        if cursor_key is not None:
            if reverse:
                if not item_key < cursor_key:
                    continue
            elif not item_key > cursor_key:
                continue
        filtered.append(item)
    page = filtered[:limit]
    has_more = len(filtered) > limit
    next_cursor = encode_cursor({"key": list(key_func(page[-1]))}) if has_more and page else None
    return page, next_cursor
