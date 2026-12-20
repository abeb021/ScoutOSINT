"""Bounded JSON/HTTP request helpers for extended intel provider APIs."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import httpx

from .errors import IntelToolError
from .validation import DEFAULT_TIMEOUT, USER_AGENT

MAX_RESPONSE_BYTES = 2_000_000
_KEY_QUERY_RE = re.compile(r"(?i)([?&](?:key|apikey|api_key|token)=)([^&\s]+)")


def redact_secrets(text: str, secrets: list[str] | tuple[str, ...] = ()) -> str:
    value = _KEY_QUERY_RE.sub(r"\1***", text)
    for secret in secrets:
        if secret:
            value = value.replace(secret, "***")
    return value


@contextmanager
def client_scope(client: httpx.Client | None, timeout: float) -> Iterator[httpx.Client]:
    if timeout <= 0:
        raise IntelToolError("timeout must be positive")
    if client is not None:
        yield client
        return
    owned = httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": USER_AGENT},
    )
    try:
        yield owned
    finally:
        owned.close()


def request_bytes(
    client: httpx.Client | None,
    method: str,
    url: str,
    *,
    provider: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
    params: dict[str, str] | None = None,
    data: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    follow_redirects: bool = False,
    secrets: tuple[str, ...] = (),
    allow_redirects_handled: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    """Perform one bounded HTTP request and return (status, headers, body)."""

    if max_bytes <= 0:
        raise IntelToolError("max_bytes must be positive")
    request_headers = {"User-Agent": USER_AGENT}
    if headers:
        request_headers.update(headers)
    status = 0
    response_headers: dict[str, str] = {}
    body = bytearray()
    try:
        with client_scope(client, timeout) as http:
            with http.stream(
                method,
                url,
                params=params,
                data=data,
                headers=request_headers,
                timeout=timeout,
                follow_redirects=follow_redirects,
            ) as response:
                status = response.status_code
                response_headers = {key.lower(): value for key, value in response.headers.items()}
                declared = response_headers.get("content-length")
                if declared and declared.strip().isdigit() and int(declared) > max_bytes:
                    raise IntelToolError(f"{provider} response exceeded {max_bytes} byte limit")
                total = 0
                for chunk in response.iter_bytes():
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise IntelToolError(f"{provider} response exceeded {max_bytes} byte limit")
                    body.extend(chunk)
    except IntelToolError:
        raise
    except httpx.HTTPError as exc:
        detail = redact_secrets(str(exc), secrets)
        raise IntelToolError(f"{provider} request failed: {detail or type(exc).__name__}") from exc
    except OSError as exc:
        detail = redact_secrets(str(exc), secrets)
        raise IntelToolError(f"{provider} request failed: {detail or type(exc).__name__}") from exc
    if allow_redirects_handled and 300 <= status < 400:
        raise IntelToolError(f"{provider} returned unexpected redirect (HTTP {status})")
    return status, response_headers, bytes(body)


def parse_json_body(body: bytes, *, provider: str) -> Any:
    if not body:
        raise IntelToolError(f"{provider} returned an empty response")
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except (ValueError, UnicodeError) as exc:
        raise IntelToolError(f"{provider} returned invalid JSON") from exc


def parse_error_hint(body: bytes, *, secrets: tuple[str, ...] = ()) -> str:
    """Extract a short redacted error hint from a JSON or text response body."""

    if not body:
        return ""
    text = body[:4096].decode("utf-8", "replace").strip()
    if not text:
        return ""
    hint: Any = None
    try:
        payload = json.loads(text)
    except ValueError:
        hint = text
    else:
        if isinstance(payload, dict):
            for key in ("error", "message", "detail", "query_status", "status"):
                candidate = payload.get(key)
                if isinstance(candidate, str) and candidate.strip():
                    hint = candidate.strip()
                    break
                if isinstance(candidate, dict):
                    for nested in ("message", "error", "detail"):
                        value = candidate.get(nested)
                        if isinstance(value, str) and value.strip():
                            hint = value.strip()
                            break
                    if hint:
                        break
        elif isinstance(payload, str):
            hint = payload.strip()
    if not isinstance(hint, str) or not hint:
        return ""
    cleaned = " ".join(hint.split())
    cleaned = redact_secrets(cleaned, secrets)
    if len(cleaned) > 240:
        cleaned = cleaned[:240].rstrip() + "..."
    return cleaned
