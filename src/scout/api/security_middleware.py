"""ASGI guard middleware: trusted hosts, request-body limits, security headers."""

from __future__ import annotations

import json
import os
import re
import warnings
from typing import Any

DEFAULT_BODY_LIMIT = 5_000_000
BUNDLE_BODY_LIMIT = 64_000_000
DEFAULT_ATTACHMENT_LIMIT = 10_000_000

_DEFAULT_ALLOWED_HOSTS = frozenset({"localhost", "127.0.0.1", "[::1]", "testserver"})
_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-resource-policy", "same-origin"),
    ("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()"),
)
_DEFAULT_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
_ATTACHMENT_PATH_RE = re.compile(r"^/api/cases/[^/]+/attachments$")


def allowed_hosts_from_env() -> set[str]:
    raw = os.environ.get("SCOUT_ALLOWED_HOSTS")
    if raw is None or not raw.strip():
        return set(_DEFAULT_ALLOWED_HOSTS)
    parsed = {item.strip().lower().rstrip(".") for item in raw.split(",") if item.strip()}
    if "*" in parsed:
        parsed.discard("*")
        warnings.warn(
            "SCOUT_ALLOWED_HOSTS contains '*'; wildcard Host allowlisting is disabled. "
            "Host validation remains enabled.",
            RuntimeWarning,
            stacklevel=2,
        )
    return parsed or set(_DEFAULT_ALLOWED_HOSTS)


def _cache_control_for(path: str) -> str | None:
    is_api = path == "/api" or path.startswith("/api/")
    if not is_api:
        return None
    if path == "/api/media" or path.startswith("/api/media/"):
        return None
    return "no-store"


def _host_allowed(raw_host: str | None, allowed_hosts: set[str]) -> bool:
    if not raw_host or any(ch.isspace() or ord(ch) < 32 for ch in raw_host):
        return False
    candidate = raw_host.strip()
    if "/" in candidate or "\\" in candidate:
        return False
    if candidate.startswith("["):
        closing = candidate.find("]")
        if closing == -1:
            return False
        suffix = candidate[closing + 1 :]
        if suffix and not (suffix.startswith(":") and suffix[1:].isdigit()):
            return False
        host = candidate[: closing + 1]
    else:
        host_part, separator, port_part = candidate.partition(":")
        if separator and (not port_part.isdigit() or not 0 < int(port_part) <= 65535):
            return False
        host = host_part
    host = host.strip().lower().rstrip(".")
    for pattern in allowed_hosts:
        if host == pattern:
            return True
        if pattern.startswith("*.") and host.endswith(pattern[1:]):
            return True
    return False


def _attachment_body_limit() -> int:
    raw = os.environ.get("SCOUT_ATTACHMENT_MAX_BYTES", "").strip()
    configured = DEFAULT_ATTACHMENT_LIMIT
    if raw:
        try:
            value = int(raw)
        except ValueError:
            value = DEFAULT_ATTACHMENT_LIMIT
        if value > 0:
            configured = value
    return configured + 1_000_000


def body_limit_for(path: str, method: str) -> int:
    if path in {"/api/cases/import", "/api/restore"}:
        return BUNDLE_BODY_LIMIT
    if method == "POST" and _ATTACHMENT_PATH_RE.match(path):
        return _attachment_body_limit()
    return DEFAULT_BODY_LIMIT


def _inject_headers(
    raw_headers: list[tuple[bytes, bytes]],
    *,
    csp: str | None = None,
    cache_control: str | None = None,
) -> list[tuple[bytes, bytes]]:
    existing = {name.lower() for name, _ in raw_headers}
    headers = list(raw_headers)
    for name, value in _SECURITY_HEADERS:
        encoded_name = name.encode("ascii")
        if encoded_name not in existing:
            headers.append((encoded_name, value.encode("ascii")))
    if b"content-security-policy" not in existing:
        headers.append((b"content-security-policy", (csp or _DEFAULT_CSP).encode("ascii")))
    if cache_control is not None:
        headers = [(name, value) for name, value in headers if name.lower() != b"cache-control"]
        headers.append((b"cache-control", cache_control.encode("ascii")))
    return headers


class SecurityGuardMiddleware:
    """Enforce Host allowlist, cap request bodies, and add safe response headers."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        scope_headers = list(scope.get("headers") or [])
        header_map: dict[bytes, bytes] = {}
        for name, value in scope_headers:
            header_map.setdefault(name.lower(), value)
        raw_host = header_map.get(b"host", b"").decode("latin-1", errors="replace")
        path = str(scope.get("path") or "")
        if not _host_allowed(raw_host, allowed_hosts_from_env()):
            await self._send_error(send, 400, "invalid host header", path=path)
            return
        method = str(scope.get("method") or "GET").upper()
        limit = body_limit_for(path, method)
        raw_length = header_map.get(b"content-length")
        if raw_length is not None:
            try:
                declared = int(raw_length.decode("ascii", errors="strict"))
            except (UnicodeDecodeError, ValueError):
                await self._send_error(send, 400, "invalid Content-Length header", path=path)
                return
            if declared < 0:
                await self._send_error(send, 400, "invalid Content-Length header", path=path)
                return
            if declared > limit:
                await self._send_error(
                    send, 413, f"request body exceeds {limit} byte limit", path=path
                )
                return
        body = b""
        if method in {"POST", "PUT", "PATCH", "DELETE"} or (
            raw_length is not None and raw_length not in {b"", b"0"}
        ):
            chunks: list[bytes] = []
            total = 0
            while True:
                message = await receive()
                if message.get("type") == "http.disconnect":
                    return
                if message.get("type") != "http.request":
                    continue
                chunk = message.get("body", b"")
                if chunk:
                    total += len(chunk)
                    if total > limit:
                        await self._send_error(
                            send,
                            413,
                            f"request body exceeds {limit} byte limit",
                            path=path,
                        )
                        return
                    chunks.append(chunk)
                if not message.get("more_body", False):
                    break
            if len(chunks) == 1:
                body = chunks[0]
            elif chunks:
                body = b"".join(chunks)

        async def wrapped_send(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = _inject_headers(
                    list(message.get("headers") or []),
                    cache_control=_cache_control_for(path),
                )
                message = {**message, "headers": headers}
            await send(message)

        if body == b"" and method not in {"POST", "PUT", "PATCH", "DELETE"}:
            await self.app(scope, receive, wrapped_send)
            return
        replay_sent = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal replay_sent
            if not replay_sent:
                replay_sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            message = await receive()
            if isinstance(message, dict):
                return message
            return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, replay_receive, wrapped_send)

    async def _send_error(self, send: Any, status: int, detail: str, *, path: str = "") -> None:
        payload = json.dumps({"detail": detail}).encode("utf-8")
        headers = _inject_headers(
            [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode("ascii")),
            ],
            cache_control=_cache_control_for(path),
        )
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": headers,
            }
        )
        await send({"type": "http.response.body", "body": payload, "more_body": False})


__all__ = ["SecurityGuardMiddleware", "allowed_hosts_from_env", "body_limit_for"]
