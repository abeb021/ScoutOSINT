"""Filesystem cache wrapper for MCP tool calls (for reproducible live benchmarks)."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from ..domain.tools import ToolManifest
from .gateway import MCPGateway, ToolCallResult


class CachingMCPGateway:
    """Wrap an MCPGateway and cache raw tool outputs by tool_id + arguments."""

    def __init__(
        self,
        inner: MCPGateway,
        cache_dir: Path,
        *,
        use_cache: bool = True,
    ) -> None:
        self.inner = inner
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.use_cache = use_cache
        self._lock = threading.Lock()

    def _cache_path(self, tool_id: str, arguments: dict[str, Any]) -> Path:
        key_payload = json.dumps(
            {"tool_id": tool_id, "arguments": arguments},
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        digest = hashlib.sha256(key_payload.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def connect(self) -> None:
        self.inner.connect()

    def list_manifests(self) -> list[ToolManifest]:
        return self.inner.list_manifests()

    def get_manifest(self, tool_id: str) -> ToolManifest:
        return self.inner.get_manifest(tool_id)

    def health_snapshot(self) -> list[dict[str, Any]]:
        return self.inner.health_snapshot()

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> ToolCallResult:
        path = self._cache_path(tool_id, arguments)
        if self.use_cache:
            with self._lock:
                cached = None
                if path.exists():
                    try:
                        cached = json.loads(path.read_text(encoding="utf-8"))
                    except (json.JSONDecodeError, OSError):
                        cached = None
            if isinstance(cached, dict) and "raw_text" in cached:
                raw_text = str(cached["raw_text"])
                parsed: Any | None = None
                content_type = str(cached.get("content_type") or "text/plain")
                if content_type == "application/json":
                    try:
                        parsed = json.loads(raw_text)
                    except json.JSONDecodeError:
                        parsed = None
                return ToolCallResult(
                    tool_id=tool_id,
                    tool_name=str(cached.get("tool_name") or tool_id.split(".")[-1]),
                    server_id=str(cached.get("server_id") or "cache"),
                    raw_text=raw_text,
                    content_type=content_type,
                    parsed_json=parsed,
                    duration_ms=float(cached.get("duration_ms") or 0.0),
                    cached=True,
                )
        result = self.inner.call_tool(tool_id, arguments)
        payload = {
            "tool_id": result.tool_id,
            "tool_name": result.tool_name,
            "server_id": result.server_id,
            "raw_text": result.raw_text,
            "content_type": result.content_type,
            "duration_ms": result.duration_ms,
            "cached_at": time.time(),
        }
        tmp_path = path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        with self._lock:
            tmp_path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
            tmp_path.replace(path)
        return result

    def close(self) -> None:
        self.inner.close()

    def __enter__(self) -> CachingMCPGateway:
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
