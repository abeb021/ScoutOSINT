"""Minimal stdio JSON-RPC MCP client/gateway with tool manifests and metadata."""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError
from pydantic import Field

from ..domain.base import NonEmptyStr, ScoutModel
from ..domain.tools import NoiseLevel, ToolClass, ToolCost, ToolManifest


class ToolGatewayError(RuntimeError):
    """Raised when an MCP server or tool call fails."""


class ToolNotFoundError(KeyError):
    """Raised when a requested tool is not registered."""


class ToolOverride(ScoutModel):
    tool_class: ToolClass | None = None
    noise_level: NoiseLevel | None = None
    auth_requirements: list[NonEmptyStr] = Field(default_factory=list)
    retention_notes: str | None = None
    description: str | None = None


class MCPServerConfig(ScoutModel):
    id: NonEmptyStr
    command: NonEmptyStr
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    tool_overrides: dict[str, ToolOverride] = Field(default_factory=dict)


@dataclass(frozen=True)
class ToolCallResult:
    tool_id: str
    tool_name: str
    server_id: str
    raw_text: str
    content_type: str
    parsed_json: Any | None
    duration_ms: float


def default_mcp_configs() -> list[MCPServerConfig]:
    """Return the built-in synthetic fixture MCP server configuration."""

    return [
        MCPServerConfig(
            id="fixture",
            command=sys.executable,
            args=["-m", "scout.mcp_fixture.server"],
        )
    ]


def load_mcp_configs(path: Path | None) -> list[MCPServerConfig]:
    """Load MCP server configs from JSON, falling back to the fixture server."""

    if path is None or not path.exists():
        return default_mcp_configs()
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw = raw.get("servers", [])
    configs = [MCPServerConfig.model_validate(item) for item in raw]
    if not configs:
        return default_mcp_configs()
    return configs


class _MCPServerProcess:
    def __init__(self, config: MCPServerConfig, timeout: float = 20.0) -> None:
        self.config = config
        self.timeout = timeout
        self._next_id = 1
        env: dict[str, str] = {}
        for key in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "VIRTUAL_ENV"):
            value = os.environ.get(key)
            if value:
                env[key] = value
        env.setdefault("LANG", "C.UTF-8")
        env.setdefault("LC_ALL", "C.UTF-8")
        env.update(config.env)
        try:
            self.proc = subprocess.Popen(
                [config.command, *config.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
                env=env,
            )
        except OSError as exc:
            raise ToolGatewayError(f"failed to start MCP server {config.id}: {exc}") from exc

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        notification: bool = False,
    ) -> dict[str, Any]:
        if self.proc.stdin is None or self.proc.stdout is None:
            raise ToolGatewayError(f"MCP server {self.config.id} has closed pipes")
        request_id = self._next_id
        self._next_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        if not notification:
            message["id"] = request_id
        try:
            self.proc.stdin.write(json.dumps(message, separators=(",", ":")) + "\n")
            self.proc.stdin.flush()
        except OSError as exc:
            raise ToolGatewayError(
                f"failed to write to MCP server {self.config.id}: {exc}"
            ) from exc
        if notification:
            return {}

        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ToolGatewayError(f"MCP server {self.config.id} timed out on {method}")
            readable, _, _ = select.select([self.proc.stdout], [], [], remaining)
            if not readable:
                raise ToolGatewayError(f"MCP server {self.config.id} timed out on {method}")
            line = self.proc.stdout.readline()
            if not line:
                raise ToolGatewayError(
                    f"MCP server {self.config.id} exited during {method} (code={self.proc.poll()})"
                )
            line = line.strip()
            if not line:
                continue
            try:
                response = json.loads(line)
            except json.JSONDecodeError:
                continue
            if response.get("id") != request_id:
                continue
            if "error" in response:
                error = response["error"]
                raise ToolGatewayError(
                    f"MCP server {self.config.id} error: {error.get('message', error)}"
                )
            result = response.get("result", {})
            return result if isinstance(result, dict) else {"result": result}

    def close(self) -> None:
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=2)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass


class MCPGateway:
    """Connect to configured MCP servers and expose a unified tool registry."""

    def __init__(
        self,
        configs: list[MCPServerConfig] | None = None,
        *,
        timeout: float = 20.0,
    ) -> None:
        self.configs = configs if configs is not None else default_mcp_configs()
        self.timeout = timeout
        self._processes: dict[str, _MCPServerProcess] = {}
        self._manifests: dict[str, ToolManifest] = {}
        self._tool_routes: dict[str, tuple[str, str]] = {}
        self._connected = False

    def connect(self) -> None:
        if self._connected:
            return
        for config in self.configs:
            process = _MCPServerProcess(config, timeout=self.timeout)
            self._processes[config.id] = process
            process.request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "scout", "version": "0.1.0"},
                },
            )
            process.request("notifications/initialized", notification=True)
            tools_result = process.request("tools/list", {})
            raw_tools = tools_result.get("tools", [])
            if not isinstance(raw_tools, list):
                raw_tools = []
            for raw_tool in raw_tools:
                if not isinstance(raw_tool, dict):
                    continue
                manifest = self._manifest_from_tool(config, raw_tool)
                self._manifests[manifest.id] = manifest
                self._tool_routes[manifest.id] = (config.id, manifest.name)
        self._connected = True

    def _manifest_from_tool(
        self, config: MCPServerConfig, raw_tool: dict[str, Any]
    ) -> ToolManifest:
        name = str(raw_tool.get("name", "")).strip()
        if not name:
            raise ToolGatewayError(f"tool without name on server {config.id}")
        override = config.tool_overrides.get(name)
        annotations = raw_tool.get("annotations", {})
        if not isinstance(annotations, dict):
            annotations = {}
        if override and override.tool_class is not None:
            tool_class = override.tool_class
        elif annotations.get("readOnlyHint") is True:
            tool_class = ToolClass.PASSIVE
        else:
            tool_class = ToolClass.ACTIVE
        if override and override.noise_level is not None:
            noise = override.noise_level
        elif tool_class is ToolClass.PASSIVE:
            noise = NoiseLevel.NONE
        elif annotations.get("destructiveHint") is True or annotations.get("openWorldHint") is True:
            noise = NoiseLevel.HIGH
        else:
            noise = NoiseLevel.MEDIUM
        description = raw_tool.get("description") or f"{name} from {config.id}"
        if override and override.description:
            description = override.description
        input_schema = raw_tool.get("inputSchema")
        if not isinstance(input_schema, dict):
            input_schema = {"type": "object"}
        explicit_output_schema = raw_tool.get("outputSchema")
        output_schema = (
            explicit_output_schema
            if isinstance(explicit_output_schema, dict)
            else {"type": "object"}
        )
        return ToolManifest(
            id=f"{config.id}.{name}",
            server_id=config.id,
            name=name,
            description=str(description),
            input_schema=input_schema,
            output_schema=output_schema,
            tool_class=tool_class,
            noise_level=noise,
            cost_model=ToolCost(),
            auth_requirements=override.auth_requirements if override else [],
            retention_notes=override.retention_notes if override else None,
            parser_version=f"{config.id}.{name}@0.1.0",
            output_validator=(
                "json-schema@2020-12" if isinstance(explicit_output_schema, dict) else "json@0.1.0"
            ),
        )

    def list_manifests(self) -> list[ToolManifest]:
        self.connect()
        return list(self._manifests.values())

    def get_manifest(self, tool_id: str) -> ToolManifest:
        self.connect()
        if tool_id not in self._manifests:
            raise ToolNotFoundError(f"unknown tool: {tool_id}")
        return self._manifests[tool_id]

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> ToolCallResult:
        self.connect()
        if tool_id not in self._manifests:
            raise ToolNotFoundError(f"unknown tool: {tool_id}")
        server_id, tool_name = self._tool_routes[tool_id]
        process = self._processes[server_id]
        started = time.monotonic()
        result = process.request(
            "tools/call",
            {"name": tool_name, "arguments": arguments},
        )
        duration_ms = (time.monotonic() - started) * 1000.0
        if result.get("isError") is True:
            raise ToolGatewayError(_extract_text(result) or f"tool {tool_id} returned an error")
        raw_text = _extract_text(result)
        parsed: Any | None = None
        content_type = "text/plain"
        try:
            parsed = json.loads(raw_text)
            content_type = "application/json"
        except (json.JSONDecodeError, TypeError):
            parsed = None
        validate_tool_output(self._manifests[tool_id], parsed)
        return ToolCallResult(
            tool_id=tool_id,
            tool_name=tool_name,
            server_id=server_id,
            raw_text=raw_text,
            content_type=content_type,
            parsed_json=parsed,
            duration_ms=duration_ms,
        )

    def close(self) -> None:
        for process in self._processes.values():
            process.close()
        self._processes.clear()
        self._manifests.clear()
        self._tool_routes.clear()
        self._connected = False

    def __enter__(self) -> MCPGateway:
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def validate_tool_output(manifest: ToolManifest, parsed_json: Any | None) -> None:
    """Validate JSON tool output against the manifest's output schema when available."""

    if parsed_json is None or not manifest.output_validator:
        return
    try:
        validator = Draft202012Validator(manifest.output_schema)
    except SchemaError as exc:
        raise ToolGatewayError(f"invalid output schema for {manifest.id}: {exc.message}") from exc
    try:
        validator.validate(parsed_json)
    except JsonSchemaValidationError as exc:
        raise ToolGatewayError(
            f"tool output validation failed for {manifest.id}: {exc.message}"
        ) from exc


def _extract_text(result: dict[str, Any]) -> str:
    content = result.get("content", [])
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
        return "\n".join(parts)
    return ""
