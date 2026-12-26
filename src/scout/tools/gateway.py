"""Minimal stdio JSON-RPC MCP client/gateway with tool manifests and metadata."""

from __future__ import annotations

import json
import logging
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError
from pydantic import Field, model_validator

from .. import __version__
from ..domain.base import NonEmptyStr, ScoutModel
from ..domain.tools import NoiseLevel, RateLimit, ToolClass, ToolCost, ToolManifest
from ..security.sandbox import bubblewrap_mount_args, minimal_sandbox_env

_ENV_PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
MAX_MCP_RESPONSE_CHARS = 4_000_000
MAX_TOOL_OUTPUT_CHARS = 4_000_000
MAX_TOOL_ARGUMENT_CHARS = 1_000_000
DEFAULT_DOCKER_MEMORY_MB = 512
DEFAULT_DOCKER_PIDS_LIMIT = 128
DEFAULT_DOCKER_CPU_LIMIT = 1.0
_PROCESS_TERMINATE_TIMEOUT = 1.0
_PROCESS_KILL_TIMEOUT = 2.0
_CONTAINER_CLEANUP_TIMEOUT = 5.0
_READER_JOIN_TIMEOUT = 1.0
# Unsolicited stdio output must not be able to grow host memory without bound.
MCP_READER_QUEUE_MAX_LINES = 64
MCP_READER_QUEUE_MAX_BYTES = 4_000_000
_LOGGER = logging.getLogger(__name__)


class ToolGatewayError(RuntimeError):
    """Raised when an MCP server or tool call fails."""


class ToolNotFoundError(KeyError):
    """Raised when a requested tool is not registered."""


class SandboxMode(StrEnum):
    DIRECT = "direct"
    BUBBLEWRAP = "bubblewrap"
    DOCKER = "docker"


class ToolOverride(ScoutModel):
    tool_class: ToolClass | None = None
    noise_level: NoiseLevel | None = None
    rate_limit: RateLimit | None = None
    auth_requirements: list[NonEmptyStr] = Field(default_factory=list)
    retention_notes: str | None = None
    description: str | None = None


class MCPServerConfig(ScoutModel):
    id: NonEmptyStr
    command: NonEmptyStr
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    tool_overrides: dict[str, ToolOverride] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=20.0, gt=0.0)
    # Secure defaults for newly-created / user-supplied configs: run in
    # bubblewrap without network. Direct execution and network access must be
    # explicit operator opt-ins (built-in trusted templates set them explicitly).
    sandbox: SandboxMode = SandboxMode.BUBBLEWRAP
    allow_network: bool = False
    sandbox_image: str = "python:3.12-slim"
    memory_limit_mb: int | None = Field(default=None, ge=16)
    cpu_limit: float | None = Field(default=None, gt=0.0)
    pids_limit: int | None = Field(default=None, ge=1)
    max_failures: int = Field(default=3, ge=1)
    cooldown_seconds: float = Field(default=30.0, ge=0.0)

    @model_validator(mode="before")
    @classmethod
    def _map_legacy_tool_override_names(cls, data: Any) -> Any:
        """Keep persisted configs working after the fetch_public_page -> web_fetch rename."""

        if not isinstance(data, dict):
            return data
        overrides = data.get("tool_overrides")
        if not isinstance(overrides, dict):
            return data
        if "fetch_public_page" not in overrides or "web_fetch" in overrides:
            return data
        migrated = dict(data)
        migrated_overrides = dict(overrides)
        migrated_overrides["web_fetch"] = migrated_overrides.pop("fetch_public_page")
        migrated["tool_overrides"] = migrated_overrides
        return migrated


@dataclass
class ToolHealthState:
    failures: int = 0
    successes: int = 0
    last_error: str | None = None
    last_failure_at: float | None = None
    circuit_open_until: float | None = None

    def as_dict(self, tool_id: str) -> dict[str, Any]:
        now = time.time()
        open_until = self.circuit_open_until
        return {
            "tool_id": tool_id,
            "failures": self.failures,
            "successes": self.successes,
            "last_error": self.last_error,
            "last_failure_at": self.last_failure_at,
            "circuit_open": bool(open_until is not None and open_until > now),
            "circuit_open_until": open_until if open_until and open_until > now else None,
        }


@dataclass(frozen=True)
class ToolCallResult:
    tool_id: str
    tool_name: str
    server_id: str
    raw_text: str
    content_type: str
    parsed_json: Any | None
    duration_ms: float
    cached: bool = False


def resolve_placeholders(
    value: str,
    *,
    environ: Mapping[str, str] | None = None,
    context: str = "MCP config",
) -> str:
    """Resolve ${ENV_VAR} / ${ENV_VAR:-default} references without logging values."""

    env = os.environ if environ is None else environ

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        default = match.group(2)
        env_value = env.get(name)
        if env_value is not None and env_value != "":
            return env_value
        if default is not None:
            return default
        raise ValueError(f"missing environment variable {name} for {context}")

    return _ENV_PLACEHOLDER.sub(replace, value)


def resolve_server_config(
    config: MCPServerConfig, environ: Mapping[str, str] | None = None
) -> MCPServerConfig:
    """Return a copy of config with environment placeholders resolved in argv/env.

    Resolution failures raise ToolGatewayError so callers (gateway connect and
    config testing/config API) can handle them without leaking raw ValueError/OSError.
    """

    data = config.model_dump(mode="json")
    context = f"MCP server '{config.id}'"
    try:
        data["command"] = resolve_placeholders(
            str(data["command"]), environ=environ, context=f"{context} command"
        )
        data["args"] = [
            resolve_placeholders(str(arg), environ=environ, context=f"{context} args")
            for arg in data["args"]
        ]
        env: dict[str, str] = {}
        for key, value in dict(data["env"]).items():
            env[str(key)] = resolve_placeholders(
                str(value), environ=environ, context=f"{context} env.{key}"
            )
        data["env"] = env
        for resolved_value in (data["command"], *data["args"], *env.values()):
            if _ENV_PLACEHOLDER.search(str(resolved_value)):
                raise ToolGatewayError(f"{context} contains an unresolved environment placeholder")
    except ToolGatewayError:
        raise
    except (ValueError, OSError) as exc:
        raise ToolGatewayError(f"failed to resolve {context}: {exc}") from exc
    try:
        return MCPServerConfig.model_validate(data)
    except ValueError as exc:
        # Avoid echoing resolved values (which may contain secrets) from pydantic errors.
        raise ToolGatewayError(f"invalid resolved config for {context}") from exc


def _docker_container_name(config: MCPServerConfig) -> str:
    safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", config.id)[:48] or "server"
    return f"scout-mcp-{safe_id}-{uuid.uuid4().hex[:12]}"


def build_child_env(config: MCPServerConfig) -> dict[str, str]:
    """Build the child environment for an MCP server launch.

    Sandboxed modes get a scrubbed minimal environment (HOME=/tmp, no VIRTUAL_ENV)
    plus only the configured env keys. Direct mode preserves the prior minimal
    host basics but still never forwards arbitrary host secrets.
    """

    if config.sandbox is SandboxMode.DIRECT:
        env: dict[str, str] = {}
        for key in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "VIRTUAL_ENV"):
            value = os.environ.get(key)
            if value:
                env[key] = value
        env.setdefault("LANG", "C.UTF-8")
        env.setdefault("LC_ALL", "C.UTF-8")
        env.update(config.env)
        return env
    env = minimal_sandbox_env()
    env.pop("VIRTUAL_ENV", None)
    env["HOME"] = "/tmp"
    env.update(config.env)
    return env


def build_launch_command(
    config: MCPServerConfig, *, container_name: str | None = None
) -> list[str]:
    """Build the subprocess argv for direct, bubblewrap, or Docker execution."""

    if config.sandbox is SandboxMode.DIRECT:
        return [config.command, *config.args]
    if config.sandbox is SandboxMode.BUBBLEWRAP:
        if shutil.which("bwrap") is None:
            raise ToolGatewayError("sandbox='bubblewrap' requested but 'bwrap' is not installed")
        if config.allow_network:
            _LOGGER.warning(
                "MCP server %s uses bubblewrap with allow_network=True; "
                "it shares the host network namespace",
                config.id,
            )
        extra_paths: list[str] = []
        if config.command.startswith("/") and Path(config.command).exists():
            extra_paths.append(config.command)
        argv = [
            "bwrap",
            *bubblewrap_mount_args(include_etc=True, extra_readonly_paths=extra_paths),
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--die-with-parent",
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-ipc",
            "--unshare-user",
            "--unshare-cgroup",
            "--new-session",
            "--cap-drop",
            "ALL",
        ]
        # Network isolation is the default; allow_network=True is an explicit
        # operator opt-in and intentionally shares the host network namespace.
        if not config.allow_network:
            argv.append("--unshare-net")
        argv.extend(["--", config.command, *config.args])
        return argv
    if config.sandbox is SandboxMode.DOCKER:
        if shutil.which("docker") is None:
            raise ToolGatewayError("sandbox='docker' requested but 'docker' is not installed")
        name = container_name or _docker_container_name(config)
        memory_mb = (
            config.memory_limit_mb
            if config.memory_limit_mb is not None
            else DEFAULT_DOCKER_MEMORY_MB
        )
        cpu_limit = config.cpu_limit if config.cpu_limit is not None else DEFAULT_DOCKER_CPU_LIMIT
        pids_limit = (
            config.pids_limit if config.pids_limit is not None else DEFAULT_DOCKER_PIDS_LIMIT
        )
        argv = [
            "docker",
            "run",
            "--rm",
            "-i",
            "--name",
            name,
            "--user",
            "65534:65534",
            "--read-only",
            "--tmpfs",
            "/tmp",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--network",
            "bridge" if config.allow_network else "none",
            "--memory",
            f"{memory_mb}m",
            "--cpus",
            str(cpu_limit),
            "--pids-limit",
            str(pids_limit),
        ]
        for key in sorted(config.env):
            argv.extend(["-e", key])
        argv.extend([config.sandbox_image, config.command, *config.args])
        return argv
    raise ToolGatewayError(f"unsupported sandbox mode: {config.sandbox}")


def default_mcp_configs() -> list[MCPServerConfig]:
    """Return the built-in synthetic fixture MCP server configuration.

    The fixture is a trusted built-in local synthetic server; it explicitly opts
    into direct execution (no network is needed or used).
    """

    return [
        MCPServerConfig(
            id="fixture",
            command=sys.executable,
            args=["-m", "scout.mcp_fixture.server"],
            sandbox=SandboxMode.DIRECT,
            allow_network=False,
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


@dataclass(frozen=True)
class _QueuedMCPLine:
    kind: str
    payload: str
    size: int


class _ReaderQueueClosed(Exception):
    """Raised when the server has been shut down while a request is waiting."""


class _ReaderQueueOverflow(Exception):
    """Raised when unsolicited server output exceeded the bounded reader queue."""


class _BoundedLineQueue:
    """Thread-safe bounded line queue with an accurate UTF-8 byte budget.

    The reader thread never blocks on a full queue: overflow is recorded, waiters
    are woken, and the owning process terminates the server instead of growing
    host memory.
    """

    def __init__(
        self,
        *,
        max_lines: int = MCP_READER_QUEUE_MAX_LINES,
        max_bytes: int = MCP_READER_QUEUE_MAX_BYTES,
    ) -> None:
        self.max_lines = max_lines
        self.max_bytes = max_bytes
        self._condition = threading.Condition()
        self._items: deque[_QueuedMCPLine] = deque()
        self._bytes = 0
        self._overflow_reason: str | None = None
        self._closed = False

    def qsize(self) -> int:
        with self._condition:
            return len(self._items)

    @property
    def maxsize(self) -> int:
        return self.max_lines

    def empty(self) -> bool:
        with self._condition:
            return not self._items

    @property
    def queued_bytes(self) -> int:
        with self._condition:
            return self._bytes

    @property
    def overflow_reason(self) -> str | None:
        with self._condition:
            return self._overflow_reason

    def push(self, kind: str, payload: str) -> bool:
        size = len(payload.encode("utf-8", errors="surrogatepass"))
        with self._condition:
            if self._closed or self._overflow_reason is not None:
                return False
            if len(self._items) + 1 > self.max_lines or self._bytes + size > self.max_bytes:
                self._overflow_reason = (
                    f"unsolicited output exceeded reader queue limit "
                    f"({self.max_lines} lines / {self.max_bytes} bytes)"
                )
                self._items.clear()
                self._bytes = 0
                self._condition.notify_all()
                return False
            self._items.append(_QueuedMCPLine(kind=kind, payload=payload, size=size))
            self._bytes += size
            self._condition.notify_all()
            return True

    def get(self, timeout: float) -> tuple[str, str]:
        deadline = time.monotonic() + timeout
        with self._condition:
            while True:
                if self._overflow_reason is not None:
                    raise _ReaderQueueOverflow(self._overflow_reason)
                if self._closed:
                    raise _ReaderQueueClosed
                if self._items:
                    item = self._items.popleft()
                    self._bytes -= item.size
                    return item.kind, item.payload
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                self._condition.wait(remaining)

    def close(self) -> None:
        with self._condition:
            self._closed = True
            self._items.clear()
            self._bytes = 0
            self._condition.notify_all()


class _MCPServerProcess:
    def __init__(self, config: MCPServerConfig, timeout: float = 20.0) -> None:
        resolved = resolve_server_config(config)
        self.config = resolved
        self.timeout = resolved.timeout_seconds or timeout
        self._next_id = 1
        # Serializes JSON-RPC request/response pairs on the stdio stream. Lifecycle
        # cleanup deliberately does not acquire this lock.
        self._lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._shutdown_complete = False
        self._closed = False
        self._stop = threading.Event()
        self._container_name: str | None = None
        self._container_cleaned = False
        self._lines = _BoundedLineQueue()
        env = build_child_env(resolved)
        if resolved.sandbox is SandboxMode.DOCKER:
            self._container_name = _docker_container_name(resolved)
        launch_command = build_launch_command(resolved, container_name=self._container_name)
        try:
            self.proc = subprocess.Popen(
                launch_command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
                env=env,
            )
        except OSError as exc:
            self._cleanup_container()
            raise ToolGatewayError(f"failed to start MCP server {config.id}: {exc}") from exc
        self._reader = threading.Thread(
            target=self._read_stdout,
            name=f"mcp-reader-{resolved.id}",
            daemon=True,
        )
        self._reader.start()

    def _read_stdout(self) -> None:
        stream = self.proc.stdout
        if stream is None:
            self._lines.push("eof", "")
            return
        try:
            while not self._stop.is_set():
                line = stream.readline(MAX_MCP_RESPONSE_CHARS + 1)
                if self._stop.is_set():
                    return
                if line == "":
                    self._lines.push("eof", "")
                    return
                if len(line) > MAX_MCP_RESPONSE_CHARS:
                    self._lines.push("oversized", "")
                    return
                if not self._lines.push("line", line):
                    # Queue overflow (or shutdown): kill/reap the server instead
                    # of blocking the reader or leaving a writing child behind.
                    self._shutdown(join_reader=False)
                    return
        except (OSError, ValueError):
            if not self._stop.is_set():
                self._lines.push("eof", "")

    def _cleanup_container(self) -> None:
        name = self._container_name
        if not name or self._container_cleaned:
            return
        self._container_cleaned = True
        try:
            subprocess.run(
                ["docker", "rm", "-f", name],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=_CONTAINER_CLEANUP_TIMEOUT,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass

    def _terminate_and_close_streams(self, process: subprocess.Popen[str]) -> None:
        try:
            if process.poll() is None:
                try:
                    process.terminate()
                except OSError:
                    pass
                try:
                    process.wait(timeout=_PROCESS_TERMINATE_TIMEOUT)
                except (subprocess.TimeoutExpired, OSError):
                    try:
                        process.kill()
                    except OSError:
                        pass
                    try:
                        process.wait(timeout=_PROCESS_KILL_TIMEOUT)
                    except (subprocess.TimeoutExpired, OSError):
                        pass
            else:
                # Reap exited children (avoid zombies) and clear remaining state.
                try:
                    process.wait(timeout=0.1)
                except (subprocess.TimeoutExpired, OSError):
                    pass
        finally:
            for stream in (process.stdin, process.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except (OSError, ValueError):
                        pass

    def _shutdown(self, *, join_reader: bool = True) -> None:
        """Idempotent cleanup that never waits on the request lock."""

        reader = self._reader
        with self._lifecycle_lock:
            self._closed = True
            self._stop.set()
            self._lines.close()
            if not self._shutdown_complete:
                self._shutdown_complete = True
                try:
                    self._terminate_and_close_streams(self.proc)
                finally:
                    self._cleanup_container()
        if join_reader and reader is not threading.current_thread() and reader.is_alive():
            reader.join(timeout=_READER_JOIN_TIMEOUT)

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        notification: bool = False,
    ) -> dict[str, Any]:
        # A stdio JSON-RPC pipe is a single ordered stream: serialize request/response
        # pairs so concurrent runs cannot steal each other's responses.
        with self._lock:
            if self._closed or self._stop.is_set():
                reason = self._lines.overflow_reason
                if reason is not None:
                    raise ToolGatewayError(f"MCP server {self.config.id} output {reason}")
                raise ToolGatewayError(f"MCP server {self.config.id} is closed")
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
            except (OSError, ValueError) as exc:
                self._shutdown()
                raise ToolGatewayError(
                    f"failed to write to MCP server {self.config.id}: {exc}"
                ) from exc
            if notification:
                return {}

            deadline = time.monotonic() + self.timeout
            unsolicited_lines = 0
            unsolicited_bytes = 0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._shutdown()
                    raise ToolGatewayError(f"MCP server {self.config.id} timed out on {method}")
                try:
                    # Reader-thread queue avoids select()/TextIOWrapper buffering
                    # false timeouts when multiple lines arrive in one read.
                    kind, payload = self._lines.get(timeout=remaining)
                except TimeoutError:
                    self._shutdown()
                    raise ToolGatewayError(
                        f"MCP server {self.config.id} timed out on {method}"
                    ) from None
                except _ReaderQueueClosed:
                    raise ToolGatewayError(f"MCP server {self.config.id} is closed") from None
                except _ReaderQueueOverflow as exc:
                    self._shutdown()
                    raise ToolGatewayError(f"MCP server {self.config.id} output {exc}") from exc
                if kind == "oversized":
                    self._shutdown()
                    raise ToolGatewayError(
                        f"MCP server {self.config.id} response exceeded "
                        f"{MAX_MCP_RESPONSE_CHARS} character limit"
                    )
                if kind == "eof":
                    code = self.proc.poll()
                    self._shutdown()
                    raise ToolGatewayError(
                        f"MCP server {self.config.id} exited during {method} (code={code})"
                    )
                line = payload.strip()
                if not line:
                    continue
                try:
                    response = json.loads(line)
                except json.JSONDecodeError:
                    response = None
                if not isinstance(response, dict) or response.get("id") != request_id:
                    unsolicited_lines += 1
                    unsolicited_bytes += len(payload.encode("utf-8", errors="surrogatepass"))
                    if (
                        unsolicited_lines > MCP_READER_QUEUE_MAX_LINES
                        or unsolicited_bytes > MCP_READER_QUEUE_MAX_BYTES
                    ):
                        self._shutdown()
                        raise ToolGatewayError(
                            f"MCP server {self.config.id} emitted excessive unsolicited "
                            f"output during {method}"
                        )
                    continue
                if "error" in response:
                    error = response["error"]
                    if isinstance(error, dict):
                        error_message: Any = error.get("message", error)
                    else:
                        error_message = error
                    raise ToolGatewayError(f"MCP server {self.config.id} error: {error_message}")
                result = response.get("result", {})
                return result if isinstance(result, dict) else {"result": result}

    def _interrupt(self) -> None:
        """Terminate/kill the child without waiting for an in-flight call lock."""

        process = self.proc
        try:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    if process.poll() is None:
                        process.kill()
        except (OSError, ValueError):
            pass

    def close(self) -> None:
        # Shutdown bypasses the request lock so close can wake and cancel a
        # blocked request instead of waiting for its full timeout. Lifecycle
        # cleanup is idempotent and joins the reader with a bounded timeout.
        self._shutdown(join_reader=True)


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
        self._server_configs: dict[str, MCPServerConfig] = {}
        self._health: dict[str, ToolHealthState] = {}
        self._health_lock = threading.Lock()
        self._lock = threading.RLock()
        self._connected = False

    def connect(self) -> None:
        with self._lock:
            if self._connected:
                return
            seen_ids: set[str] = set()
            for config in self.configs:
                if config.id in seen_ids:
                    raise ToolGatewayError(f"duplicate MCP server id: {config.id}")
                if "." in config.id:
                    raise ToolGatewayError(
                        f"ambiguous MCP server id '{config.id}': '.' is reserved as the "
                        "manifest namespace separator"
                    )
                seen_ids.add(config.id)
            started: list[_MCPServerProcess] = []
            try:
                for config in self.configs:
                    self._server_configs[config.id] = config
                    process = _MCPServerProcess(config, timeout=self.timeout)
                    started.append(process)
                    self._processes[config.id] = process
                    process.request(
                        "initialize",
                        {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "scout", "version": __version__},
                        },
                    )
                    process.request("notifications/initialized", notification=True)
                    tools_result = process.request("tools/list", {})
                    raw_tools = tools_result.get("tools", [])
                    if not isinstance(raw_tools, list):
                        raw_tools = []
                    seen_tool_names: set[str] = set()
                    for raw_tool in raw_tools:
                        if not isinstance(raw_tool, dict):
                            continue
                        manifest = self._manifest_from_tool(config, raw_tool)
                        if manifest.name in seen_tool_names:
                            raise ToolGatewayError(
                                f"duplicate tool name '{manifest.name}' on MCP server '{config.id}'"
                            )
                        seen_tool_names.add(manifest.name)
                        existing = self._manifests.get(manifest.id)
                        if existing is not None:
                            raise ToolGatewayError(
                                f"ambiguous/duplicate MCP tool id '{manifest.id}' from "
                                f"server '{config.id}' collides with "
                                f"'{existing.id}' from server '{existing.server_id}'"
                            )
                        self._manifests[manifest.id] = manifest
                        self._tool_routes[manifest.id] = (config.id, manifest.name)
                        with self._health_lock:
                            self._health.setdefault(manifest.id, ToolHealthState())
                self._connected = True
            except Exception:
                for process in started:
                    process.close()
                self._processes.clear()
                self._manifests.clear()
                self._tool_routes.clear()
                self._server_configs.clear()
                with self._health_lock:
                    self._health.clear()
                self._connected = False
                raise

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
            rate_limit=override.rate_limit if override else None,
            auth_requirements=override.auth_requirements if override else [],
            retention_notes=override.retention_notes if override else None,
            parser_version=f"{config.id}.{name}@{__version__}",
            output_validator=(
                "json-schema@2020-12"
                if isinstance(explicit_output_schema, dict)
                else f"json@{__version__}"
            ),
        )

    def list_manifests(self) -> list[ToolManifest]:
        self.connect()
        with self._lock:
            return list(self._manifests.values())

    def get_manifest(self, tool_id: str) -> ToolManifest:
        self.connect()
        with self._lock:
            if tool_id not in self._manifests:
                raise ToolNotFoundError(f"unknown tool: {tool_id}")
            return self._manifests[tool_id]

    def _check_circuit(self, tool_id: str) -> None:
        with self._health_lock:
            state = self._health.setdefault(tool_id, ToolHealthState())
            now = time.time()
            if state.circuit_open_until is not None and state.circuit_open_until > now:
                remaining = math.ceil(state.circuit_open_until - now)
                raise ToolGatewayError(
                    f"tool circuit open for {tool_id}; retry in {remaining}s "
                    f"(last error: {state.last_error or 'unknown'})"
                )
            if state.circuit_open_until is not None:
                state.circuit_open_until = None
                state.failures = 0

    def _record_success(self, tool_id: str) -> None:
        with self._health_lock:
            state = self._health.setdefault(tool_id, ToolHealthState())
            state.failures = 0
            state.successes += 1
            state.last_error = None
            state.circuit_open_until = None

    def _record_failure(self, tool_id: str, error: Exception) -> None:
        with self._lock:
            manifest = self._manifests.get(tool_id)
            config = self._server_configs.get(manifest.server_id) if manifest is not None else None
        max_failures = config.max_failures if config is not None else 3
        cooldown = config.cooldown_seconds if config is not None else 30.0
        now = time.time()
        with self._health_lock:
            state = self._health.setdefault(tool_id, ToolHealthState())
            state.failures += 1
            state.last_error = str(error)[:500]
            state.last_failure_at = now
            if state.failures >= max_failures:
                state.circuit_open_until = now + max(cooldown, 0.001)

    def health_snapshot(self) -> list[dict[str, Any]]:
        if not self._connected:
            try:
                self.connect()
            except ToolGatewayError:
                pass
        with self._lock:
            with self._health_lock:
                return [
                    {
                        **state.as_dict(tool_id),
                        "server_id": (
                            self._manifests[tool_id].server_id
                            if tool_id in self._manifests
                            else None
                        ),
                    }
                    for tool_id, state in sorted(self._health.items())
                ]

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> ToolCallResult:
        self.connect()
        with self._lock:
            manifest = self._manifests.get(tool_id)
            if manifest is None:
                raise ToolNotFoundError(f"unknown tool: {tool_id}")
            route = self._tool_routes.get(tool_id)
            if route is None:
                raise ToolNotFoundError(f"unknown tool: {tool_id}")
            server_id, tool_name = route
            process = self._processes.get(server_id)
            if process is None:
                raise ToolGatewayError(f"MCP server {server_id} is not running")
        self._check_circuit(tool_id)
        started = time.monotonic()
        try:
            validate_tool_arguments(manifest, arguments)
            result = process.request(
                "tools/call",
                {"name": tool_name, "arguments": arguments},
            )
            duration_ms = (time.monotonic() - started) * 1000.0
            if result.get("isError") is True:
                raise ToolGatewayError(_extract_text(result) or f"tool {tool_id} returned an error")
            raw_text = _extract_text(result)
            if len(raw_text) > MAX_TOOL_OUTPUT_CHARS:
                raise ToolGatewayError(
                    f"tool {tool_id} output exceeded {MAX_TOOL_OUTPUT_CHARS} character limit"
                )
            parsed: Any | None = None
            content_type = "text/plain"
            try:
                parsed = json.loads(raw_text)
                content_type = "application/json"
            except (json.JSONDecodeError, TypeError):
                parsed = None
            validate_tool_output(manifest, parsed)
        except ToolGatewayError as exc:
            self._record_failure(tool_id, exc)
            raise
        self._record_success(tool_id)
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
        with self._lock:
            processes = list(self._processes.values())
            self._processes.clear()
            self._manifests.clear()
            self._tool_routes.clear()
            self._server_configs.clear()
            self._connected = False
        for process in processes:
            process.close()

    def __enter__(self) -> MCPGateway:
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def validate_tool_arguments(manifest: ToolManifest, arguments: dict[str, Any]) -> None:
    """Validate tool arguments against the manifest's input JSON Schema."""

    if not isinstance(arguments, dict):
        raise ToolGatewayError(f"tool arguments for {manifest.id} must be a JSON object")
    serialized_length = len(json.dumps(arguments, sort_keys=True, default=str))
    if serialized_length > MAX_TOOL_ARGUMENT_CHARS:
        raise ToolGatewayError(
            f"tool arguments for {manifest.id} exceeded {MAX_TOOL_ARGUMENT_CHARS} character limit"
        )
    try:
        validator = Draft202012Validator(manifest.input_schema)
    except SchemaError as exc:
        raise ToolGatewayError(f"invalid input schema for {manifest.id}: {exc.message}") from exc
    try:
        validator.validate(arguments)
    except JsonSchemaValidationError as exc:
        location = ".".join(str(part) for part in exc.absolute_path) or "<root>"
        raise ToolGatewayError(
            f"tool argument validation failed for {manifest.id} at {location}: {exc.message}"
        ) from exc


def validate_tool_output(manifest: ToolManifest, parsed_json: Any | None) -> None:
    """Validate JSON tool output against the manifest's output schema when available."""

    if not manifest.output_validator or parsed_json is None:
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
        total = 0
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                text = item.get("text")
                if isinstance(text, str):
                    total += len(text)
                    if total > MAX_TOOL_OUTPUT_CHARS:
                        raise ToolGatewayError(
                            f"tool output exceeded {MAX_TOOL_OUTPUT_CHARS} character limit"
                        )
                    parts.append(text)
        return "\n".join(parts)
    return ""
