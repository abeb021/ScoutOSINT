from __future__ import annotations

import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from scout.domain.tools import RateLimit
from scout.tools.cache import CachingMCPGateway
from scout.tools.gateway import (
    MCPGateway,
    MCPServerConfig,
    SandboxMode,
    ToolGatewayError,
    ToolOverride,
    _MCPServerProcess,
    build_child_env,
    build_launch_command,
    resolve_placeholders,
    resolve_server_config,
)


def test_placeholders_and_env_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCOUT_TEST_TOKEN", "secret-value")
    assert resolve_placeholders("Bearer ${SCOUT_TEST_TOKEN}") == "Bearer secret-value"
    assert resolve_placeholders("${MISSING_VAR:-fallback}") == "fallback"
    with pytest.raises(ValueError, match="missing environment variable"):
        resolve_placeholders("${DEFINITELY_MISSING_VAR}")

    config = MCPServerConfig(
        id="x",
        command="${SCOUT_TEST_PYTHON:-python3}",
        args=["-c", "print('${SCOUT_TEST_TOKEN}')"],
        env={"TOKEN": "${SCOUT_TEST_TOKEN}"},
    )
    resolved = resolve_server_config(config)
    assert resolved.command == "python3"
    assert resolved.args[1] == "print('secret-value')"
    assert resolved.env["TOKEN"] == "secret-value"


def test_sandbox_launch_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    base = MCPServerConfig(
        id="srv",
        command="python3",
        args=["-m", "srv"],
        env={"TOKEN": "x"},
        tool_overrides={"search": ToolOverride(rate_limit=RateLimit(max_calls=1, per_seconds=60))},
    )
    # New/user configs default to bubblewrap without network.
    assert base.sandbox is SandboxMode.BUBBLEWRAP
    assert base.allow_network is False

    direct = base.model_copy(update={"sandbox": SandboxMode.DIRECT})
    assert build_launch_command(direct) == ["python3", "-m", "srv"]

    monkeypatch.setattr("scout.tools.gateway.shutil.which", lambda name: f"/bin/{name}")
    bwrap_cmd = build_launch_command(base)
    assert bwrap_cmd[0] == "bwrap"
    assert "--unshare-net" in bwrap_cmd
    assert bwrap_cmd[-3:] == ["python3", "-m", "srv"]

    net_bwrap = base.model_copy(update={"allow_network": True})
    assert "--unshare-net" not in build_launch_command(net_bwrap)

    docker = base.model_copy(
        update={
            "sandbox": SandboxMode.DOCKER,
            "allow_network": False,
            "memory_limit_mb": 128,
            "cpu_limit": 0.5,
            "pids_limit": 32,
            "sandbox_image": "img:test",
        }
    )
    docker_cmd = build_launch_command(docker)
    assert docker_cmd[:2] == ["docker", "run"]
    assert "--name" in docker_cmd
    assert docker_cmd[docker_cmd.index("--name") + 1].startswith("scout-mcp-srv-")
    assert "--read-only" in docker_cmd
    assert "--network" in docker_cmd and "none" in docker_cmd
    assert "--memory" in docker_cmd and "128m" in docker_cmd
    assert "-e" in docker_cmd and "TOKEN" in docker_cmd
    assert docker_cmd[-4:] == ["img:test", "python3", "-m", "srv"]

    # Omitted limits still get conservative Docker defaults.
    docker_defaults = docker.model_copy(
        update={"memory_limit_mb": None, "cpu_limit": None, "pids_limit": None}
    )
    defaults_cmd = build_launch_command(docker_defaults)
    assert defaults_cmd[defaults_cmd.index("--memory") + 1] == "512m"
    assert defaults_cmd[defaults_cmd.index("--cpus") + 1] == "1.0"
    assert defaults_cmd[defaults_cmd.index("--pids-limit") + 1] == "128"

    monkeypatch.setattr("scout.tools.gateway.shutil.which", lambda name: None)
    with pytest.raises(ToolGatewayError, match="not installed"):
        build_launch_command(base)


def test_sandbox_child_env_is_scrubbed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "must-not-leak")
    monkeypatch.setenv("VIRTUAL_ENV", "/home/user/.venv")
    config = MCPServerConfig(
        id="srv",
        command="python3",
        args=["-m", "srv"],
        env={"TOKEN": "configured"},
    )
    for sandbox in (SandboxMode.BUBBLEWRAP, SandboxMode.DOCKER):
        env = build_child_env(config.model_copy(update={"sandbox": sandbox}))
        assert env["HOME"] == "/tmp"
        assert env["TMPDIR"] == "/tmp"
        assert env["TOKEN"] == "configured"
        assert "SHODAN_API_KEY" not in env
        assert "VIRTUAL_ENV" not in env
        assert env["PATH"]
        assert env["LANG"]
        assert env["LC_ALL"]


def test_resolve_server_config_wraps_errors_and_duplicate_ids_rejected() -> None:
    missing = MCPServerConfig(
        id="x",
        command="python3",
        env={"TOKEN": "${SCOUT_MISSING_FOR_TEST}"},
    )
    with pytest.raises(ToolGatewayError, match="missing environment variable"):
        resolve_server_config(missing, environ={})

    dup = MCPServerConfig(id="same", command="python3", args=["-m", "x"])
    gateway = MCPGateway([dup, dup.model_copy()])
    with pytest.raises(ToolGatewayError, match="duplicate MCP server id"):
        gateway.connect()
    gateway.close()


def test_mcp_process_timeout_kills_waits_closes_and_removes_container(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cleanup_calls: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        cleanup_calls.append([str(part) for part in argv])
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr("scout.tools.gateway.subprocess.run", fake_run)
    monkeypatch.setattr("scout.tools.gateway.shutil.which", lambda name: f"/bin/{name}")

    class FakeStream:
        def __init__(self) -> None:
            self.closed = False
            self._event = threading.Event()

        def write(self, _value: str) -> int:
            return 0

        def flush(self) -> None:
            return None

        def readline(self, _limit: int = -1) -> str:
            self._event.wait(5)
            return ""

        def close(self) -> None:
            self.closed = True
            self._event.set()

    class FakeProcess:
        def __init__(self) -> None:
            self.stdin = FakeStream()
            self.stdout = FakeStream()
            self.terminated = False
            self.killed = False
            self.wait_calls: list[float | None] = []

        def poll(self) -> int | None:
            return 0 if self.killed else None

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.killed = True

        def wait(self, timeout: float | None = None) -> int:
            self.wait_calls.append(timeout)
            if self.terminated and not self.killed:
                raise subprocess.TimeoutExpired(["docker"], timeout or 0)
            return 0

    fake_process = FakeProcess()
    popen_calls: list[Any] = []

    def fake_popen(argv: list[str], **kwargs: Any) -> FakeProcess:
        popen_calls.append((argv, kwargs))
        return fake_process

    monkeypatch.setattr("scout.tools.gateway.subprocess.Popen", fake_popen)
    config = MCPServerConfig(
        id="srv",
        command="python3",
        args=["-m", "srv"],
        sandbox=SandboxMode.DOCKER,
        env={"TOKEN": "x"},
        timeout_seconds=0.05,
    )
    process = _MCPServerProcess(config)
    argv = popen_calls[0][0]
    container_name = argv[argv.index("--name") + 1]
    assert popen_calls[0][1]["env"]["HOME"] == "/tmp"
    assert "VIRTUAL_ENV" not in popen_calls[0][1]["env"]

    with pytest.raises(ToolGatewayError, match="timed out"):
        process.request("initialize", {})
    assert fake_process.terminated is True
    assert fake_process.killed is True
    assert fake_process.wait_calls
    assert fake_process.stdin.closed is True
    assert fake_process.stdout.closed is True
    assert cleanup_calls == [["docker", "rm", "-f", container_name]]
    process.close()
    assert cleanup_calls == [["docker", "rm", "-f", container_name]]


def test_caching_gateway_reuses_cached_tool_output(tmp_path: Path) -> None:
    config = MCPServerConfig(
        id="fixture",
        command=sys.executable,
        args=["-m", "scout.mcp_fixture.server"],
        sandbox=SandboxMode.DIRECT,
        tool_overrides={
            "search_username": ToolOverride(rate_limit=RateLimit(max_calls=2, per_seconds=60))
        },
    )
    cache_dir = tmp_path / "cache"
    with MCPGateway([config], timeout=10) as inner:
        manifest = inner.get_manifest("fixture.search_username")
        assert manifest.rate_limit is not None
        assert manifest.rate_limit.max_calls == 2
        with CachingMCPGateway(inner, cache_dir) as cache:
            first = cache.call_tool("fixture.search_username", {"username": "demo"})
            assert first.cached is False
            second = cache.call_tool("fixture.search_username", {"username": "demo"})
            assert second.cached is True
            assert second.raw_text == first.raw_text
            assert cache.health_snapshot()
    assert len(list(cache_dir.glob("*.json"))) == 1


def test_mcp_reader_queue_bounds_unsolicited_output() -> None:
    script = (
        "import sys,time\n"
        "sys.stdin.readline()\n"
        "chunk = 'x' * 4096 + '\\n'\n"
        "for _ in range(1000):\n"
        "    sys.stdout.write(chunk)\n"
        "sys.stdout.flush()\n"
        "time.sleep(30)\n"
    )
    config = MCPServerConfig(
        id="flood",
        command=sys.executable,
        args=["-u", "-c", script],
        sandbox=SandboxMode.DIRECT,
        timeout_seconds=5.0,
    )
    process = _MCPServerProcess(config)
    try:
        with pytest.raises(ToolGatewayError, match=r"unsolicited output|reader queue"):
            process.request("initialize", {})
        assert process.proc.poll() is not None
        assert process._lines.qsize() <= process._lines.max_lines
        assert process._lines.queued_bytes <= process._lines.max_bytes
        assert not process._reader.is_alive()
    finally:
        started = time.monotonic()
        process.close()
        assert time.monotonic() - started < 3.0


def test_mcp_process_close_interrupts_hung_request_and_reader_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    release_reader = threading.Event()

    class BlockingStream:
        def __init__(self) -> None:
            self.closed = False

        def write(self, _value: str) -> int:
            return 0

        def flush(self) -> None:
            return None

        def readline(self, _limit: int = -1) -> str:
            release_reader.wait()
            return ""

        def close(self) -> None:
            self.closed = True

    class FakeProcess:
        def __init__(self) -> None:
            self.stdin = BlockingStream()
            self.stdout = BlockingStream()
            self.terminated = False
            self.killed = False
            self.wait_calls: list[float | None] = []

        def poll(self) -> int | None:
            return 0 if self.killed else None

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.killed = True

        def wait(self, timeout: float | None = None) -> int:
            self.wait_calls.append(timeout)
            if self.terminated and not self.killed:
                raise subprocess.TimeoutExpired(["fake"], timeout or 0)
            return 0

    fake_process = FakeProcess()
    monkeypatch.setattr(
        "scout.tools.gateway.subprocess.Popen",
        lambda argv, **kwargs: fake_process,
    )
    config = MCPServerConfig(
        id="hung",
        command="python3",
        args=["-m", "hung"],
        sandbox=SandboxMode.DIRECT,
        timeout_seconds=10.0,
    )
    process = _MCPServerProcess(config)
    errors: list[Exception] = []

    def call() -> None:
        try:
            process.request("initialize", {})
        except Exception as exc:
            errors.append(exc)

    request_thread = threading.Thread(target=call)
    request_thread.start()
    time.sleep(0.05)
    try:
        started = time.monotonic()
        process.close()
        elapsed = time.monotonic() - started
        assert elapsed < 2.5
        assert fake_process.terminated is True
        assert fake_process.killed is True
        assert fake_process.wait_calls
        assert fake_process.stdin.closed is True
        assert fake_process.stdout.closed is True
        assert process._lines.qsize() == 0
        request_thread.join(timeout=1.0)
        assert not request_thread.is_alive()
        assert len(errors) == 1
        assert isinstance(errors[0], ToolGatewayError)
        assert "closed" in str(errors[0])
    finally:
        release_reader.set()
        process._reader.join(timeout=1.0)
        process.close()
