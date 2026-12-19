from __future__ import annotations

import sys
from pathlib import Path

import pytest

from scout.domain.tools import RateLimit
from scout.tools.cache import CachingMCPGateway
from scout.tools.gateway import (
    MCPGateway,
    MCPServerConfig,
    SandboxMode,
    ToolGatewayError,
    ToolOverride,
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
    assert build_launch_command(base) == ["python3", "-m", "srv"]

    monkeypatch.setattr("scout.tools.gateway.shutil.which", lambda name: f"/bin/{name}")
    bwrap = base.model_copy(update={"sandbox": SandboxMode.BUBBLEWRAP, "allow_network": False})
    bwrap_cmd = build_launch_command(bwrap)
    assert bwrap_cmd[0] == "bwrap"
    assert "--unshare-net" in bwrap_cmd
    assert bwrap_cmd[-3:] == ["python3", "-m", "srv"]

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
    assert "--read-only" in docker_cmd
    assert "--network" in docker_cmd and "none" in docker_cmd
    assert "--memory" in docker_cmd and "128m" in docker_cmd
    assert "-e" in docker_cmd and "TOKEN" in docker_cmd
    assert docker_cmd[-4:] == ["img:test", "python3", "-m", "srv"]

    monkeypatch.setattr("scout.tools.gateway.shutil.which", lambda name: None)
    with pytest.raises(ToolGatewayError, match="not installed"):
        build_launch_command(bwrap)


def test_caching_gateway_reuses_cached_tool_output(tmp_path: Path) -> None:
    config = MCPServerConfig(
        id="fixture",
        command=sys.executable,
        args=["-m", "scout.mcp_fixture.server"],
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
