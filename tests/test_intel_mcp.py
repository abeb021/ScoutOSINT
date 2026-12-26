from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from scout import __version__
from scout.intel_mcp import server as intel_server
from scout.mcp_config import mcp_templates, validate_config_for_api
from scout.mcp_config import test_server_config as check_server_config
from scout.tools.gateway import MCPServerConfig

ALL_TOOL_NAMES = {
    "tranco_rank",
    "urlhaus_host",
    "gravatar_lookup",
    "pgp_key_lookup",
    "email_provider_profile",
    "website_fingerprint",
    "handle_presence",
    "onchain_scam_reports",
    "port_check",
}
ACTIVE_TOOLS = {"handle_presence", "port_check"}
PASSIVE_TOOLS = ALL_TOOL_NAMES - ACTIVE_TOOLS
TEMPLATE_ENV_KEYS = {
    "URLHAUS_AUTH_KEY",
    "ABUSE_CH_AUTH_KEY",
    "CHAINABUSE_API_KEY",
    "SCAMSNIFFER_API_KEY",
    "SCOUT_INTEL_ALLOW_ACTIVE",
}


def _call_tool(name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    response = intel_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert response is not None
    payload: dict[str, Any] = response["result"]
    content = payload["content"]
    assert len(content) == 1
    assert content[0]["type"] == "text"
    parsed: dict[str, Any] = json.loads(content[0]["text"])
    return payload, parsed


def test_intel_mcp_initialize_list_and_annotations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SCOUT_INTEL_ALLOW_ACTIVE", raising=False)
    initialize = intel_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05"},
        }
    )
    assert initialize is not None
    assert initialize["result"]["serverInfo"] == {
        "name": "scout-intel-mcp",
        "version": __version__,
    }
    assert initialize["result"]["capabilities"] == {"tools": {}}
    assert (
        intel_server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        is None
    )
    ping = intel_server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping is not None
    assert ping["result"] == {}

    listed = intel_server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert listed is not None
    tools: list[dict[str, Any]] = listed["result"]["tools"]
    assert {tool["name"] for tool in tools} == PASSIVE_TOOLS
    for tool in tools:
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False
        assert schema["required"]
        assert tool["outputSchema"]["type"] == "object"
        annotations = tool["annotations"]
        assert annotations == {
            "readOnlyHint": True,
            "destructiveHint": False,
            "openWorldHint": True,
        }
        assert "[passive]" in tool["description"]
        assert "ACTIVE" not in tool["description"]

    by_name = {tool["name"]: tool for tool in tools}
    assert by_name["tranco_rank"]["inputSchema"]["required"] == ["domain"]
    assert by_name["urlhaus_host"]["inputSchema"]["required"] == ["host"]
    assert by_name["gravatar_lookup"]["inputSchema"]["required"] == ["email"]
    assert by_name["pgp_key_lookup"]["inputSchema"]["required"] == ["email"]
    assert by_name["email_provider_profile"]["inputSchema"]["required"] == ["domain"]
    assert by_name["website_fingerprint"]["inputSchema"]["required"] == ["url"]
    assert by_name["onchain_scam_reports"]["inputSchema"]["required"] == ["address"]
    assert (
        by_name["onchain_scam_reports"]["inputSchema"]["properties"]["address"]["pattern"]
        == "^0x[0-9a-fA-F]{40}$"
    )

    active_list = intel_server.handle_message({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
    assert active_list is not None
    assert all(tool["name"] not in ACTIVE_TOOLS for tool in active_list["result"]["tools"])

    monkeypatch.setenv("SCOUT_INTEL_ALLOW_ACTIVE", "1")
    all_list = intel_server.handle_message({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
    assert all_list is not None
    all_tools = all_list["result"]["tools"]
    assert {tool["name"] for tool in all_tools} == ALL_TOOL_NAMES
    for name in ACTIVE_TOOLS:
        tool = next(item for item in all_tools if item["name"] == name)
        assert "[active" in tool["description"]
        assert tool["annotations"] == {
            "readOnlyHint": False,
            "destructiveHint": False,
            "openWorldHint": True,
        }
        assert (
            "authorized" in tool["description"].lower()
            or "authorization" in tool["description"].lower()
        )


def test_intel_mcp_active_tools_disabled_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SCOUT_INTEL_ALLOW_ACTIVE", raising=False)
    for name, args in (
        ("handle_presence", {"username": "alice"}),
        ("port_check", {"host": "example.com"}),
    ):
        payload, parsed = _call_tool(name, args)
        assert payload["isError"] is True
        assert parsed["status"] == "disabled_in_passive_mode"
        assert "SCOUT_INTEL_ALLOW_ACTIVE" in parsed["error"]
        assert parsed["tool"] == name

    payload, parsed = _call_tool("nope", {})
    assert payload["isError"] is True
    assert "unknown tool" in parsed["error"]

    payload, parsed = _call_tool("tranco_rank", {})
    assert payload["isError"] is True
    assert "missing or invalid required argument" in parsed["error"]

    payload, parsed = _call_tool("tranco_rank", {"domain": "not a domain"})
    assert payload["isError"] is True
    assert "invalid" in parsed["error"].lower()

    monkeypatch.setenv("SCOUT_INTEL_ALLOW_ACTIVE", "1")
    payload, parsed = _call_tool("port_check", {"host": "93.184.216.34", "ports": "80"})
    assert payload["isError"] is True
    assert "ports" in parsed["error"]


def test_intel_mcp_dispatch_with_monkeypatched_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCOUT_INTEL_ALLOW_ACTIVE", "1")
    calls: list[tuple[str, Any]] = []

    def fake_passive(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(("passive", args))
        return {"ok": True, "error": None}

    monkeypatch.setattr(intel_server, "tranco_rank", fake_passive)
    monkeypatch.setattr(intel_server, "urlhaus_host", fake_passive)
    monkeypatch.setattr(intel_server, "gravatar_lookup", fake_passive)
    monkeypatch.setattr(intel_server, "pgp_key_lookup", fake_passive)
    monkeypatch.setattr(intel_server, "email_provider_profile", fake_passive)
    monkeypatch.setattr(intel_server, "website_fingerprint", fake_passive)
    monkeypatch.setattr(intel_server, "onchain_scam_reports", fake_passive)
    monkeypatch.setattr(intel_server, "handle_presence", fake_passive)
    monkeypatch.setattr(intel_server, "port_check", fake_passive)

    payload, parsed = _call_tool("tranco_rank", {"domain": "example.com"})
    assert payload["isError"] is False
    assert parsed == {"ok": True, "error": None}
    payload, parsed = _call_tool("port_check", {"host": "example.com", "ports": [80]})
    assert payload["isError"] is False
    assert calls[-1] == ("passive", ("example.com", [80]))

    def fake_error(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"error": "missing key", "reports": []}

    monkeypatch.setattr(intel_server, "onchain_scam_reports", fake_error)
    payload, parsed = _call_tool("onchain_scam_reports", {"address": "0x" + "11" * 20})
    assert payload["isError"] is True
    assert parsed["error"] == "missing key"

    def boom(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(intel_server, "gravatar_lookup", boom)
    payload, parsed = _call_tool("gravatar_lookup", {"email": "a@example.com"})
    assert payload["isError"] is True
    assert parsed["error"] == "synthetic failure"


def test_intel_template_and_gateway_discovery() -> None:
    templates = mcp_templates()
    template = next(item for item in templates if item.id == "intel-sources")
    assert template.category == "osint"
    assert template.requires_env == []
    config = template.config
    assert config.id == "intel"
    assert config.command
    assert config.args == ["-m", "scout.intel_mcp.server"]
    assert config.allow_network is True
    assert config.timeout_seconds >= 30
    assert set(config.tool_overrides) == ALL_TOOL_NAMES
    validate_config_for_api(config)
    assert set(config.env) == TEMPLATE_ENV_KEYS
    for key, value in config.env.items():
        assert value == f"${{{key}:-}}"
    for name in ACTIVE_TOOLS:
        override = config.tool_overrides[name]
        assert override.tool_class is not None
        assert override.noise_level is not None
        assert override.tool_class.value == "active"
        assert override.noise_level.value == "high"
        assert override.rate_limit is not None
    for name in PASSIVE_TOOLS:
        override = config.tool_overrides[name]
        assert override.tool_class is not None
        assert override.noise_level is not None
        assert override.tool_class.value == "passive"
        assert override.noise_level.value in {"none", "low"}
        assert override.rate_limit is not None
    assert config.tool_overrides["urlhaus_host"].auth_requirements == ["URLHAUS_AUTH_KEY"]
    assert set(config.tool_overrides["onchain_scam_reports"].auth_requirements) == {
        "CHAINABUSE_API_KEY",
        "SCAMSNIFFER_API_KEY",
    }

    # The gateway child strips PYTHONPATH; point it at this worktree's src explicitly so
    # the test is hermetic when a different editable checkout owns the venv path.
    worktree_env = {
        **config.env,
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
    }
    spawn_config = config.model_copy(update={"env": worktree_env})
    checked = check_server_config(spawn_config)
    assert checked["ok"] is True, checked
    assert len(checked["tools"]) == len(PASSIVE_TOOLS)
    assert {tool["name"] for tool in checked["tools"]} == PASSIVE_TOOLS

    active_config = spawn_config.model_copy(update={"args": [*config.args, "--allow-active"]})
    assert isinstance(active_config, MCPServerConfig)
    active_checked = check_server_config(active_config)
    assert active_checked["ok"] is True, active_checked
    assert {tool["name"] for tool in active_checked["tools"]} == ALL_TOOL_NAMES
