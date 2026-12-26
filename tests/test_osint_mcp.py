from __future__ import annotations

import base64
import io
import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from scout import __version__
from scout.domain.policy import (
    AutonomyMode,
    PolicyAction,
    PolicyDecisionType,
    ToolPolicyRule,
)
from scout.domain.tools import NoiseLevel, ToolClass
from scout.mcp_config import mcp_templates, validate_config_for_api
from scout.mcp_config import test_server_config as check_server_config
from scout.osint_mcp import server as osint_server
from scout.osint_tools import (
    OsintToolError,
    cli_tools,
    holehe_check,
    http_apis,
    ip2location_lookup,
    normalize_email,
    normalize_username,
    sherlock_search,
    shodan_host_lookup,
    virustotal_lookup,
    whois_lookup,
)
from scout.policy.engine import PolicyEngine
from scout.tools.gateway import MCPGateway, ToolGatewayError

OSINT_TOOL_NAMES = {
    "holehe_check",
    "sherlock_search",
    "sublist3r_search",
    "phoneinfoga_search",
    "generate_dorks",
    "whois_lookup",
    "shodan_host_lookup",
    "shodan_search",
    "virustotal_lookup",
    "ip2location_lookup",
    "ipinfo_lookup",
    "paste_search",
    "github_lookup",
    "breach_lookup",
    "abuseipdb_lookup",
    "censys_lookup",
    "urlscan_lookup",
    "gdelt_search",
    "reverse_image_links",
    "photo_metadata",
    "sanctions_screen",
    "aleph_search",
    "onchain_lookup",
    "website_profile",
    "security_posture",
    "phone_intel_offline",
    "rss_feed",
}
ACTIVE_TOOLS = {
    "holehe_check",
    "sherlock_search",
    "sublist3r_search",
    "phoneinfoga_search",
}
ONCHAIN_TOOLS = {"onchain_lookup"}
LOCAL_TOOLS = {
    "generate_dorks",
    "reverse_image_links",
    "sanctions_screen",
    "phone_intel_offline",
}
PASSIVE_TOOLS = OSINT_TOOL_NAMES - ACTIVE_TOOLS - ONCHAIN_TOOLS
API_ENV_VARS = (
    "SHODAN_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "IP2LOCATION_API_KEY",
    "HIBP_API_KEY",
    "ABUSEIPDB_API_KEY",
    "CENSYS_API_TOKEN",
    "ALEPH_API_KEY",
    "ETHERSCAN_API_KEY",
    "ETH_RPC_URL",
)
OPTIONAL_ENV_VARS = (
    "IPINFO_TOKEN",
    "GITHUB_TOKEN",
    "CENSYS_ORG_ID",
    "URLSCAN_API_KEY",
    "SCOUT_OSINT_ALLOW_ACTIVE",
    "SCOUT_OSINT_ALLOW_ONCHAIN",
    "SCOUT_OPENSANCTIONS_CSV",
    "SCOUT_ONCHAIN_LABELS_FILE",
)
LEGACY_CENSYS_ENV_VARS = ("CENSYS_API_ID", "CENSYS_SECRET")
BIN_ENV_VARS = (
    "SCOUT_HOLEHE_BIN",
    "SCOUT_SHERLOCK_BIN",
    "SCOUT_SUBLIST3R_BIN",
    "SCOUT_PHONEINFOGA_BIN",
)
_PRECONDITION_RE = re.compile(r"(?i:requires)\s+[A-Z][A-Z0-9_]*")


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _clear_env(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    for name in names:
        monkeypatch.delenv(name, raising=False)


def _call_mcp_tool(name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], Any]:
    response = osint_server.handle_message(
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
    text = content[0]["text"]
    return payload, json.loads(text)


def test_osint_mcp_initialize_list_and_annotations(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(osint_server.ALLOW_ACTIVE_ENV, raising=False)
    monkeypatch.delenv(osint_server.ALLOW_ONCHAIN_ENV, raising=False)
    initialize = osint_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05"},
        }
    )
    assert initialize is not None
    assert initialize["result"]["serverInfo"] == {
        "name": "scout-osint-mcp",
        "version": __version__,
    }
    assert initialize["result"]["capabilities"] == {"tools": {}}
    assert (
        osint_server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        is None
    )
    ping = osint_server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping is not None
    assert ping["result"] == {}

    listed = osint_server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert listed is not None
    tools: list[dict[str, Any]] = listed["result"]["tools"]
    # Passive mode is the default: active and opt-in onchain tools are not listed.
    assert {tool["name"] for tool in tools} == PASSIVE_TOOLS
    assert "onchain_lookup" not in {tool["name"] for tool in tools}
    for tool in tools:
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False
        assert schema["required"]
        assert tool["outputSchema"]["type"] == "object"
        annotations = tool["annotations"]
        assert annotations["destructiveHint"] is False
        if tool["name"] in LOCAL_TOOLS:
            assert annotations["openWorldHint"] is False
        else:
            assert annotations["openWorldHint"] is True
        assert annotations["readOnlyHint"] is True
        assert "[passive]" in tool["description"]

    assert all(not _PRECONDITION_RE.search(tool["description"]) for tool in tools)

    vt_schema = next(tool for tool in tools if tool["name"] == "virustotal_lookup")
    assert vt_schema["inputSchema"]["required"] == ["indicator"]
    assert vt_schema["inputSchema"]["properties"]["kind"]["enum"] == [
        "auto",
        "domain",
        "ip",
        "url",
        "hash",
    ]
    dorks_schema = next(tool for tool in tools if tool["name"] == "generate_dorks")
    assert dorks_schema["inputSchema"]["required"] == ["target"]

    unknown = osint_server.handle_message({"jsonrpc": "2.0", "id": 4, "method": "not-a-method"})
    assert unknown is not None
    assert unknown["error"]["code"] == -32601


def test_osint_mcp_active_gating_and_cli_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(osint_server.ALLOW_ACTIVE_ENV, raising=False)
    monkeypatch.delenv(osint_server.ALLOW_ONCHAIN_ENV, raising=False)
    called = False

    def should_not_call(email: str) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"email": email}

    monkeypatch.setattr(osint_server, "holehe_check", should_not_call)
    listed = osint_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert listed is not None
    assert {tool["name"] for tool in listed["result"]["tools"]} == PASSIVE_TOOLS

    payload, parsed = _call_mcp_tool("holehe_check", {"email": "user@example.com"})
    assert payload["isError"] is True
    assert parsed["status"] == "disabled_in_passive_mode"
    assert parsed["tool"] == "holehe_check"
    assert parsed["noise"] == "active/high"
    assert "--allow-active" in parsed["how_to_enable"]
    assert osint_server.ALLOW_ACTIVE_ENV in parsed["how_to_enable"]
    assert called is False

    monkeypatch.setenv(osint_server.ALLOW_ACTIVE_ENV, "1")
    listed_active = osint_server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert listed_active is not None
    active_tools = listed_active["result"]["tools"]
    assert {tool["name"] for tool in active_tools} == OSINT_TOOL_NAMES - ONCHAIN_TOOLS
    for tool in active_tools:
        assert not _PRECONDITION_RE.search(tool["description"])
        if tool["name"] in ACTIVE_TOOLS:
            annotations = tool["annotations"]
            assert annotations["readOnlyHint"] is False
            assert "[active" in tool["description"]
            assert "--allow-active" in tool["description"]
    payload, parsed = _call_mcp_tool("holehe_check", {"email": "user@example.com"})
    assert payload["isError"] is False
    assert called is True

    # --allow-active CLI flag enables active tools for the stdio server process.
    old_env = os.environ.get(osint_server.ALLOW_ACTIVE_ENV)
    monkeypatch.delenv(osint_server.ALLOW_ACTIVE_ENV, raising=False)
    stdin = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}) + "\n")
    stdout = io.StringIO()
    monkeypatch.setattr("sys.stdin", stdin)
    monkeypatch.setattr("sys.stdout", stdout)
    try:
        osint_server.main(["--allow-active"])
    finally:
        if old_env is None:
            os.environ.pop(osint_server.ALLOW_ACTIVE_ENV, None)
        else:
            os.environ[osint_server.ALLOW_ACTIVE_ENV] = old_env
    response = json.loads(stdout.getvalue().strip())
    assert {
        tool["name"] for tool in response["result"]["tools"]
    } == OSINT_TOOL_NAMES - ONCHAIN_TOOLS


def test_osint_mcp_dispatch_monkeypatched_functions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(osint_server.ALLOW_ACTIVE_ENV, "1")
    monkeypatch.setenv(osint_server.ALLOW_ONCHAIN_ENV, "1")

    def fake_single(key: str) -> Any:
        def fake(value: str) -> dict[str, Any]:
            return {key: value, "source": "fake"}

        return fake

    def fake_vt(indicator: str, kind: str = "auto") -> dict[str, Any]:
        return {"indicator": indicator, "kind": kind, "source": "virustotal"}

    def fake_shodan_search(query: str, max_results: int = 5) -> dict[str, Any]:
        return {"query": query, "max_results": max_results, "source": "shodan"}

    def fake_urlscan(target: str, kind: str = "auto", max_results: int = 10) -> dict[str, Any]:
        return {"target": target, "kind": kind, "max_results": max_results, "source": "urlscan"}

    def fake_gdelt(query: str, max_results: int = 10, timespan: str = "3months") -> dict[str, Any]:
        return {
            "query": query,
            "max_results": max_results,
            "timespan": timespan,
            "source": "gdelt",
        }

    def fake_sanctions(name: str, max_results: int = 10) -> dict[str, Any]:
        return {"name": name, "max_results": max_results, "source": "sanctions"}

    def fake_aleph(query: str, max_results: int = 10) -> dict[str, Any]:
        return {"query": query, "max_results": max_results, "source": "aleph"}

    def fake_rss(url: str, limit: int = 10) -> dict[str, Any]:
        return {"url": url, "limit": limit, "source": "rss"}

    singletons = {
        "holehe_check": fake_single("email"),
        "sherlock_search": fake_single("username"),
        "sublist3r_search": fake_single("domain"),
        "phoneinfoga_search": fake_single("phone"),
        "generate_dorks": fake_single("target"),
        "whois_lookup": fake_single("domain"),
        "shodan_host_lookup": fake_single("ip_or_domain"),
        "virustotal_lookup": fake_vt,
        "ip2location_lookup": fake_single("ip"),
        "ipinfo_lookup": fake_single("ip"),
        "paste_search": fake_single("query"),
        "github_lookup": fake_single("query"),
        "breach_lookup": fake_single("email"),
        "abuseipdb_lookup": fake_single("ip"),
        "censys_lookup": fake_single("target"),
        "shodan_search": fake_shodan_search,
        "urlscan_lookup": fake_urlscan,
        "gdelt_search": fake_gdelt,
        "reverse_image_links": fake_single("image_url"),
        "photo_metadata": fake_single("image_url"),
        "sanctions_screen": fake_sanctions,
        "aleph_search": fake_aleph,
        "onchain_lookup": fake_single("target"),
        "website_profile": fake_single("url"),
        "security_posture": fake_single("domain"),
        "phone_intel_offline": fake_single("phone"),
        "rss_feed": fake_rss,
    }
    for name, fake in singletons.items():
        monkeypatch.setattr(osint_server, name, fake)

    cases: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
        (
            "holehe_check",
            {"email": "user@example.com"},
            {"email": "user@example.com", "source": "fake"},
        ),
        (
            "sherlock_search",
            {"username": "@alice"},
            {"username": "@alice", "source": "fake"},
        ),
        (
            "sublist3r_search",
            {"domain": "example.com"},
            {"domain": "example.com", "source": "fake"},
        ),
        (
            "phoneinfoga_search",
            {"phone": "+14155552671"},
            {"phone": "+14155552671", "source": "fake"},
        ),
        (
            "generate_dorks",
            {"target": "example.com"},
            {"target": "example.com", "source": "fake"},
        ),
        (
            "whois_lookup",
            {"domain": "example.com"},
            {"domain": "example.com", "source": "fake"},
        ),
        (
            "shodan_host_lookup",
            {"ip_or_domain": "93.184.216.34"},
            {"ip_or_domain": "93.184.216.34", "source": "fake"},
        ),
        (
            "shodan_search",
            {"query": "apache", "max_results": 3},
            {"query": "apache", "max_results": 3, "source": "shodan"},
        ),
        (
            "virustotal_lookup",
            {"indicator": "example.com"},
            {"indicator": "example.com", "kind": "auto", "source": "virustotal"},
        ),
        (
            "virustotal_lookup",
            {"indicator": "https://example.com", "kind": "URL"},
            {"indicator": "https://example.com", "kind": "url", "source": "virustotal"},
        ),
        (
            "ip2location_lookup",
            {"ip": "8.8.8.8"},
            {"ip": "8.8.8.8", "source": "fake"},
        ),
        (
            "ipinfo_lookup",
            {"ip": "8.8.8.8"},
            {"ip": "8.8.8.8", "source": "fake"},
        ),
        (
            "paste_search",
            {"query": "user@example.com"},
            {"query": "user@example.com", "source": "fake"},
        ),
        (
            "github_lookup",
            {"query": "octocat"},
            {"query": "octocat", "source": "fake"},
        ),
        (
            "breach_lookup",
            {"email": "user@example.com"},
            {"email": "user@example.com", "source": "fake"},
        ),
        (
            "abuseipdb_lookup",
            {"ip": "8.8.8.8"},
            {"ip": "8.8.8.8", "source": "fake"},
        ),
        (
            "censys_lookup",
            {"target": "example.com"},
            {"target": "example.com", "source": "fake"},
        ),
        (
            "urlscan_lookup",
            {"target": "example.com", "kind": "domain", "max_results": 3},
            {
                "target": "example.com",
                "kind": "domain",
                "max_results": 3,
                "source": "urlscan",
            },
        ),
        (
            "gdelt_search",
            {"query": "test query", "max_results": 4, "timespan": "1week"},
            {
                "query": "test query",
                "max_results": 4,
                "timespan": "1week",
                "source": "gdelt",
            },
        ),
        (
            "reverse_image_links",
            {"image_url": "https://example.com/photo.jpg"},
            {"image_url": "https://example.com/photo.jpg", "source": "fake"},
        ),
        (
            "photo_metadata",
            {"image_url": "https://example.com/photo.jpg"},
            {"image_url": "https://example.com/photo.jpg", "source": "fake"},
        ),
        (
            "sanctions_screen",
            {"name": "Acme LLC", "max_results": 4},
            {"name": "Acme LLC", "max_results": 4, "source": "sanctions"},
        ),
        (
            "aleph_search",
            {"query": "acme", "max_results": 3},
            {"query": "acme", "max_results": 3, "source": "aleph"},
        ),
        (
            "onchain_lookup",
            {"target": "0x" + "1" * 40},
            {"target": "0x" + "1" * 40, "source": "fake"},
        ),
        (
            "website_profile",
            {"url": "https://example.com"},
            {"url": "https://example.com", "source": "fake"},
        ),
        (
            "security_posture",
            {"domain": "example.com"},
            {"domain": "example.com", "source": "fake"},
        ),
        (
            "phone_intel_offline",
            {"phone": "+14155552671"},
            {"phone": "+14155552671", "source": "fake"},
        ),
        (
            "rss_feed",
            {"url": "https://example.com/feed.xml", "limit": 4},
            {"url": "https://example.com/feed.xml", "limit": 4, "source": "rss"},
        ),
    ]
    for tool_name, arguments, expected in cases:
        payload, parsed = _call_mcp_tool(tool_name, arguments)
        assert payload["isError"] is False
        assert payload["content"][0]["text"] == json.dumps(expected, sort_keys=True)
        assert parsed == expected

    payload, parsed = _call_mcp_tool("shodan_search", {"query": "apache", "max_results": True})
    assert payload["isError"] is True
    assert "max_results must be an integer" in parsed["error"]

    payload, parsed = _call_mcp_tool("urlscan_lookup", {"target": "example.com", "max_results": 51})
    assert payload["isError"] is True
    assert "max_results must be between" in parsed["error"]

    payload, parsed = _call_mcp_tool("gdelt_search", {"query": "news", "timespan": 3})
    assert payload["isError"] is True
    assert "timespan must be a non-empty string" in parsed["error"]

    payload, parsed = _call_mcp_tool(
        "rss_feed", {"url": "https://example.com/feed.xml", "limit": 21}
    )
    assert payload["isError"] is True
    assert "limit must be between" in parsed["error"]

    payload, parsed = _call_mcp_tool("sanctions_screen", {"name": "Acme", "max_results": 51})
    assert payload["isError"] is True
    assert "max_results must be between" in parsed["error"]

    def boom(email: str) -> dict[str, Any]:
        raise RuntimeError("kaboom")

    monkeypatch.setattr(osint_server, "holehe_check", boom)
    payload, parsed = _call_mcp_tool("holehe_check", {"email": "user@example.com"})
    assert payload["isError"] is True
    assert parsed == {"error": "kaboom"}

    payload, parsed = _call_mcp_tool("not_a_tool", {})
    assert payload["isError"] is True
    assert "unknown tool" in parsed["error"]

    payload, parsed = _call_mcp_tool("whois_lookup", {})
    assert payload["isError"] is True
    assert "missing or invalid" in parsed["error"]

    payload, parsed = _call_mcp_tool("virustotal_lookup", {"indicator": "example.com", "kind": 3})
    assert payload["isError"] is True
    assert "kind must be a string" in parsed["error"]


def test_osint_template_classification_policy_and_server_without_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(
        monkeypatch,
        *API_ENV_VARS,
        *OPTIONAL_ENV_VARS,
        *LEGACY_CENSYS_ENV_VARS,
        *BIN_ENV_VARS,
    )
    templates = mcp_templates()
    template = next(item for item in templates if item.id == "osint-tools")
    assert template.category == "osint"
    assert set(template.requires_env) == set(API_ENV_VARS)
    config = template.config
    assert config.id == "osint"
    assert config.command
    assert config.args == ["-m", "scout.osint_mcp.server"]
    assert config.timeout_seconds >= 60
    assert config.allow_network is True
    assert set(config.tool_overrides) == OSINT_TOOL_NAMES
    validate_config_for_api(config)
    for value in config.env.values():
        assert value.startswith("${") and value.endswith("}")
    for key in (
        *API_ENV_VARS,
        *OPTIONAL_ENV_VARS,
        *LEGACY_CENSYS_ENV_VARS,
        *BIN_ENV_VARS,
    ):
        assert key in config.env

    for name in ACTIVE_TOOLS:
        override = config.tool_overrides[name]
        assert override.tool_class is ToolClass.ACTIVE
        assert override.noise_level is NoiseLevel.HIGH
        assert override.rate_limit is not None
    for name in PASSIVE_TOOLS:
        override = config.tool_overrides[name]
        assert override.tool_class is ToolClass.PASSIVE
        assert override.noise_level in {NoiseLevel.NONE, NoiseLevel.LOW}
        assert override.rate_limit is not None
    assert config.tool_overrides["shodan_host_lookup"].auth_requirements == ["SHODAN_API_KEY"]
    assert config.tool_overrides["shodan_search"].auth_requirements == ["SHODAN_API_KEY"]
    assert config.tool_overrides["virustotal_lookup"].auth_requirements == ["VIRUSTOTAL_API_KEY"]
    assert config.tool_overrides["ip2location_lookup"].auth_requirements == ["IP2LOCATION_API_KEY"]
    assert config.tool_overrides["breach_lookup"].auth_requirements == ["HIBP_API_KEY"]
    assert config.tool_overrides["abuseipdb_lookup"].auth_requirements == ["ABUSEIPDB_API_KEY"]
    assert config.tool_overrides["censys_lookup"].auth_requirements == [
        "CENSYS_API_TOKEN",
    ]

    # Spawning/discovery works without API keys; passive tools only are listed by default.
    checked = check_server_config(config)
    assert checked["ok"] is True, checked
    assert len(checked["tools"]) == len(PASSIVE_TOOLS)
    assert {tool["name"] for tool in checked["tools"]} == PASSIVE_TOOLS

    engine = PolicyEngine()
    with MCPGateway([config], timeout=10) as gateway:
        manifests = {manifest.name: manifest for manifest in gateway.list_manifests()}
        assert set(manifests) == PASSIVE_TOOLS
        for name in PASSIVE_TOOLS:
            manifest = manifests[name]
            decision = engine.evaluate(manifest, AutonomyMode.RESTRICTED)
            assert decision.decision is PolicyDecisionType.ALLOW
        with pytest.raises(ToolGatewayError, match="SHODAN_API_KEY is not set"):
            gateway.call_tool("osint.shodan_host_lookup", {"ip_or_domain": "8.8.8.8"})
        with pytest.raises(ToolGatewayError, match="VIRUSTOTAL_API_KEY is not set"):
            gateway.call_tool("osint.virustotal_lookup", {"indicator": "example.com"})
        with pytest.raises(ToolGatewayError, match="IP2LOCATION_API_KEY is not set"):
            gateway.call_tool("osint.ip2location_lookup", {"ip": "8.8.8.8"})
        with pytest.raises(ToolGatewayError, match="HIBP_API_KEY is not set"):
            gateway.call_tool("osint.breach_lookup", {"email": "user@example.com"})
        with pytest.raises(ToolGatewayError, match="ABUSEIPDB_API_KEY is not set"):
            gateway.call_tool("osint.abuseipdb_lookup", {"ip": "8.8.8.8"})
        with pytest.raises(ToolGatewayError, match="CENSYS_API_TOKEN is not set"):
            gateway.call_tool("osint.censys_lookup", {"target": "8.8.8.8"})

    active_config = config.model_copy(update={"args": [*config.args, "--allow-active"]})
    with MCPGateway([active_config], timeout=10) as gateway:
        manifests = {manifest.name: manifest for manifest in gateway.list_manifests()}
        assert set(manifests) == OSINT_TOOL_NAMES - ONCHAIN_TOOLS
        for name in ACTIVE_TOOLS:
            manifest = manifests[name]
            assert manifest.tool_class is ToolClass.ACTIVE
            assert manifest.noise_level is NoiseLevel.HIGH
            assert manifest.rate_limit is not None
            decision = engine.evaluate(manifest, AutonomyMode.RESTRICTED)
            assert decision.decision is PolicyDecisionType.NEEDS_APPROVAL
            allowed = engine.evaluate(
                manifest,
                AutonomyMode.RESTRICTED,
                [ToolPolicyRule(tool_id=manifest.id, action=PolicyAction.ALLOW)],
            )
            assert allowed.decision is PolicyDecisionType.ALLOW
            unrestricted = engine.evaluate(manifest, AutonomyMode.UNRESTRICTED)
            assert unrestricted.decision is PolicyDecisionType.ALLOW
        assert manifests["virustotal_lookup"].rate_limit is not None
        assert manifests["virustotal_lookup"].rate_limit.max_calls == 4
        assert manifests["shodan_search"].auth_requirements == ["SHODAN_API_KEY"]
        with pytest.raises(ToolGatewayError, match="invalid email"):
            gateway.call_tool("osint.holehe_check", {"email": "not-an-email"})


def test_cli_input_validation() -> None:
    valid_email = normalize_email("  User+tag@example.co.uk  ")
    assert valid_email == "User+tag@example.co.uk"
    for email in (
        "",
        "bad",
        "a@b",
        "a@b.c",
        "-a@example.com",
        "a b@example.com",
        "a@-bad.com",
        "a..b@example.com",
        "a@example..com",
        "a" * 65 + "@example.com",
    ):
        with pytest.raises(OsintToolError, match="invalid email"):
            normalize_email(email)

    assert normalize_username(" @Alice_1 ") == "Alice_1"
    assert normalize_username("bob-smith") == "bob-smith"
    for username in ("", "bad name", "-bad", ".bad", "a" * 65, "@-bad"):
        with pytest.raises(OsintToolError, match="invalid username"):
            normalize_username(username)


def test_holehe_success_parse_env_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch, *BIN_ENV_VARS)
    monkeypatch.setenv("SHODAN_API_KEY", "should-not-leak")
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name, **_: "/usr/bin/holehe" if name == "holehe" else None,
    )
    captured: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        stdout = (
            "***\n"
            "   user@example.com\n"
            "***\n"
            "[+] github.com\n"
            "[+] twitter.com user@example.com / FullName Example\n"
            "\n"
            "[+] Email used, [-] Email not used, [x] Rate limit, [!] Error\n"
            "120 websites checked in 12.5 seconds\n"
        )
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = holehe_check("user@example.com")
    argv = captured["argv"]
    kwargs = captured["kwargs"]
    assert argv[0] == "/usr/bin/holehe"
    assert "--only-used" not in argv
    assert "--no-password-recovery" in argv
    assert "--no-color" in argv
    assert "--" in argv
    assert argv[-1] == "user@example.com"
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == cli_tools.HOLEHE_TIMEOUT_SECONDS
    assert kwargs["capture_output"] is True
    env = kwargs["env"]
    assert isinstance(env, dict)
    assert "SHODAN_API_KEY" not in env
    assert env["PYTHONIOENCODING"] == "utf-8"
    assert result == {
        "email": "user@example.com",
        "source": "holehe",
        "found": True,
        "used_count": 2,
        "used_sites": [
            {"site": "github.com", "details": None},
            {"site": "twitter.com", "details": "user@example.com / FullName Example"},
        ],
        "not_used_count": 0,
        "rate_limited_count": 0,
        "rate_limited_sites": [],
        "site_error_count": 0,
        "site_errors": [],
        "not_checked_count": 0,
        "incomplete": False,
        "websites_checked": 120,
        "duration_seconds": 12.5,
        "truncated": False,
    }

    # No hits is a normal negative result when at least one site answered.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(
            argv,
            0,
            "[-] unused.example\n"
            "[+] Email used, [-] Email not used\n90 websites checked in 9.0 seconds\n",
            "",
        ),
    )
    negative = holehe_check("nobody@example.com")
    assert negative["found"] is False
    assert negative["used_count"] == 0
    assert negative["used_sites"] == []
    assert negative["not_used_count"] == 1
    assert negative["websites_checked"] == 90

    # All sites failed/rate-limited is not "nothing found"; it is an unanswered check.
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(
            argv,
            0,
            "[x] slow.example\n[!] broken.example error\n[+] Email used, [-] Email not used\n",
            "",
        ),
    )
    with pytest.raises(OsintToolError, match="no site answers"):
        holehe_check("nobody@example.com")

    def timed_out(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, 1.0)

    monkeypatch.setattr(subprocess, "run", timed_out)
    with pytest.raises(OsintToolError, match="holehe timed out"):
        holehe_check("user@example.com")


def test_holehe_parse_variants_and_truncation() -> None:
    parsed = cli_tools.parse_holehe_output(
        "a@example.com",
        "\x1b[32m[+] GitHub.com\x1b[0m\n"
        "[!] bad.example network error\n"
        "[x] slow.example\n"
        "[-] no.example\n",
    )
    assert parsed["used_sites"] == [{"site": "github.com", "details": None}]
    assert parsed["site_errors"] == [{"site": "bad.example", "message": "network error"}]
    assert parsed["rate_limited_sites"] == ["slow.example"]
    assert parsed["not_used_count"] == 1

    many = "\n".join(f"[+] site{i}.example" for i in range(260))
    truncated = cli_tools.parse_holehe_output("a@example.com", many)
    assert truncated["used_count"] == 260
    assert len(truncated["used_sites"]) == cli_tools.MAX_RESULTS
    assert truncated["truncated"] is True


def test_sherlock_success_parse_errors_and_missing_binary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(monkeypatch, *BIN_ENV_VARS)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "should-not-leak")
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name, **_: "/usr/bin/sherlock" if name == "sherlock" else None,
    )
    captured: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        stdout = (
            "[*] Checking username alice on:\n"
            "\x1b[32m[+] GitHub: https://github.com/alice\x1b[0m\n"
            "[+] GitLab: https://gitlab.com/alice\n"
            "[+] GitHub: https://github.com/alice\n"
            "Total Websites Username Detected On : 2\n"
        )
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = sherlock_search("@alice")
    assert result == {
        "username": "alice",
        "source": "sherlock",
        "found": True,
        "found_count": 2,
        "found_sites": [
            {"site": "GitHub", "url": "https://github.com/alice"},
            {"site": "GitLab", "url": "https://gitlab.com/alice"},
        ],
        "absent_count": 0,
        "unanswered_count": 0,
        "not_checked_count": 0,
        "incomplete": False,
        "truncated": False,
    }
    argv = captured["argv"]
    kwargs = captured["kwargs"]
    assert argv[0] == "/usr/bin/sherlock"
    assert "--no-color" in argv
    assert "--local" in argv
    assert "--print-all" in argv
    assert "--timeout" in argv
    assert argv[argv.index("--timeout") + 1] == "3"
    assert "--" in argv
    assert argv[-1] == "alice"
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == cli_tools.SHERLOCK_TIMEOUT_SECONDS
    env = kwargs["env"]
    assert isinstance(env, dict)
    assert "VIRUSTOTAL_API_KEY" not in env

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(
            argv,
            0,
            "[-] GitHub: Not Found!\n[-] Example: Illegal Username Format\n",
            "",
        ),
    )
    negative = sherlock_search("nobody")
    assert negative["found"] is False
    assert negative["found_count"] == 0
    assert negative["found_sites"] == []
    assert negative["absent_count"] == 1
    assert negative["unanswered_count"] == 0

    # No answered sites (e.g. all blocked/rate-limited) is not "nothing found".
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(
            argv,
            0,
            "[-] Site: Rate limited\n[-] Other: Error 403\n",
            "",
        ),
    )
    with pytest.raises(OsintToolError, match="no site gave an answer"):
        sherlock_search("nobody")

    def fail_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 2, "", "boom failure\n")

    monkeypatch.setattr(subprocess, "run", fail_run)
    with pytest.raises(OsintToolError, match="sherlock exited with code 2: boom failure"):
        sherlock_search("alice")

    # Falls back to the sherlock-project executable name.
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name, **_: "/opt/bin/sherlock-project" if name == "sherlock-project" else None,
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(
            argv, 0, "[+] Example: https://example.com/alice\n", ""
        ),
    )
    fallback = sherlock_search("alice")
    assert fallback["found_count"] == 1

    # SCOUT_SHERLOCK_BIN overrides discovery.
    monkeypatch.setenv("SCOUT_SHERLOCK_BIN", "/custom/sherlock")
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name, **_: "/custom/sherlock" if name == "/custom/sherlock" else None,
    )
    custom = sherlock_search("alice")
    assert custom["found"] is True

    many = "\n".join(f"[+] Site{i}: https://site{i}.example/u" for i in range(260))
    parsed_many = cli_tools.parse_sherlock_output("alice", many)
    assert parsed_many["found_count"] == 260
    assert len(parsed_many["found_sites"]) == cli_tools.MAX_RESULTS
    assert parsed_many["truncated"] is True

    mixed = cli_tools.parse_sherlock_output(
        "alice",
        "[+] GitHub: https://github.com/alice\n"
        "[-] Missing: Not Found!\n"
        "[-] Blocked: Error 403\n"
        "[-] Weird: Illegal Username Format\n",
    )
    assert mixed["found_count"] == 1
    assert mixed["absent_count"] == 1
    assert mixed["unanswered_count"] == 1
    assert mixed["not_checked_count"] == 1
    assert mixed["incomplete"] is True

    called = False

    def should_not_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal called
        called = True
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.delenv("SCOUT_SHERLOCK_BIN", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name, **_: None)
    monkeypatch.setattr(subprocess, "run", should_not_run)
    with pytest.raises(OsintToolError) as excinfo:
        sherlock_search("alice")
    message = str(excinfo.value)
    assert "sherlock executable" in message
    assert "not found" in message
    assert "sherlock-project" in message
    assert "SCOUT_SHERLOCK_BIN" in message
    assert called is False


def test_holehe_missing_binary_and_custom_path(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch, "SCOUT_HOLEHE_BIN")
    monkeypatch.setattr(shutil, "which", lambda name, **_: None)
    called = False

    def should_not_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal called
        called = True
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", should_not_run)
    with pytest.raises(OsintToolError) as excinfo:
        holehe_check("user@example.com")
    message = str(excinfo.value)
    assert "holehe executable" in message
    assert "pipx install holehe" in message
    assert "SCOUT_HOLEHE_BIN" in message
    assert called is False

    monkeypatch.setenv("SCOUT_HOLEHE_BIN", "/custom/holehe")
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name, **_: "/custom/holehe" if name == "/custom/holehe" else None,
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, "[+] github.com\n", ""),
    )
    custom = holehe_check("user@example.com")
    assert custom["found"] is True

    monkeypatch.setenv("SCOUT_HOLEHE_BIN", "/missing/holehe")
    monkeypatch.setattr(shutil, "which", lambda name, **_: None)
    with pytest.raises(OsintToolError, match="SCOUT_HOLEHE_BIN is set to"):
        holehe_check("user@example.com")


def test_shodan_host_lookup_normalizes_ip_and_domain(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch, "SHODAN_API_KEY")
    payload = {
        "ip_str": "93.184.216.34",
        "hostnames": ["b.example.com", "a.example.com", "a.example.com"],
        "domains": ["example.com"],
        "tags": ["web", "cloud"],
        "ports": [443, 80, 80],
        "vulns": {"CVE-2024-0002": {}, "CVE-2024-0001": {}},
        "os": "Linux",
        "org": "Example Org",
        "isp": "Example ISP",
        "asn": "AS15169",
        "city": "Norwell",
        "region_code": "MA",
        "country_code": "US",
        "country_name": "United States",
        "latitude": 42.1,
        "longitude": -70.8,
        "last_update": "2024-01-01T00:00:00.000000",
        "data": [
            {
                "port": 443,
                "transport": "tcp",
                "product": "nginx",
                "version": "1.2",
                "timestamp": "2024-01-01",
                "cpe": ["cpe:/a:nginx:nginx"],
                "banner": "x" * 700,
            },
            {"port": 80},
        ],
    }
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "cloudflare-dns.com":
            assert request.url.params["name"] == "example.com"
            assert request.url.params["type"] == "A"
            return httpx.Response(
                200,
                json={
                    "Status": 0,
                    "Answer": [
                        {
                            "name": "example.com.",
                            "type": 1,
                            "TTL": 60,
                            "data": "93.184.216.34",
                        }
                    ],
                },
            )
        assert request.url.host == "api.shodan.io"
        assert request.url.path == "/shodan/host/93.184.216.34"
        assert request.url.params["key"] == "shodan-secret"
        return httpx.Response(200, json=payload)

    client = _client(handler)
    result = shodan_host_lookup("Example.com.", api_key="shodan-secret", client=client)
    assert seen[0].url.host == "cloudflare-dns.com"
    assert seen[1].url.host == "api.shodan.io"
    assert result["found"] is True
    assert result["ip"] == "93.184.216.34"
    assert result["resolved_from"] == "example.com"
    assert result["hostnames"] == ["a.example.com", "b.example.com"]
    assert result["domains"] == ["example.com"]
    assert result["tags"] == ["cloud", "web"]
    assert result["ports"] == [80, 443]
    assert result["vulns"] == ["CVE-2024-0001", "CVE-2024-0002"]
    assert result["os"] == "Linux"
    assert result["org"] == "Example Org"
    assert result["isp"] == "Example ISP"
    assert result["asn"] == "AS15169"
    assert result["city"] == "Norwell"
    assert result["region_code"] == "MA"
    assert result["country_code"] == "US"
    assert result["country_name"] == "United States"
    assert result["latitude"] == 42.1
    assert result["longitude"] == -70.8
    assert result["last_update"] == "2024-01-01T00:00:00.000000"
    assert result["truncated"] is True
    assert len(result["services"]) == 2
    first_service = result["services"][0]
    assert first_service["port"] == 443
    assert first_service["transport"] == "tcp"
    assert first_service["product"] == "nginx"
    assert first_service["cpe"] == ["cpe:/a:nginx:nginx"]
    assert len(first_service["banner"]) == http_apis.MAX_SHODAN_BANNER_CHARS
    assert result["services"][1]["transport"] is None

    direct_seen: list[httpx.Request] = []

    def direct_handler(request: httpx.Request) -> httpx.Response:
        direct_seen.append(request)
        return httpx.Response(200, json=payload)

    direct = shodan_host_lookup(
        "93.184.216.34",
        api_key="shodan-secret",
        client=_client(direct_handler),
    )
    assert direct["found"] is True
    assert direct["resolved_from"] is None
    assert len(direct_seen) == 1
    assert direct_seen[0].url.path == "/shodan/host/93.184.216.34"


@pytest.mark.parametrize(
    ("status", "phrase"),
    [
        (401, "authentication failed"),
        (403, "denied access"),
        (429, "rate limit"),
    ],
)
def test_shodan_http_errors_redact_secret(
    status: int,
    phrase: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json={"error": "bad key shodan-secret"})

    with pytest.raises(OsintToolError) as excinfo:
        shodan_host_lookup(
            "93.184.216.34",
            api_key="shodan-secret",
            client=_client(handler),
        )
    message = str(excinfo.value)
    assert phrase in message
    assert "HTTP" in message
    assert "shodan-secret" not in message


def test_shodan_not_found_missing_key_validation_and_network_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    not_found = shodan_host_lookup(
        "93.184.216.34",
        api_key="shodan-secret",
        client=_client(
            lambda request: httpx.Response(
                404, json={"error": "No information available for that IP."}
            )
        ),
    )
    assert not_found["found"] is False
    assert not_found["ip"] == "93.184.216.34"
    assert not_found["ports"] == []
    assert not_found["services"] == []

    _clear_env(monkeypatch, "SHODAN_API_KEY")
    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    with pytest.raises(OsintToolError, match="SHODAN_API_KEY is not set"):
        shodan_host_lookup("93.184.216.34", client=_client(should_not_call))
    assert called is False

    for invalid, phrase in (
        ("", "must not be empty"),
        ("127.0.0.1", "public IP address"),
        ("not-an-ip", "invalid domain"),
        ("bad_domain.com", "invalid domain"),
    ):
        with pytest.raises(OsintToolError, match=phrase):
            shodan_host_lookup(invalid, api_key="shodan-secret", client=_client(should_not_call))

    def private_dns(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "Status": 0,
                "Answer": [{"name": "example.com.", "type": 1, "TTL": 60, "data": "10.0.0.5"}],
            },
        )

    with pytest.raises(OsintToolError, match="non-public IP"):
        shodan_host_lookup("example.com", api_key="shodan-secret", client=_client(private_dns))

    with pytest.raises(OsintToolError, match="no public A/AAAA record"):
        shodan_host_lookup(
            "missing.example",
            api_key="shodan-secret",
            client=_client(lambda request: httpx.Response(200, json={"Status": 3})),
        )

    def failing(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "connect failed https://api.shodan.io/shodan/host/8.8.4.4?key=shodan-secret",
            request=request,
        )

    with pytest.raises(OsintToolError) as excinfo:
        shodan_host_lookup(
            "8.8.4.4",
            api_key="shodan-secret",
            client=_client(failing),
        )
    message = str(excinfo.value)
    assert "Shodan request failed" in message
    assert "shodan-secret" not in message

    with pytest.raises(OsintToolError, match="unexpected response shape"):
        shodan_host_lookup(
            "93.184.216.34",
            api_key="shodan-secret",
            client=_client(lambda request: httpx.Response(200, json=[])),
        )


def test_virustotal_auto_kind_success_normalization() -> None:
    payload = {
        "data": {
            "id": "example.com",
            "type": "domain",
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 70,
                    "malicious": 2,
                    "suspicious": 1,
                    "undetected": 5,
                    "timeout": 0,
                },
                "reputation": -10,
                "total_votes": {"harmless": 3, "malicious": 5},
                "last_analysis_date": 1700000000,
                "last_analysis_results": {
                    "EngineB": {
                        "category": "malicious",
                        "result": "phishing",
                        "method": "blacklist",
                    },
                    "EngineA": {
                        "category": "suspicious",
                        "result": "suspicious",
                        "method": "heuristic",
                    },
                    "Clean": {
                        "category": "harmless",
                        "result": None,
                        "method": "blacklist",
                    },
                },
                "categories": {"Fortinet": "Malicious Websites"},
                "tags": ["phishing"],
                "registrar": "Example Registrar",
                "creation_date": 123,
                "last_modification_date": 456,
                "network": "93.184.216.0/24",
                "asn": 15169,
                "as_owner": "Example",
                "country": "US",
                "meaningful_name": "bad.exe",
                "names": ["b.exe", "a.exe"],
                "type_description": "ELF executable",
                "size": 1234,
                "title": "Example title",
                "last_final_url": "https://final.example",
            },
        }
    }
    url_value = "https://example.com/a?b=1"
    expected_url_id = base64.urlsafe_b64encode(url_value.encode()).rstrip(b"=").decode()
    cases = [
        ("Example.COM.", "domain", "example.com", "domains", "example.com", "domain"),
        ("8.8.8.8", "ip", "8.8.8.8", "ip_addresses", "8.8.8.8", "ip-address"),
        ("A" * 64, "hash", "a" * 64, "files", "a" * 64, "file"),
        (url_value, "url", url_value, "urls", expected_url_id, "url"),
    ]

    def make_handler(
        endpoint: str, path_id: str, seen: list[httpx.Request]
    ) -> Callable[[httpx.Request], httpx.Response]:
        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            assert request.url.host == "www.virustotal.com"
            assert request.url.path == f"/api/v3/{endpoint}/{path_id}"
            assert request.headers["x-apikey"] == "vt-secret"
            assert "key" not in request.url.params
            return httpx.Response(200, json=payload)

        return handler

    for indicator, kind, value, endpoint, path_id, gui_kind in cases:
        seen: list[httpx.Request] = []
        result = virustotal_lookup(
            indicator,
            api_key="vt-secret",
            client=_client(make_handler(endpoint, path_id, seen)),
        )
        assert len(seen) == 1
        assert result["source"] == "virustotal"
        assert result["found"] is True
        assert result["indicator"] == value
        assert result["kind"] == kind
        assert result["id"] == "example.com"
        assert result["type"] == "domain"
        assert result["stats"] == {
            "harmless": 70,
            "malicious": 2,
            "suspicious": 1,
            "undetected": 5,
            "timeout": 0,
        }
        assert result["malicious"] == 2
        assert result["suspicious"] == 1
        assert result["harmless"] == 70
        assert result["undetected"] == 5
        assert result["timeout"] == 0
        assert result["reputation"] == -10
        assert result["total_votes"] == {"harmless": 3, "malicious": 5}
        assert result["last_analysis_date"] == 1700000000
        assert result["detections"] == [
            {
                "engine": "EngineA",
                "category": "suspicious",
                "result": "suspicious",
                "method": "heuristic",
            },
            {
                "engine": "EngineB",
                "category": "malicious",
                "result": "phishing",
                "method": "blacklist",
            },
        ]
        assert result["categories"] == {"Fortinet": "Malicious Websites"}
        assert result["tags"] == ["phishing"]
        assert result["names"] == ["a.exe", "b.exe"]
        assert result["meaningful_name"] == "bad.exe"
        assert result["type_description"] == "ELF executable"
        assert result["size"] == 1234
        assert result["registrar"] == "Example Registrar"
        assert result["creation_date"] == 123
        assert result["last_modification_date"] == 456
        assert result["last_final_url"] == "https://final.example"
        assert result["title"] == "Example title"
        assert result["network"] == "93.184.216.0/24"
        assert result["asn"] == 15169
        assert result["as_owner"] == "Example"
        assert result["country"] == "US"
        assert result["gui_url"] == f"https://www.virustotal.com/gui/{gui_kind}/{path_id}"
        assert result["truncated"] is False

    # Explicit kind works and invalid inputs fail before any request.
    explicit = virustotal_lookup(
        "1.1.1.1",
        kind="ip",
        api_key="vt-secret",
        client=_client(lambda request: httpx.Response(200, json=payload)),
    )
    assert explicit["kind"] == "ip"
    assert explicit["indicator"] == "1.1.1.1"

    for indicator, kind, phrase in (
        ("example.com", "md5", "kind must be one of"),
        ("https://example.com", "domain", "invalid domain"),
        ("example.com", "url", "invalid URL indicator"),
        ("abc", "hash", "hash indicator must be"),
        ("127.0.0.1", "ip", "public IP address"),
        ("http://127.0.0.1/x", "url", "public host"),
        ("http://localhost/x", "url", "public host"),
        ("", "auto", "must not be empty"),
    ):
        with pytest.raises(OsintToolError, match=phrase):
            virustotal_lookup(indicator, kind=kind, api_key="vt-secret")


def test_virustotal_not_found_errors_missing_key_and_response_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    not_found = virustotal_lookup(
        "example.com",
        api_key="vt-secret",
        client=_client(
            lambda request: httpx.Response(
                404, json={"error": {"code": "NotFoundError", "message": "not found"}}
            )
        ),
    )
    assert not_found["found"] is False
    assert not_found["indicator"] == "example.com"
    assert not_found["kind"] == "domain"
    assert not_found["stats"] is None
    assert not_found["detections"] == []
    assert not_found["gui_url"] == "https://www.virustotal.com/gui/domain/example.com"

    for status, phrase in (
        (401, "authentication failed"),
        (403, "denied access"),
        (429, "rate limit"),
        (500, "HTTP 500"),
    ):

        def handler(request: httpx.Request, *, status: int = status) -> httpx.Response:
            return httpx.Response(
                status,
                json={"error": {"code": "Err", "message": "bad vt-secret key"}},
            )

        with pytest.raises(OsintToolError) as excinfo:
            virustotal_lookup("example.com", api_key="vt-secret", client=_client(handler))
        message = str(excinfo.value)
        assert phrase in message
        assert "vt-secret" not in message

    _clear_env(monkeypatch, "VIRUSTOTAL_API_KEY")
    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    with pytest.raises(OsintToolError, match="VIRUSTOTAL_API_KEY is not set"):
        virustotal_lookup("example.com", client=_client(should_not_call))
    assert called is False

    with pytest.raises(OsintToolError, match="unexpected response shape"):
        virustotal_lookup(
            "example.com",
            api_key="vt-secret",
            client=_client(lambda request: httpx.Response(200, json={})),
        )
    with pytest.raises(OsintToolError, match="non-JSON response"):
        virustotal_lookup(
            "example.com",
            api_key="vt-secret",
            client=_client(lambda request: httpx.Response(200, text="not json")),
        )

    monkeypatch.setattr(http_apis, "MAX_RESPONSE_BYTES", 64)
    with pytest.raises(OsintToolError, match="exceeded 64 byte limit"):
        virustotal_lookup(
            "example.com",
            api_key="vt-secret",
            client=_client(lambda request: httpx.Response(200, json={"data": "x" * 200})),
        )


def test_ip2location_lookup_success_errors_and_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = {
        "ip": "8.8.8.8",
        "country_code": "US",
        "country_name": "United States of America",
        "region_name": "California",
        "district": "Santa Clara County",
        "city_name": "Mountain View",
        "zip_code": "94035",
        "latitude": 37.38605,
        "longitude": -122.08385,
        "time_zone": "-07:00",
        "asn": "15169",
        "as": "Google LLC",
        "isp": "Google LLC",
        "domain": "google.com",
        "net_speed": "T1",
        "usage_type": "DCH",
        "address_type": "Anycast",
        "is_proxy": False,
        "fraud_score": 0,
        "as_info": {
            "as_number": "15169",
            "as_name": "Google LLC",
            "as_domain": "google.com",
            "as_usage_type": "DCH",
            "as_cidr": "8.8.8.0/24",
        },
        "proxy": {
            "last_seen": 13,
            "proxy_type": "DCH",
            "threat": "-",
            "provider": "-",
            "is_vpn": False,
            "is_tor": False,
            "is_data_center": True,
            "is_public_proxy": False,
            "is_web_proxy": False,
            "is_web_crawler": False,
            "is_ai_crawler": False,
            "is_residential_proxy": False,
            "is_consumer_privacy_network": False,
            "is_enterprise_private_network": False,
            "is_spammer": False,
            "is_scanner": False,
            "is_botnet": False,
            "is_bogon": False,
        },
    }
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.url.host == "api.ip2location.io"
        assert request.url.path == "/"
        assert request.url.params["ip"] == "8.8.8.8"
        assert request.url.params["format"] == "json"
        assert "key" not in request.url.params
        assert request.headers["authorization"] == "Bearer ip2-secret"
        assert request.headers["user-agent"] == "ScoutOSINT/0.2 (+local-research-harness)"
        return httpx.Response(200, json=payload)

    result = ip2location_lookup("8.8.8.8", api_key="ip2-secret", client=_client(handler))
    assert len(seen) == 1
    assert result["source"] == "ip2location.io"
    assert result["found"] is True
    assert result["ip"] == "8.8.8.8"
    assert result["country_code"] == "US"
    assert result["country_name"] == "United States of America"
    assert result["region_name"] == "California"
    assert result["district"] == "Santa Clara County"
    assert result["city_name"] == "Mountain View"
    assert result["zip_code"] == "94035"
    assert result["latitude"] == 37.38605
    assert result["longitude"] == -122.08385
    assert result["time_zone"] == "-07:00"
    assert result["asn"] == "15169"
    assert result["as_name"] == "Google LLC"
    assert result["as_domain"] == "google.com"
    assert result["as_cidr"] == "8.8.8.0/24"
    assert result["as_usage_type"] == "DCH"
    assert result["isp"] == "Google LLC"
    assert result["domain"] == "google.com"
    assert result["net_speed"] == "T1"
    assert result["usage_type"] == "DCH"
    assert result["address_type"] == "Anycast"
    assert result["is_proxy"] is False
    assert result["fraud_score"] == 0
    proxy = result["proxy"]
    assert isinstance(proxy, dict)
    assert proxy["type"] == "DCH"
    assert proxy["threat"] == "-"
    assert proxy["last_seen_days"] == 13
    assert proxy["is_data_center"] is True
    assert proxy["is_vpn"] is False

    for status, phrase in (
        (400, "rejected the request"),
        (401, "authentication failed"),
        (402, "credits exhausted"),
        (403, "denied access"),
        (429, "rate limit"),
    ):

        def failing(
            request: httpx.Request,
            *,
            status: int = status,
        ) -> httpx.Response:
            return httpx.Response(
                status,
                json={
                    "error": {
                        "error_code": 10000,
                        "error_message": "Invalid API key ip2-secret",
                    }
                },
            )

        with pytest.raises(OsintToolError) as excinfo:
            ip2location_lookup("8.8.8.8", api_key="ip2-secret", client=_client(failing))
        message = str(excinfo.value)
        assert phrase in message
        assert "ip2-secret" not in message

    with pytest.raises(OsintToolError, match="IP2Location error 10000"):
        ip2location_lookup(
            "8.8.8.8",
            api_key="ip2-secret",
            client=_client(
                lambda request: httpx.Response(
                    200,
                    json={
                        "error": {
                            "error_code": 10000,
                            "error_message": "Invalid API key",
                        }
                    },
                )
            ),
        )

    _clear_env(monkeypatch, "IP2LOCATION_API_KEY")
    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json=payload)

    with pytest.raises(OsintToolError, match="IP2LOCATION_API_KEY is not set"):
        ip2location_lookup("8.8.8.8", client=_client(should_not_call))
    assert called is False

    for invalid, phrase in (
        ("not-an-ip", "invalid IP"),
        ("10.0.0.1", "public IP address"),
        ("127.0.0.1", "public IP address"),
    ):
        with pytest.raises(OsintToolError, match=phrase):
            ip2location_lookup(invalid, api_key="ip2-secret", client=_client(should_not_call))

    with pytest.raises(OsintToolError, match="unexpected response shape"):
        ip2location_lookup(
            "8.8.8.8",
            api_key="ip2-secret",
            client=_client(lambda request: httpx.Response(200, json=[])),
        )


def test_whois_lookup_reuses_passive_rdap_and_handles_errors() -> None:
    payload = {
        "objectClassName": "domain",
        "ldhName": "example.com",
        "status": ["client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "handle": "TEST-REG",
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "Example Registrar, Inc."],
                    ],
                ],
            }
        ],
        "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}],
    }
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert str(request.url) == "https://rdap.org/domain/example.com"
        return httpx.Response(200, json=payload)

    result = whois_lookup("Example.COM.", client=_client(handler))
    assert len(seen) == 1
    assert result["domain"] == "example.com"
    assert result["found"] is True
    assert result["registrar"] == "Example Registrar, Inc."
    assert result["registration_date"] == "2000-01-01T00:00:00Z"
    assert result["expiration_date"] == "2030-01-01T00:00:00Z"
    assert result["statuses"] == ["client transfer prohibited"]
    assert result["nameservers"] == ["A.IANA-SERVERS.NET"]
    assert result["source"] == "rdap.org"
    assert result["error"] is None

    called = False

    def should_not_call(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json=payload)

    invalid = whois_lookup("bad domain", client=_client(should_not_call))
    assert invalid["found"] is False
    assert invalid["error"] is not None
    assert invalid["error"].startswith("invalid domain")
    assert called is False

    not_found = whois_lookup(
        "example.com",
        client=_client(lambda request: httpx.Response(404, json={"errorCode": 404})),
    )
    assert not_found["found"] is False
    assert not_found["error"] is None
