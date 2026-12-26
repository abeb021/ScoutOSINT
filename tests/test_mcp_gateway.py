from __future__ import annotations

import json
import sys
import textwrap
from concurrent.futures import ThreadPoolExecutor

import pytest

from scout.domain.tools import NoiseLevel, ToolClass
from scout.tools.gateway import (
    MCPGateway,
    MCPServerConfig,
    SandboxMode,
    ToolGatewayError,
    ToolNotFoundError,
    default_mcp_configs,
)


def test_fixture_mcp_gateway_manifests_and_tool_calls() -> None:
    with MCPGateway(default_mcp_configs(), timeout=10) as gateway:
        manifests = {manifest.name: manifest for manifest in gateway.list_manifests()}
        assert {
            "search_username",
            "fetch_profile",
            "search_company",
            "lookup_company",
            "whois_domain",
            "dns_lookup",
            "passive_dns",
            "active_probe",
        }.issubset(manifests)
        assert manifests["search_username"].tool_class is ToolClass.PASSIVE
        assert manifests["search_username"].noise_level is NoiseLevel.NONE
        assert manifests["fetch_profile"].tool_class is ToolClass.PASSIVE
        assert manifests["search_company"].tool_class is ToolClass.PASSIVE
        assert manifests["whois_domain"].tool_class is ToolClass.PASSIVE
        assert manifests["active_probe"].tool_class is ToolClass.ACTIVE
        assert manifests["active_probe"].noise_level is NoiseLevel.HIGH

        result = gateway.call_tool("fixture.search_username", {"username": "@DEMO"})
        assert result.content_type == "application/json"
        parsed = result.parsed_json
        assert isinstance(parsed, dict)
        matches = parsed["matches"]
        assert isinstance(matches, list)
        assert len(matches) == 2
        assert matches[0]["username"] == "demo"

        fetched = gateway.call_tool("fixture.fetch_profile", {"profile_id": "prof_demo_gh"})
        fetched_parsed = fetched.parsed_json
        assert isinstance(fetched_parsed, dict)
        profile = fetched_parsed["profile"]
        assert isinstance(profile, dict)
        assert profile["display_name"] == "Demo Person"

        company = gateway.call_tool("fixture.search_company", {"query": "acme"})
        assert isinstance(company.parsed_json, dict)
        assert company.parsed_json["matches"][0]["legal_name"] == "Acme Research Ltd"
        whois = gateway.call_tool("fixture.whois_domain", {"domain": "https://acme.example/x"})
        assert isinstance(whois.parsed_json, dict)
        assert whois.parsed_json["registrant"] == "Acme Research Ltd"
        dns = gateway.call_tool("fixture.dns_lookup", {"domain": "acme.example"})
        assert isinstance(dns.parsed_json, dict)
        assert dns.parsed_json["records"]["A"] == ["203.0.113.10"]

        with pytest.raises(ToolNotFoundError):
            gateway.call_tool("fixture.nope", {})


def test_mcp_gateway_serializes_concurrent_tool_calls() -> None:
    with MCPGateway(default_mcp_configs(), timeout=10) as gateway:
        usernames = ["demo", "ghost", "demo", "ghost", "demo", "ghost", "demo", "ghost"]

        def call(username: str) -> tuple[str, int]:
            result = gateway.call_tool("fixture.search_username", {"username": username})
            parsed = result.parsed_json
            assert isinstance(parsed, dict)
            matches = parsed.get("matches")
            assert isinstance(matches, list)
            return username, len(matches)

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(call, usernames))
        assert all(
            (count == 2 if username == "demo" else count == 0) for username, count in outcomes
        )


_FAKE_MANIFEST_SERVER = textwrap.dedent(
    """
    import json
    import sys

    tools = json.loads(sys.argv[1])
    for line in sys.stdin:
        message = json.loads(line)
        method = message.get("method")
        if method == "initialize":
            print(
                json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {}}),
                flush=True,
            )
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            print(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": message["id"],
                        "result": {"tools": tools},
                    }
                ),
                flush=True,
            )
    """
)


def _manifest_server(server_id: str, tool_names: list[str]) -> MCPServerConfig:
    tools = [{"name": name, "inputSchema": {"type": "object"}} for name in tool_names]
    return MCPServerConfig(
        id=server_id,
        command=sys.executable,
        args=["-u", "-c", _FAKE_MANIFEST_SERVER, json.dumps(tools)],
        sandbox=SandboxMode.DIRECT,
        timeout_seconds=5.0,
    )


def test_mcp_gateway_rejects_ambiguous_dotted_server_namespace() -> None:
    gateway = MCPGateway(
        [_manifest_server("a", ["b.c"]), _manifest_server("a.b", ["c"])], timeout=5.0
    )
    try:
        with pytest.raises(ToolGatewayError, match=r"ambiguous|namespace|duplicate"):
            gateway.connect()
    finally:
        gateway.close()


def test_mcp_gateway_rejects_duplicate_tool_names_on_server() -> None:
    gateway = MCPGateway([_manifest_server("dup", ["lookup", "lookup"])], timeout=5.0)
    try:
        with pytest.raises(ToolGatewayError, match="duplicate tool name"):
            gateway.connect()
        assert gateway._processes == {}
        assert gateway._manifests == {}
    finally:
        gateway.close()


def test_mcp_gateway_allows_unique_manifests_across_servers() -> None:
    with MCPGateway(
        [_manifest_server("alpha", ["lookup"]), _manifest_server("beta", ["lookup"])],
        timeout=5.0,
    ) as gateway:
        assert {manifest.id for manifest in gateway.list_manifests()} == {
            "alpha.lookup",
            "beta.lookup",
        }
