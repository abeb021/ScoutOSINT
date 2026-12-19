from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from scout.domain.tools import NoiseLevel, ToolClass
from scout.tools.gateway import MCPGateway, ToolNotFoundError, default_mcp_configs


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
