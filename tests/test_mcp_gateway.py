from __future__ import annotations

import pytest

from scout.domain.tools import NoiseLevel, ToolClass
from scout.tools.gateway import MCPGateway, ToolNotFoundError, default_mcp_configs


def test_fixture_mcp_gateway_manifests_and_tool_calls() -> None:
    with MCPGateway(default_mcp_configs(), timeout=10) as gateway:
        manifests = {manifest.name: manifest for manifest in gateway.list_manifests()}
        assert set(manifests) == {"search_username", "fetch_profile", "active_probe"}
        assert manifests["search_username"].tool_class is ToolClass.PASSIVE
        assert manifests["search_username"].noise_level is NoiseLevel.NONE
        assert manifests["fetch_profile"].tool_class is ToolClass.PASSIVE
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

        with pytest.raises(ToolNotFoundError):
            gateway.call_tool("fixture.nope", {})
