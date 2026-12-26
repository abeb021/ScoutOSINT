from __future__ import annotations

import sys
from pathlib import Path

import pytest

from scout.mcp_config import (
    MCPConfigStore,
    mask_server_config,
    mcp_templates,
    validate_config_for_api,
)
from scout.mcp_config import test_server_config as check_server_config
from scout.tools.gateway import MCPServerConfig, SandboxMode


def test_mcp_config_store_upsert_delete_and_mask(tmp_path: Path) -> None:
    store = MCPConfigStore(tmp_path)
    configs = store.load()
    assert [config.id for config in configs] == ["fixture"]

    new_config = MCPServerConfig(
        id="custom",
        command="${SCOUT_MCP_PYTHON:-python3}",
        args=["-m", "custom_server"],
        env={"API_TOKEN": "${CUSTOM_TOKEN:-}"},
    )
    assert new_config.sandbox.value == "bubblewrap"
    assert new_config.allow_network is False
    store.upsert(new_config)
    loaded = store.load()
    assert {config.id for config in loaded} == {"fixture", "custom"}
    assert store.path.exists()
    assert store.path.stat().st_mode & 0o777 == 0o600

    masked = mask_server_config(new_config)
    assert masked["env"]["API_TOKEN"] == "${CUSTOM_TOKEN:-}"

    literal = MCPServerConfig(
        id="literal",
        command="python3",
        env={"API_TOKEN": "raw-secret-value"},
    )
    masked_literal = mask_server_config(literal)
    assert masked_literal["env"]["API_TOKEN"] == "***"
    with pytest.raises(ValueError, match="environment reference"):
        validate_config_for_api(literal)

    unresolved = MCPServerConfig(
        id="unresolved",
        command="python3",
        env={"API_TOKEN": "${SCOUT_UNSET_TOKEN_FOR_TEST}"},
    )
    with pytest.raises(ValueError, match="unresolved environment reference"):
        validate_config_for_api(unresolved)

    secret_arg = MCPServerConfig(
        id="secret-arg",
        command="python3",
        args=["--token=sk-live-1234567890abcdef"],
    )
    with pytest.raises(ValueError, match="literal secret"):
        validate_config_for_api(secret_arg)
    masked_secret = mask_server_config(secret_arg)
    assert masked_secret["args"] == ["***"]

    dup = [
        MCPServerConfig(id="same", command="python3", args=["-m", "x"]),
        MCPServerConfig(id="same", command="python3", args=["-m", "y"]),
    ]
    with pytest.raises(ValueError, match="duplicate MCP server id"):
        store.save(dup)

    store.delete("custom")
    assert [config.id for config in store.load()] == ["fixture"]
    with pytest.raises(KeyError):
        store.delete("missing")


def test_mcp_templates_and_server_test() -> None:
    templates = mcp_templates()
    ids = {template.id for template in templates}
    assert ids == {
        "web-public-sources",
        "dns-auth-builtin",
        "osint-tools",
        "intel-sources",
        "passive-dns-whois",
        "public-search",
        "internal-data",
    }
    assert "fixture" not in ids

    fixture = MCPServerConfig(
        id="fixture",
        command=sys.executable,
        args=["-m", "scout.mcp_fixture.server"],
        sandbox=SandboxMode.DIRECT,
    )
    result = check_server_config(fixture)
    assert result["ok"] is True
    assert len(result["tools"]) == 8
    assert any(tool["tool_class"] == "active" for tool in result["tools"])

    web_builtin = next(t for t in templates if t.id == "web-public-sources").config
    assert "web_fetch" in web_builtin.tool_overrides
    assert "rdap_ip_lookup" in web_builtin.tool_overrides
    rdap_override = web_builtin.tool_overrides["rdap_ip_lookup"]
    assert rdap_override.tool_class == "passive"
    assert rdap_override.noise_level == "low"
    assert rdap_override.rate_limit is not None

    dns_builtin = next(t for t in templates if t.id == "dns-auth-builtin").config
    dns_result = check_server_config(dns_builtin)
    assert dns_result["ok"] is True
    assert len(dns_result["tools"]) == 10
    assert all(tool["tool_class"] == "passive" for tool in dns_result["tools"])

    broken = MCPServerConfig(id="broken", command="definitely-not-a-real-command")
    failed = check_server_config(broken)
    assert failed["ok"] is False
    assert failed["error"]


def test_persisted_legacy_fetch_override_is_migrated_to_web_fetch() -> None:
    legacy = MCPServerConfig.model_validate(
        {
            "id": "web",
            "command": sys.executable,
            "args": ["-m", "scout.web_mcp.server"],
            "tool_overrides": {
                "fetch_public_page": {
                    "tool_class": "passive",
                    "noise_level": "low",
                    "rate_limit": {"max_calls": 30, "per_seconds": 60},
                }
            },
        }
    )
    assert "web_fetch" in legacy.tool_overrides
    assert "fetch_public_page" not in legacy.tool_overrides
    override = legacy.tool_overrides["web_fetch"]
    assert override.rate_limit is not None
    assert override.rate_limit.max_calls == 30


def test_placeholder_secret_defaults_rejected_and_masked() -> None:
    env_secret = MCPServerConfig(
        id="env-secret-default",
        command="python3",
        env={"SEARCH_API_KEY": "${SEARCH_API_KEY:-literal-secret-value}"},
    )
    with pytest.raises(ValueError, match=r"literal secret|secret default"):
        validate_config_for_api(env_secret)
    masked_env = mask_server_config(env_secret)
    assert "literal-secret-value" not in str(masked_env)
    assert masked_env["env"]["SEARCH_API_KEY"] == "${SEARCH_API_KEY:-***}"

    arg_secret = MCPServerConfig(
        id="arg-secret-default",
        command="python3",
        args=["--api-key=${OTHER_TOKEN:-othersecret}"],
    )
    with pytest.raises(ValueError, match=r"literal secret|secret default"):
        validate_config_for_api(arg_secret)
    masked_arg = mask_server_config(arg_secret)
    assert "othersecret" not in str(masked_arg)
    assert masked_arg["args"] == ["--api-key=${OTHER_TOKEN:-***}"]

    arg_separate = MCPServerConfig(
        id="arg-separate-secret",
        command="python3",
        args=["--token", "${OTHER_TOKEN:-separatesecret}"],
    )
    with pytest.raises(ValueError, match=r"literal secret|secret default"):
        validate_config_for_api(arg_separate)
    masked_separate = mask_server_config(arg_separate)
    assert "separatesecret" not in str(masked_separate)
    assert masked_separate["args"] == ["--token", "${OTHER_TOKEN:-***}"]

    literal_in_placeholder = MCPServerConfig(
        id="literal-in-placeholder",
        command="python3",
        args=["--url=${SCOUT_URL:-https://example.test/?token=sk-live-1234567890abcdef}"],
    )
    with pytest.raises(ValueError, match="literal secret"):
        validate_config_for_api(literal_in_placeholder)
    masked_literal = mask_server_config(literal_in_placeholder)
    assert "sk-live-1234567890abcdef" not in str(masked_literal)

    empty_defaults = MCPServerConfig(
        id="empty-defaults",
        command="${SCOUT_MCP_PYTHON:-python3}",
        args=["--api-key=${OTHER_TOKEN:-}", "--host=${HOST:-127.0.0.1}"],
        env={
            "SEARCH_API_KEY": "${SEARCH_API_KEY:-}",
            "HOST": "${HOST:-127.0.0.1}",
        },
    )
    validate_config_for_api(empty_defaults)
    masked_empty = mask_server_config(empty_defaults)
    assert masked_empty["env"]["SEARCH_API_KEY"] == "${SEARCH_API_KEY:-}"
    assert masked_empty["env"]["HOST"] == "${HOST:-127.0.0.1}"
    assert masked_empty["command"] == "${SCOUT_MCP_PYTHON:-python3}"
    assert masked_empty["args"] == [
        "--api-key=${OTHER_TOKEN:-}",
        "--host=${HOST:-127.0.0.1}",
    ]


def test_placeholder_secret_in_env_other_key_and_default_pattern_rejected() -> None:
    secret_name = MCPServerConfig(
        id="secret-name-placeholder",
        command="python3",
        env={"X": "${SEARCH_API_KEY:-hiddenvalue}"},
    )
    with pytest.raises(ValueError, match=r"literal secret|secret default"):
        validate_config_for_api(secret_name)

    token_default = MCPServerConfig(
        id="token-default-in-placeholder",
        command="python3",
        env={"X": "${SCOUT_VALUE:-api_key=hiddenvalue}"},
    )
    with pytest.raises(ValueError, match=r"literal secret|secret default"):
        validate_config_for_api(token_default)
    assert "hiddenvalue" not in str(mask_server_config(token_default))


def test_mcp_config_rejects_ambiguous_dotted_server_id() -> None:
    ambiguous = MCPServerConfig(id="a.b", command="python3", args=["-m", "server"])
    with pytest.raises(ValueError, match="ambiguous MCP server id"):
        validate_config_for_api(ambiguous)
