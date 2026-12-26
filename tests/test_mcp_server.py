from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from scout.tools.gateway import MCPGateway, MCPServerConfig, SandboxMode, ToolGatewayError

READ_ONLY_TOOL_NAMES = {
    "scout_list_cases",
    "scout_get_case",
    "scout_get_map",
    "scout_list_evidence",
    "scout_list_playbooks",
    "scout_list_skills",
    "scout_get_skill",
    "scout_get_run",
    "scout_list_runs",
    "scout_list_approvals",
    "scout_get_report",
    "scout_get_dossier",
    "scout_get_diagram",
}
WRITE_TOOL_NAMES = {
    "scout_create_case",
    "scout_start_run",
    "scout_resolve_approval",
    "scout_add_entity",
    "scout_update_entity",
    "scout_delete_entity",
    "scout_merge_entities",
    "scout_add_relationship",
    "scout_run_benchmark",
}
VALID_WRITE_ARGS = {
    "scout_create_case": {
        "title": "title",
        "question": "question",
        "selector": "selector",
        "scope": "scope",
        "authorization": "authorization",
    },
    "scout_start_run": {"case_id": "case_x", "mode": "unrestricted"},
    "scout_resolve_approval": {
        "case_id": "case_x",
        "approval_id": "appr_x",
        "approved": True,
        "approval_token": "token",
    },
    "scout_add_entity": {"case_id": "case_x", "name": "Demo"},
    "scout_update_entity": {"case_id": "case_x", "entity_id": "ent_x"},
    "scout_delete_entity": {"case_id": "case_x", "entity_id": "ent_x"},
    "scout_merge_entities": {"case_id": "case_x", "target_id": "ent_x"},
    "scout_add_relationship": {
        "case_id": "case_x",
        "source_id": "ent_a",
        "target_id": "ent_b",
        "kind": "uses",
    },
    "scout_run_benchmark": {},
}


def _json_payload(response: dict[str, Any] | None) -> dict[str, Any]:
    assert response is not None
    result = response["result"]
    payload: dict[str, Any] = json.loads(result["content"][0]["text"])
    return payload


def test_scout_mcp_server_exposes_case_workflow(tmp_path: Path) -> None:
    config = MCPServerConfig(
        id="scout",
        command=sys.executable,
        args=["-m", "scout.mcp_server.server"],
        sandbox=SandboxMode.DIRECT,
        env={
            "SCOUT_DATA_DIR": str(tmp_path / "data"),
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            "SCOUT_MCP_ALLOW_WRITE": "1",
        },
    )
    with MCPGateway([config], timeout=20) as gateway:
        tools = {manifest.name for manifest in gateway.list_manifests()}
        assert "scout_create_case" in tools
        assert "scout_start_run" in tools
        assert "scout_get_report" in tools
        assert "scout_list_skills" in tools
        assert "scout_get_skill" in tools
        assert "scout_update_entity" in tools
        assert "scout_delete_entity" in tools
        assert "scout_merge_entities" in tools

        skills = gateway.call_tool("scout.scout_list_skills", {})
        assert isinstance(skills.parsed_json, dict)
        assert skills.parsed_json["pack"]["license"] == "MIT"
        assert any(item["id"] == "domain-infrastructure" for item in skills.parsed_json["skills"])
        skill_md = gateway.call_tool(
            "scout.scout_get_skill",
            {"skill_id": "evidence-integrity", "format": "markdown"},
        )
        assert isinstance(skill_md.parsed_json, dict)
        assert "# Evidence integrity" in skill_md.parsed_json["content"]

        empty = gateway.call_tool("scout.scout_list_cases", {})
        assert isinstance(empty.parsed_json, dict)
        assert empty.parsed_json["cases"] == []

        created = gateway.call_tool(
            "scout.scout_create_case",
            {
                "title": "MCP created case",
                "question": "Which profiles belong to @demo?",
                "selector": "@demo",
                "scope": "Synthetic fixture only",
                "authorization": "Synthetic fixture data",
            },
        )
        assert isinstance(created.parsed_json, dict)
        case_id = created.parsed_json["case"]["id"]
        assert case_id.startswith("case_")

        run_result = gateway.call_tool(
            "scout.scout_start_run",
            {
                "case_id": case_id,
                "mode": "restricted",
                "playbook": "person_username",
                "max_steps": 8,
            },
        )
        assert isinstance(run_result.parsed_json, dict)
        assert run_result.parsed_json["run"]["status"] == "completed"

        research_map = gateway.call_tool("scout.scout_get_map", {"case_id": case_id})
        assert isinstance(research_map.parsed_json, dict)
        kinds = {node["kind"] for node in research_map.parsed_json["map"]["nodes"]}
        assert {"question", "evidence", "finding"} <= kinds

        report = gateway.call_tool(
            "scout.scout_get_report", {"case_id": case_id, "format": "markdown"}
        )
        assert isinstance(report.parsed_json, dict)
        assert "## Confirmed findings" in report.parsed_json["content"]

        dossier = gateway.call_tool(
            "scout.scout_get_dossier", {"case_id": case_id, "format": "markdown"}
        )
        assert isinstance(dossier.parsed_json, dict)
        assert "# Dossier" in dossier.parsed_json["content"]

        entity_a = gateway.call_tool(
            "scout.scout_add_entity",
            {"case_id": case_id, "name": "Demo Person", "entity_type": "person"},
        )
        entity_b = gateway.call_tool(
            "scout.scout_add_entity",
            {"case_id": case_id, "name": "demo.example", "entity_type": "domain"},
        )
        assert isinstance(entity_a.parsed_json, dict)
        assert isinstance(entity_b.parsed_json, dict)
        relation = gateway.call_tool(
            "scout.scout_add_relationship",
            {
                "case_id": case_id,
                "source_id": entity_a.parsed_json["node"]["id"],
                "target_id": entity_b.parsed_json["node"]["id"],
                "kind": "uses",
                "note": "MCP relationship",
            },
        )
        assert isinstance(relation.parsed_json, dict)
        assert relation.parsed_json["edge"]["kind"] == "uses"
        evidence = gateway.call_tool("scout.scout_list_evidence", {"case_id": case_id})
        assert isinstance(evidence.parsed_json, dict)
        evidence_id = evidence.parsed_json["evidence"][0]["id"]
        identity = gateway.call_tool(
            "scout.scout_add_entity",
            {
                "case_id": case_id,
                "name": "Alice GitHub",
                "entity_type": "profile",
                "username": "alice",
                "email": "alice@example.org",
                "profile_url": "https://github.com/alice",
                "photo_url": "https://cdn.example.org/alice.png",
                "platforms": ["GitHub", "Mastodon"],
                "status": "confirmed",
                "confidence": 0.9,
                "evidence_ids": [evidence_id],
                "attributes": {"source": "manual"},
            },
        )
        assert isinstance(identity.parsed_json, dict)
        identity_node = identity.parsed_json["node"]
        assert identity_node["entity_type"] == "profile"
        assert identity_node["username"] == "alice"
        assert identity_node["email"] == "alice@example.org"
        assert identity_node["photo_url"] == "https://cdn.example.org/alice.png"
        assert identity_node["platforms"] == ["GitHub", "Mastodon"]
        assert identity_node["status"] == "confirmed"
        assert identity_node["confidence"] == 0.9
        assert identity_node["evidence_ids"] == [evidence_id]
        assert identity_node["attributes"] == {"source": "manual"}
        identity_rel = gateway.call_tool(
            "scout.scout_add_relationship",
            {
                "case_id": case_id,
                "source_id": identity_node["id"],
                "target_id": entity_b.parsed_json["node"]["id"],
                "kind": "has_account",
                "evidence_ids": [evidence_id],
                "confidence": 0.75,
            },
        )
        assert isinstance(identity_rel.parsed_json, dict)
        assert identity_rel.parsed_json["edge"]["kind"] == "has_account"
        diagram = gateway.call_tool(
            "scout.scout_get_diagram", {"case_id": case_id, "format": "mermaid"}
        )
        assert isinstance(diagram.parsed_json, dict)
        assert "flowchart LR" in diagram.parsed_json["content"]
        chart = gateway.call_tool("scout.scout_get_diagram", {"case_id": case_id})
        assert isinstance(chart.parsed_json, dict)
        diagram_node = next(
            node
            for node in chart.parsed_json["diagram"]["nodes"]
            if node["id"] == identity_node["id"]
        )
        assert diagram_node["photo_url"] == "https://cdn.example.org/alice.png"
        assert diagram_node["username"] == "alice"
        assert diagram_node["evidence"][0]["id"] == evidence_id
        chart_svg = gateway.call_tool(
            "scout.scout_get_diagram", {"case_id": case_id, "format": "svg"}
        )
        assert isinstance(chart_svg.parsed_json, dict)
        assert "<svg" in chart_svg.parsed_json["content"]
        assert "Alice GitHub" in chart_svg.parsed_json["content"]
        assert "https://cdn.example.org/alice.png" in chart_svg.parsed_json["content"]

        updated = gateway.call_tool(
            "scout.scout_update_entity",
            {
                "case_id": case_id,
                "entity_id": identity_node["id"],
                "status": "confirmed",
                "notes": "MCP updated",
                "platforms": ["GitHub"],
                "attributes": {"verified": True},
            },
        )
        assert isinstance(updated.parsed_json, dict)
        assert updated.parsed_json["node"]["notes"] == "MCP updated"
        assert updated.parsed_json["node"]["platforms"] == ["GitHub"]
        assert updated.parsed_json["node"]["status"] == "confirmed"
        assert updated.parsed_json["node"]["attributes"] == {"verified": True}

        duplicate = gateway.call_tool(
            "scout.scout_add_entity",
            {
                "case_id": case_id,
                "name": "Alice Duplicate",
                "entity_type": "username",
                "email": "alice@example.org",
                "identifiers": ["@alice"],
            },
        )
        assert isinstance(duplicate.parsed_json, dict)
        duplicate_id = duplicate.parsed_json["node"]["id"]
        merged = gateway.call_tool(
            "scout.scout_merge_entities",
            {
                "case_id": case_id,
                "target_id": identity_node["id"],
                "source_ids": [duplicate_id],
            },
        )
        assert isinstance(merged.parsed_json, dict)
        assert merged.parsed_json["node"]["id"] == identity_node["id"]
        assert merged.parsed_json["merged_source_ids"] == [duplicate_id]
        assert merged.parsed_json["node"]["username"] == "alice"
        assert merged.parsed_json["node"]["notes"] == "MCP updated"

        disposable = gateway.call_tool(
            "scout.scout_add_entity",
            {"case_id": case_id, "name": "Disposable", "entity_type": "other"},
        )
        assert isinstance(disposable.parsed_json, dict)
        disposable_id = disposable.parsed_json["node"]["id"]
        deleted = gateway.call_tool(
            "scout.scout_delete_entity",
            {"case_id": case_id, "entity_id": disposable_id},
        )
        assert isinstance(deleted.parsed_json, dict)
        assert deleted.parsed_json["removed"]["id"] == disposable_id
        final_map = gateway.call_tool("scout.scout_get_map", {"case_id": case_id})
        assert isinstance(final_map.parsed_json, dict)
        final_ids = {node["id"] for node in final_map.parsed_json["map"]["nodes"]}
        assert disposable_id not in final_ids
        assert duplicate_id not in final_ids
        assert identity_node["id"] in final_ids

        with pytest.raises(ToolGatewayError, match="case_missing"):
            gateway.call_tool("scout.scout_get_case", {"case_id": "case_missing"})


def _clear_mcp_env(monkeypatch: pytest.MonkeyPatch) -> None:
    from scout.mcp_server import server as mcp_server

    for name in (
        mcp_server.ALLOW_WRITE_ENV,
        mcp_server.ALLOW_UNRESTRICTED_ENV,
        mcp_server.APPROVAL_TOKEN_ENV,
        mcp_server.OPERATOR_ENV,
    ):
        monkeypatch.delenv(name, raising=False)


def test_scout_mcp_server_is_read_only_by_default(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from scout.mcp_server import server as mcp_server

    _clear_mcp_env(monkeypatch)
    monkeypatch.setenv("SCOUT_DATA_DIR", str(tmp_path / "data"))

    def fail_service() -> object:
        raise AssertionError("service must not be started for refused tools")

    monkeypatch.setattr(mcp_server, "get_service", fail_service)
    listed = mcp_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert listed is not None
    names = {tool["name"] for tool in listed["result"]["tools"]}
    assert names == READ_ONLY_TOOL_NAMES
    assert names.isdisjoint(WRITE_TOOL_NAMES)

    for name in sorted(WRITE_TOOL_NAMES):
        response = mcp_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": name, "arguments": VALID_WRITE_ARGS[name]},
            }
        )
        assert response is not None
        assert response["result"]["isError"] is True
        payload = _json_payload(response)
        assert payload["status"] == "permission_denied"
        assert payload["reason"] == "write_disabled"
        assert payload["tool"] == name
        assert "--allow-write" in payload["how_to_enable"]
        assert mcp_server.ALLOW_WRITE_ENV in payload["how_to_enable"]


def test_scout_mcp_server_write_opt_in_and_unrestricted_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scout.domain.policy import AutonomyMode
    from scout.mcp_server import server as mcp_server

    _clear_mcp_env(monkeypatch)
    monkeypatch.setenv(mcp_server.ALLOW_WRITE_ENV, "1")

    class FakeRun:
        def model_dump(self, mode: str = "json") -> dict[str, str]:
            return {"id": "run_1", "status": "completed"}

    class FakeService:
        def __init__(self) -> None:
            self.start_calls: list[dict[str, object]] = []
            self.resolve_calls: list[dict[str, object]] = []

        def start_run(
            self,
            case_id: str,
            *,
            mode: AutonomyMode,
            playbook: str,
            max_steps: int,
            background: bool = False,
        ) -> FakeRun:
            self.start_calls.append(
                {
                    "case_id": case_id,
                    "mode": mode,
                    "playbook": playbook,
                    "max_steps": max_steps,
                    "background": background,
                }
            )
            return FakeRun()

        def resolve_approval(self, *args: object, **kwargs: object) -> dict[str, object]:
            self.resolve_calls.append({"args": args, "kwargs": kwargs})
            return {"approval": {"id": "appr_x"}}

    fake = FakeService()
    monkeypatch.setattr(mcp_server, "get_service", lambda: fake)

    listed = mcp_server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert listed is not None
    names = {tool["name"] for tool in listed["result"]["tools"]}
    assert names == READ_ONLY_TOOL_NAMES | (WRITE_TOOL_NAMES - {"scout_resolve_approval"})

    # Approval resolution stays hidden/refused until a server credential is configured.
    resolve_response = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "scout_resolve_approval",
                "arguments": VALID_WRITE_ARGS["scout_resolve_approval"],
            },
        }
    )
    resolve_payload = _json_payload(resolve_response)
    assert resolve_response is not None
    assert resolve_response["result"]["isError"] is True
    assert resolve_payload["status"] == "permission_denied"
    assert resolve_payload["reason"] == "approval_token_not_configured"
    assert fake.resolve_calls == []

    unrestricted = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "scout_start_run",
                "arguments": {"case_id": "case_x", "mode": "unrestricted"},
            },
        }
    )
    assert unrestricted is not None
    assert unrestricted["result"]["isError"] is True
    payload = _json_payload(unrestricted)
    assert payload["status"] == "permission_denied"
    assert payload["reason"] == "unrestricted_mode_disabled"
    assert "--allow-unrestricted" in payload["how_to_enable"]
    assert mcp_server.ALLOW_UNRESTRICTED_ENV in payload["how_to_enable"]
    assert fake.start_calls == []

    restricted = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "scout_start_run",
                "arguments": {"case_id": "case_x", "mode": "restricted"},
            },
        }
    )
    assert restricted is not None
    assert restricted["result"]["isError"] is False
    restricted_mode = fake.start_calls[-1]["mode"]
    assert restricted_mode == AutonomyMode.RESTRICTED

    monkeypatch.setenv(mcp_server.ALLOW_UNRESTRICTED_ENV, "1")
    unrestricted_ok = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "scout_start_run",
                "arguments": {"case_id": "case_x", "mode": "unrestricted"},
            },
        }
    )
    assert unrestricted_ok is not None
    assert unrestricted_ok["result"]["isError"] is False
    unrestricted_mode = fake.start_calls[-1]["mode"]
    assert unrestricted_mode == AutonomyMode.UNRESTRICTED


def test_scout_mcp_server_approval_requires_credential_and_records_operator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scout.mcp_server import server as mcp_server

    _clear_mcp_env(monkeypatch)
    monkeypatch.setenv(mcp_server.ALLOW_WRITE_ENV, "1")
    monkeypatch.setenv(mcp_server.APPROVAL_TOKEN_ENV, "s3cret-token")
    monkeypatch.setenv(mcp_server.OPERATOR_ENV, "alice")

    class FakeService:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []

        def resolve_approval(
            self,
            case_id: str,
            approval_id: str,
            *,
            approved: bool,
            note: str | None = None,
            background: bool = False,
            operator: str | None = None,
        ) -> dict[str, object]:
            self.calls.append(
                {
                    "case_id": case_id,
                    "approval_id": approval_id,
                    "approved": approved,
                    "note": note,
                    "background": background,
                    "operator": operator,
                }
            )
            return {"approval": {"id": approval_id, "status": "approved" if approved else "denied"}}

    fake = FakeService()
    monkeypatch.setattr(mcp_server, "get_service", lambda: fake)

    listed = mcp_server.handle_message({"jsonrpc": "2.0", "id": 8, "method": "tools/list"})
    assert listed is not None
    names = {tool["name"] for tool in listed["result"]["tools"]}
    assert "scout_resolve_approval" in names

    for extra, expected_reason in (
        ({}, "approval_token_required"),
        ({"approval_token": "wrong-token"}, "approval_token_invalid"),
    ):
        response = mcp_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "scout_resolve_approval",
                    "arguments": {
                        "case_id": "case_x",
                        "approval_id": "appr_x",
                        "approved": True,
                        **extra,
                    },
                },
            }
        )
        assert response is not None
        assert response["result"]["isError"] is True
        payload = _json_payload(response)
        assert payload["status"] == "permission_denied"
        assert payload["reason"] == expected_reason
        assert fake.calls == []

    approved = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "scout_resolve_approval",
                "arguments": {
                    "case_id": "case_x",
                    "approval_id": "appr_x",
                    "approved": True,
                    "note": "verified",
                    "approval_token": "s3cret-token",
                },
            },
        }
    )
    assert approved is not None
    assert approved["result"]["isError"] is False
    assert fake.calls[-1] == {
        "case_id": "case_x",
        "approval_id": "appr_x",
        "approved": True,
        "note": "verified",
        "background": False,
        "operator": "alice",
    }

    monkeypatch.delenv(mcp_server.OPERATOR_ENV, raising=False)
    default_operator = mcp_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "scout_resolve_approval",
                "arguments": {
                    "case_id": "case_x",
                    "approval_id": "appr_y",
                    "approved": False,
                    "approval_token": "s3cret-token",
                },
            },
        }
    )
    assert default_operator is not None
    assert default_operator["result"]["isError"] is False
    assert fake.calls[-1]["operator"] == "mcp-operator"


def test_scout_mcp_server_cli_and_main_opt_in_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scout.cli import build_parser
    from scout.mcp_server import server as mcp_server

    args = build_parser().parse_args(["mcp-server", "--allow-write", "--allow-unrestricted"])
    captured: dict[str, object] = {}
    original_main = mcp_server.main
    monkeypatch.setattr(
        mcp_server,
        "main",
        lambda argv=None: captured.setdefault("argv", argv),
    )
    assert args.func(args) == 0
    assert captured["argv"] == ["--allow-write", "--allow-unrestricted"]
    monkeypatch.setattr(mcp_server, "main", original_main)

    _clear_mcp_env(monkeypatch)
    stdin = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 12, "method": "tools/list"}) + "\n")
    stdout = io.StringIO()
    monkeypatch.setattr("sys.stdin", stdin)
    monkeypatch.setattr("sys.stdout", stdout)
    try:
        mcp_server.main(["--allow-write"])
    finally:
        os.environ.pop(mcp_server.ALLOW_WRITE_ENV, None)
    response = json.loads(stdout.getvalue().strip())
    names = {tool["name"] for tool in response["result"]["tools"]}
    assert "scout_create_case" in names
    assert "scout_start_run" in names
    assert "scout_resolve_approval" not in names
