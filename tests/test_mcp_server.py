from __future__ import annotations

import sys
from pathlib import Path

import pytest

from scout.tools.gateway import MCPGateway, MCPServerConfig, SandboxMode, ToolGatewayError


def test_scout_mcp_server_exposes_case_workflow(tmp_path: Path) -> None:
    config = MCPServerConfig(
        id="scout",
        command=sys.executable,
        args=["-m", "scout.mcp_server.server"],
        sandbox=SandboxMode.DIRECT,
        env={
            "SCOUT_DATA_DIR": str(tmp_path / "data"),
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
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
