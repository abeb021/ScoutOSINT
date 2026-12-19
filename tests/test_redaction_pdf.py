from __future__ import annotations

import json
from pathlib import Path

import pytest

from scout.domain.tools import NoiseLevel, ToolClass, ToolManifest
from scout.mcp_fixture.data import active_probe
from scout.runtime.pdf import render_text_pdf
from scout.runtime.redaction import Redactor
from scout.tools.gateway import ToolGatewayError, validate_tool_output


def test_default_redactor_removes_bearer_and_api_keys() -> None:
    redactor = Redactor()
    text = "Authorization: Bearer abcdef1234567890 and api_key=super-secret-value plus normal text"
    redacted, names = redactor.redact(text)
    assert "[REDACTED:bearer_token]" in redacted
    assert "[REDACTED:api_key]" in redacted
    assert "abcdef1234567890" not in redacted
    assert "super-secret-value" not in redacted
    assert "normal text" in redacted
    assert names == ["bearer_token", "api_key"]


def test_redactor_from_env_adds_custom_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "SCOUT_REDACTION_PATTERNS",
        json.dumps([{"name": "demo_name", "pattern": r"Demo Person"}]),
    )
    redactor = Redactor.from_env()
    assert "demo_name" in redactor.rule_names
    redacted, names = redactor.redact("Profile: Demo Person")
    assert redacted == "Profile: [REDACTED:demo_name]"
    assert "demo_name" in names


def test_redactor_from_env_rejects_non_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCOUT_REDACTION_PATTERNS", '{"name": "x", "pattern": "y"}')
    with pytest.raises(ValueError):
        Redactor.from_env()


def test_tool_output_schema_validation() -> None:
    manifest = ToolManifest(
        id="fixture.active_probe",
        server_id="fixture",
        name="active_probe",
        description="probe",
        input_schema={"type": "object"},
        output_schema={
            "type": "object",
            "required": ["target", "synthetic", "probe", "reachable"],
            "properties": {"target": {"type": "string"}},
        },
        tool_class=ToolClass.ACTIVE,
        noise_level=NoiseLevel.HIGH,
        output_validator="json-schema@2020-12",
    )
    validate_tool_output(manifest, active_probe("@demo"))
    with pytest.raises(ToolGatewayError, match="tool output validation failed"):
        validate_tool_output(manifest, {"target": "@demo"})
    # Plain-text outputs are skipped when parsing did not produce JSON.
    validate_tool_output(manifest, None)


def test_pdf_renderer_creates_valid_minimal_pdf(tmp_path: Path) -> None:
    data = render_text_pdf("Scout Report", "Line one\nLine two with (parentheses) and \\ slash")
    assert data.startswith(b"%PDF-1.4")
    assert data.endswith(b"%%EOF\n")
    assert b"Scout Report" in data
    assert b"xref" in data
    assert b"%%EOF" in data
    target = tmp_path / "report.pdf"
    target.write_bytes(data)
    assert target.stat().st_size > 200


def test_pdf_renderer_paginates_long_text() -> None:
    text = "\n".join(f"line {index}" for index in range(150))
    data = render_text_pdf("Long", text, lines_per_page=20)
    assert b"/Type /Pages" in data
    assert data.count(b"/Type /Page ") == 8
