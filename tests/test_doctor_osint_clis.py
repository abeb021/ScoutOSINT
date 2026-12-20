from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from scout.doctor import format_doctor_report, run_doctor
from scout.osint_tools import cli_tools, detect_optional_clis


def _clear_doctor_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "SCOUT_LLM_PROVIDER",
        "SCOUT_LLM_BASE_URL",
        "SCOUT_LLM_MODEL",
        "SCOUT_LLM_API_KEY",
        "SCOUT_MCP_CONFIG",
        "SCOUT_HOLEHE_BIN",
        "SCOUT_SHERLOCK_BIN",
        "SCOUT_SUBLIST3R_BIN",
        "SCOUT_PHONEINFOGA_BIN",
        "SCOUT_OPENCODE_COMMAND",
    ):
        monkeypatch.delenv(name, raising=False)


def test_doctor_reports_optional_osint_cli_availability_and_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_doctor_env(monkeypatch)
    monkeypatch.setattr(
        cli_tools.shutil,
        "which",
        lambda name, path=None: "/usr/bin/holehe" if name == "holehe" else None,
    )
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, "\x1b[32mholehe 1.2.3\x1b[0m\n", "")

    monkeypatch.setattr(cli_tools.subprocess, "run", fake_run)
    report = run_doctor(
        tmp_path,
        config_path=tmp_path / "missing-mcp.json",
        test_mcp=False,
    )
    assert report["status"] != "fail"
    cli_info = report["osint_clis"]
    tools = {item["name"]: item for item in cli_info["tools"]}
    assert set(tools) == {"holehe", "sherlock", "sublist3r", "phoneinfoga", "opencode"}
    assert cli_info["available"] == ["holehe"]
    assert set(cli_info["missing"]) == {"sherlock", "sublist3r", "phoneinfoga", "opencode"}
    assert tools["holehe"]["available"] is True
    assert tools["holehe"]["path"] == "/usr/bin/holehe"
    assert tools["holehe"]["version"] == "holehe 1.2.3"
    assert tools["holehe"]["active"] is True
    assert tools["holehe"]["tool"] == "holehe_check"
    assert tools["sherlock"]["available"] is False
    assert tools["sherlock"]["path"] is None
    assert tools["sherlock"]["version"] is None
    assert "uv tool install sherlock-project" in tools["sherlock"]["install_hint"]
    assert tools["opencode"]["active"] is False
    assert cli_info["tools"][0]["env_var"] == "SCOUT_HOLEHE_BIN"
    assert calls and calls[0][0] == ["/usr/bin/holehe", "--version"]
    assert calls[0][1]["timeout"] == 2.0
    assert calls[0][1]["shell"] is False

    checks = {item["name"]: item for item in report["checks"]}
    assert checks["osint_clis"]["status"] == "ok"
    assert "available: holehe" in checks["osint_clis"]["detail"]
    text = format_doctor_report(report)
    assert "Optional OSINT CLIs:" in text
    assert "/usr/bin/holehe (holehe 1.2.3)" in text
    assert "not found" in text
    assert "uv tool install sherlock-project" in text


def test_doctor_missing_optional_clis_does_not_fail_or_run_subprocesses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_doctor_env(monkeypatch)
    monkeypatch.setattr(cli_tools.shutil, "which", lambda name, path=None: None)
    called = False

    def should_not_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal called
        called = True
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(cli_tools.subprocess, "run", should_not_run)
    report = run_doctor(
        tmp_path,
        config_path=tmp_path / "missing-mcp.json",
        test_mcp=False,
    )
    assert report["status"] != "fail"
    checks = {item["name"]: item for item in report["checks"]}
    assert checks["osint_clis"]["status"] == "ok"
    assert report["osint_clis"]["available"] == []
    assert called is False
    text = format_doctor_report(report)
    assert "available: none" in text
    assert "uv tool install holehe" in text
    assert "github.com/sundowndev/phoneinfoga/releases" in text


def test_detect_optional_clis_honors_env_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_doctor_env(monkeypatch)
    monkeypatch.setenv("SCOUT_HOLEHE_BIN", "/custom/holehe")
    monkeypatch.setenv("SCOUT_PHONEINFOGA_BIN", "/missing/phoneinfoga")
    monkeypatch.setattr(
        cli_tools.shutil,
        "which",
        lambda name, path=None: (
            "/custom/holehe"
            if name == "/custom/holehe"
            else "/usr/bin/sublist3r"
            if name == "sublist3r"
            else None
        ),
    )
    monkeypatch.setattr(
        cli_tools.subprocess,
        "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, "v1.0\n", ""),
    )
    tools = {item["name"]: item for item in detect_optional_clis()}
    assert tools["holehe"]["available"] is True
    assert tools["holehe"]["path"] == "/custom/holehe"
    assert tools["holehe"]["override_configured"] is True
    assert tools["holehe"]["version"] == "v1.0"
    assert tools["sublist3r"]["available"] is True
    assert tools["sublist3r"]["override_configured"] is False
    assert tools["phoneinfoga"]["available"] is False
    assert "SCOUT_PHONEINFOGA_BIN is set" in str(tools["phoneinfoga"]["note"])
