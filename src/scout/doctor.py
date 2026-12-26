"""Preflight diagnostics (`scout doctor`) and MCP connection helpers."""

from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

from .domain.base import utc_now
from .mcp_config import (
    MCPConfigStore,
    check_sandbox_available,
    test_configs,
    unresolved_env_references,
)
from .osint_tools.cli_tools import detect_optional_clis
from .providers.base import ProviderError
from .providers.factory import provider_from_env
from .runtime.redaction import Redactor
from .store.case_store import SCHEMA_VERSION, StoreManager


def _check(name: str, status: str, detail: str) -> dict[str, Any]:
    return {"name": name, "status": status, "detail": detail}


def run_doctor(
    data_dir: str | Path | None = None,
    *,
    config_path: str | Path | None = None,
    smoke_provider: bool = False,
    test_mcp: bool = True,
) -> dict[str, Any]:
    """Run local preflight checks and return structured results."""

    resolved_dir = (
        Path(
            data_dir
            or os.environ.get("SCOUT_DATA_DIR")
            or (Path.home() / ".local" / "share" / "scout")
        )
        .expanduser()
        .resolve()
    )
    checks: list[dict[str, Any]] = []
    python_version = ".".join(str(part) for part in sys.version_info[:3])
    checks.append(_check("python", "ok", f"Python {python_version}"))

    try:
        resolved_dir.mkdir(parents=True, exist_ok=True)
        probe = resolved_dir / ".doctor-write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        checks.append(_check("data_dir", "ok", f"writable: {resolved_dir}"))
    except OSError as exc:
        checks.append(_check("data_dir", "fail", f"not writable: {exc}"))

    try:
        conn = sqlite3.connect(":memory:")
        conn.execute("select 1")
        conn.close()
        checks.append(_check("sqlite", "ok", f"SQLite available; schema {SCHEMA_VERSION}"))
    except sqlite3.Error as exc:
        checks.append(_check("sqlite", "fail", f"SQLite error: {exc}"))

    provider_info: dict[str, Any] = {"name": None, "model": None, "mode": None}
    try:
        provider = provider_from_env()
        provider_mode = (
            "local-fallback"
            if provider.name == "demo"
            else ("local-web-planner" if provider.name == "web-local" else "configured")
        )
        provider_info = {
            "name": provider.name,
            "model": provider.model,
            "mode": provider_mode,
            "capabilities": provider.capabilities.model_dump(mode="json"),
        }
        if provider.name == "demo":
            checks.append(
                _check(
                    "provider",
                    "warn",
                    "using the deterministic local fallback planner; configure "
                    "SCOUT_LLM_* or connect a provider for a real LLM",
                )
            )
        elif provider.name == "web-local":
            checks.append(
                _check(
                    "provider",
                    "ok",
                    "local web planner (live web tools; set SCOUT_LLM_* for a real LLM)",
                )
            )
        else:
            checks.append(
                _check("provider", "ok", f"{provider.name} / {provider.model} configured")
            )
        if smoke_provider:
            try:
                response = provider.complete(
                    [
                        {
                            "role": "user",
                            "content": (
                                "Scout doctor smoke check. Reply with the JSON object "
                                '{"action":"finish","summary":"ok"}.'
                            ),
                        }
                    ]
                )
                checks.append(
                    _check(
                        "provider_smoke",
                        "ok",
                        f"provider responded in {response.latency_ms:.0f}ms",
                    )
                )
            except (ProviderError, ValueError, OSError) as exc:
                checks.append(_check("provider_smoke", "fail", str(exc)))
    except (ValueError, ProviderError) as exc:
        checks.append(_check("provider", "fail", str(exc)))

    redaction_names: list[str] = []
    redaction_presets: list[str] = []
    try:
        redactor = Redactor.from_env()
        redaction_names = redactor.rule_names
        redaction_presets = redactor.presets
        checks.append(
            _check(
                "redaction",
                "ok",
                f"presets={','.join(redaction_presets) or 'custom'}; "
                f"rules={','.join(redaction_names) or 'none'}",
            )
        )
    except (ValueError, OSError) as exc:
        checks.append(_check("redaction", "fail", str(exc)))

    cli_tools: list[dict[str, Any]] = []
    cli_available: list[str] = []
    cli_missing: list[str] = []
    try:
        cli_tools = detect_optional_clis()
        cli_available = [str(item["name"]) for item in cli_tools if item["available"]]
        cli_missing = [str(item["name"]) for item in cli_tools if not item["available"]]
        checks.append(
            _check(
                "osint_clis",
                "ok",
                f"available: {', '.join(cli_available) or 'none'}; "
                f"optional missing: {', '.join(cli_missing) or 'none'}",
            )
        )
    except (OSError, ValueError, KeyError) as exc:
        checks.append(_check("osint_clis", "warn", f"could not probe optional CLIs: {exc}"))

    env_config = Path(config_path) if config_path is not None else None
    if env_config is None and os.environ.get("SCOUT_MCP_CONFIG"):
        env_config = Path(os.environ["SCOUT_MCP_CONFIG"])
    store = MCPConfigStore(resolved_dir, env_config_path=env_config)
    mcp_info: dict[str, Any] = {"config_path": str(store.path), "servers": [], "ok": False}
    try:
        configs = store.load()
        sandbox_checks: list[str] = []
        for config in configs:
            sandbox_ok, sandbox_detail = check_sandbox_available(config)
            missing_env = unresolved_env_references(config)
            if not sandbox_ok:
                sandbox_checks.append(f"{config.id}: {sandbox_detail}")
            if missing_env:
                sandbox_checks.append(f"{config.id}: missing env refs {', '.join(missing_env)}")
        if test_mcp:
            result = test_configs(configs)
            mcp_info = {
                "config_path": str(store.path),
                "ok": bool(result["ok"]),
                "tool_count": result["tool_count"],
                "servers": result["servers"],
            }
            if result["ok"]:
                checks.append(
                    _check(
                        "mcp",
                        "ok",
                        f"{len(configs)} server(s), {result['tool_count']} tool(s)",
                    )
                )
            else:
                failed = [
                    f"{server['id']}: {server['error']}"
                    for server in result["servers"]
                    if not server["ok"]
                ]
                checks.append(_check("mcp", "fail", "; ".join(failed)))
        else:
            mcp_info = {
                "config_path": str(store.path),
                "ok": True,
                "servers": [{"id": config.id} for config in configs],
            }
            checks.append(_check("mcp", "ok", f"{len(configs)} configured server(s)"))
        if sandbox_checks:
            checks.append(_check("mcp_sandbox", "warn", "; ".join(sandbox_checks)))
        else:
            checks.append(_check("mcp_sandbox", "ok", "sandbox modes available"))
    except (ValueError, OSError) as exc:
        checks.append(_check("mcp", "fail", str(exc)))
        mcp_info["error"] = str(exc)

    cases_info: dict[str, Any] = {"count": 0, "invalid_cases": []}
    try:
        manager = StoreManager(resolved_dir)
        cases, case_errors = manager.list_cases_with_errors()
        invalid: list[str] = []
        for case in cases:
            store_for_case = manager.get_store(case.id)
            if not store_for_case.verify_event_chain():
                invalid.append(case.id)
                continue
            for record in store_for_case.list_evidence():
                if not store_for_case.blobs.exists(record.blob_ref):
                    invalid.append(case.id)
                    break
        cases_info = {
            "count": len(cases),
            "invalid_cases": invalid,
            "errors": case_errors,
        }
        if invalid or case_errors:
            details: list[str] = []
            if invalid:
                details.append(f"invalid cases: {', '.join(invalid)}")
            if case_errors:
                details.append(
                    "unreadable cases: "
                    + ", ".join(f"{item['case_id']}: {item['error']}" for item in case_errors)
                )
            checks.append(_check("cases", "fail", "; ".join(details)))
        elif cases:
            checks.append(_check("cases", "ok", f"{len(cases)} case(s), chains/blobs valid"))
        else:
            checks.append(_check("cases", "ok", "no local cases yet"))
    except RuntimeError as exc:
        detail = str(exc)
        if "SCOUT_DB_PASSPHRASE" not in detail:
            detail = f"{detail} (check SCOUT_DB_PASSPHRASE)"
        checks.append(_check("cases", "fail", detail))
        cases_info["error"] = detail
    except (ValueError, OSError, sqlite3.Error) as exc:
        checks.append(_check("cases", "fail", str(exc)))
        cases_info["error"] = str(exc)

    failed_checks = [item for item in checks if item["status"] == "fail"]
    warned_checks = [item for item in checks if item["status"] == "warn"]
    overall = "fail" if failed_checks else ("warn" if warned_checks else "ok")
    return {
        "generated_at": utc_now().isoformat(),
        "status": overall,
        "data_dir": str(resolved_dir),
        "checks": checks,
        "provider": provider_info,
        "mcp": mcp_info,
        "redaction": {"presets": redaction_presets, "rules": redaction_names},
        "cases": cases_info,
        "osint_clis": {
            "available": cli_available,
            "missing": cli_missing,
            "tools": cli_tools,
        },
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    lines = [
        f"Scout doctor — status: {report['status'].upper()}",
        f"Data dir: {report['data_dir']}",
        "",
    ]
    for check in report["checks"]:
        marker = {"ok": "[ok]", "warn": "[warn]", "fail": "[fail]"}.get(check["status"], "[?]")
        lines.append(f"{marker:7} {check['name']:14} {check['detail']}")
    cli_info = report.get("osint_clis")
    if isinstance(cli_info, dict):
        cli_tools = cli_info.get("tools")
        if isinstance(cli_tools, list) and cli_tools:
            lines.extend(["", "Optional OSINT CLIs:"])
            for item in cli_tools:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name", "?"))
                if item.get("available"):
                    version = item.get("version")
                    detail = str(item.get("path") or "found")
                    if version:
                        detail = f"{detail} ({version})"
                    marker = "[ok]"
                else:
                    detail = f"not found — {item.get('install_hint', '')}"
                    if item.get("note"):
                        detail = f"{item['note']}; {detail}"
                    marker = "[--]"
                lines.append(f"{marker:7} {name:14} {detail}")
    return "\n".join(lines)
