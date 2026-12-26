from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from scout.doctor import run_doctor


def _clear_doctor_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "SCOUT_LLM_PROVIDER",
        "SCOUT_LLM_BASE_URL",
        "SCOUT_LLM_MODEL",
        "SCOUT_LLM_API_KEY",
        "SCOUT_MCP_CONFIG",
        "SCOUT_DB_PASSPHRASE",
    ):
        monkeypatch.delenv(name, raising=False)


def _case_checks(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["name"]: item for item in report["checks"]}


def test_doctor_reports_corrupt_case_database_without_crashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_doctor_env(monkeypatch)
    data_dir = tmp_path / "data"
    case_dir = data_dir / "cases" / "case_corrupt"
    case_dir.mkdir(parents=True)
    (case_dir / "case.sqlite").write_bytes(b"not a sqlite database")
    report = run_doctor(
        data_dir,
        config_path=tmp_path / "missing-mcp.json",
        test_mcp=False,
    )
    checks = _case_checks(report)
    assert report["status"] == "fail"
    assert checks["cases"]["status"] == "fail"
    assert "SCOUT_DB_PASSPHRASE" in checks["cases"]["detail"]


def test_doctor_reports_wrong_passphrase_for_encrypted_case_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_doctor_env(monkeypatch)
    from scout.store.case_store import StoreManager

    data_dir = tmp_path / "data"
    manager = StoreManager(data_dir, passphrase="correct-passphrase")
    manager.create_case(
        title="Encrypted",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )
    monkeypatch.setenv("SCOUT_DB_PASSPHRASE", "wrong-passphrase")
    report = run_doctor(
        data_dir,
        config_path=tmp_path / "missing-mcp.json",
        test_mcp=False,
    )
    checks = _case_checks(report)
    assert report["status"] == "fail"
    assert checks["cases"]["status"] == "fail"
    assert "SCOUT_DB_PASSPHRASE" in checks["cases"]["detail"]
    assert "passphrase" in checks["cases"]["detail"].lower()


def test_doctor_reports_missing_passphrase_for_encrypted_case_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_doctor_env(monkeypatch)
    from scout.store.case_store import StoreManager

    data_dir = tmp_path / "data"
    manager = StoreManager(data_dir, passphrase="correct-passphrase")
    manager.create_case(
        title="Encrypted",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )
    report = run_doctor(
        data_dir,
        config_path=tmp_path / "missing-mcp.json",
        test_mcp=False,
    )
    checks = _case_checks(report)
    assert report["status"] == "fail"
    assert checks["cases"]["status"] == "fail"
    assert "SCOUT_DB_PASSPHRASE" in checks["cases"]["detail"]
