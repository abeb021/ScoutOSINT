from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

import pytest

import scout.cli as cli_module
from scout.cli import main as cli_main
from scout.security.files import secure_write_bytes


class _FakeClient:
    def __init__(self) -> None:
        self.case_calls: list[tuple[str, bool]] = []
        self.report_calls: list[tuple[str, str]] = []

    def __enter__(self) -> _FakeClient:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def export_case(self, case_id: str, *, redact_evidence: bool = False) -> bytes:
        self.case_calls.append((case_id, redact_evidence))
        return b"PK\x03\x04fake-bundle"

    def export_report(self, case_id: str, format: str) -> bytes:
        self.report_calls.append((case_id, format))
        return b"fake-report-body\n"


def test_cli_export_case_and_report_write_private_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _FakeClient()
    monkeypatch.setattr(cli_module, "_client", lambda _args: client)
    previous_umask = os.umask(0o000)
    try:
        bundle_path = tmp_path / "out" / "bundle.zip"
        assert cli_main(["export-case", "case_x", "--output", str(bundle_path)]) == 0
        assert bundle_path.read_bytes() == b"PK\x03\x04fake-bundle"
        assert stat.S_IMODE(bundle_path.stat().st_mode) == 0o600
        assert client.case_calls == [("case_x", False)]

        report_path = tmp_path / "out" / "report.pdf"
        assert (
            cli_main(
                [
                    "case-report",
                    "case_x",
                    "--format",
                    "pdf",
                    "--output",
                    str(report_path),
                ]
            )
            == 0
        )
        assert report_path.read_bytes() == b"fake-report-body\n"
        assert stat.S_IMODE(report_path.stat().st_mode) == 0o600
        assert client.report_calls == [("case_x", "pdf")]
        assert not list((tmp_path / "out").glob(".*.tmp"))
    finally:
        os.umask(previous_umask)


def test_secure_write_bytes_failure_preserves_target_and_cleans_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "existing.bin"
    target.write_bytes(b"original")
    target.chmod(0o644)

    def fail_replace(src: Any, dst: Any) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        secure_write_bytes(target, b"replacement")
    assert target.read_bytes() == b"original"
    assert not list(tmp_path.glob(f".{target.name}.*.tmp"))


def test_cli_export_case_write_failure_returns_error_without_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    client = _FakeClient()
    monkeypatch.setattr(cli_module, "_client", lambda _args: client)
    target = tmp_path / "bundle.zip"
    target.write_bytes(b"old-bundle")

    def fail_replace(src: Any, dst: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail_replace)
    assert cli_main(["export-case", "case_x", "--output", str(target)]) == 1
    assert target.read_bytes() == b"old-bundle"
    assert "disk full" in capsys.readouterr().err
    assert not list(tmp_path.glob(f".{target.name}.*.tmp"))
