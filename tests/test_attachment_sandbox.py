from __future__ import annotations

import hashlib
import io
import json
import subprocess
import zipfile
from types import SimpleNamespace
from typing import Any

import pytest

from scout.attachment_sandbox import (
    analyze_attachment_security,
    analyze_attachment_static,
    guess_content_type,
    run_sandboxed_command,
    sanitize_filename,
)


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def test_sanitize_filename_path_traversal_and_controls() -> None:
    assert sanitize_filename("../../evil.pdf") == "evil.pdf"
    assert sanitize_filename("..\\..\\evil.pdf") == "evil.pdf"
    assert sanitize_filename("/tmp/dir/evil.pdf") == "evil.pdf"
    assert sanitize_filename("C:\\Users\\me\\evil.pdf") == "evil.pdf"
    assert sanitize_filename("bad\x00na\nme\t.pdf") == "badna me .pdf"
    assert sanitize_filename("") == "attachment.bin"
    assert sanitize_filename("..") == "attachment.bin"
    assert sanitize_filename(".") == "attachment.bin"
    assert "/" not in sanitize_filename("../../evil.pdf")
    assert "\\" not in sanitize_filename("..\\..\\evil.pdf")
    long_name = "a" * 300 + ".pdf"
    cleaned = sanitize_filename(long_name)
    assert len(cleaned) <= 200
    assert cleaned.endswith(".pdf")


def test_guess_content_type_magic_and_extension() -> None:
    assert guess_content_type("anything.bin", b"%PDF-1.7\n") == "application/pdf"
    assert guess_content_type("fake.txt", b"\x89PNG\r\n\x1a\nrest") == "image/png"
    assert guess_content_type("photo.jpg", b"\xff\xd8\xffrest") == "image/jpeg"
    assert guess_content_type("note.txt", b"hello") == "text/plain"
    assert guess_content_type("page.html", b"<html></html>") == "text/html"
    assert guess_content_type("unknown.bin", b"\x00\x01\x02") == "application/octet-stream"


def test_static_safe_text_and_image_low_risk() -> None:
    text = b"Hello analyst, see https://example.com/path?q=1 and contact analyst@example.org."
    result = analyze_attachment_static("notes.txt", text)
    assert result["sha256"] == hashlib.sha256(text).hexdigest()
    assert result["size_bytes"] == len(text)
    assert result["detected_type"] == "text"
    assert result["risk_level"] == "low"
    assert result["flags"] == []
    assert result["extension_mismatch"] is False
    assert result["urls"] == ["https://example.com/path?q=1"]
    assert "example.com" in result["domains"]
    assert "example.org" in result["domains"]
    assert result["sandbox_recommended"] is False
    json.dumps(result)

    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    png_result = analyze_attachment_static("image.png", png)
    assert png_result["detected_type"] == "png"
    assert png_result["risk_level"] == "low"
    assert png_result["content_type_guess"] == "image/png"


def test_static_pdf_normal_and_active_content() -> None:
    normal = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    result = analyze_attachment_static("report.pdf", normal)
    assert result["detected_type"] == "pdf"
    assert result["risk_level"] == "low"
    assert result["flags"] == []
    assert result["sandbox_recommended"] is True
    assert result["is_archive"] is False

    active = b"%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R /JavaScript (app.alert(1)) >>\n"
    active_result = analyze_attachment_static("report.pdf", active)
    assert active_result["detected_type"] == "pdf"
    assert "pdf_active_content" in active_result["flags"]
    assert active_result["risk_level"] == "high"


def test_static_pe_extension_mismatch_and_double_extension() -> None:
    pe = b"MZ" + b"\x90" * 120
    result = analyze_attachment_static("invoice.pdf", pe)
    assert result["detected_type"] == "pe_executable"
    assert result["extension_mismatch"] is True
    assert "executable_pe" in result["flags"]
    assert "extension_mismatch" in result["flags"]
    assert result["risk_level"] == "high"

    double = analyze_attachment_static("invoice.pdf.exe", pe)
    assert "double_extension" in double["flags"]
    assert "executable_pe" in double["flags"]
    assert double["risk_level"] == "high"

    disguised_jpg = analyze_attachment_static("photo.jpg", _make_zip({"a.txt": b"hi"}))
    assert "extension_mismatch" in disguised_jpg["flags"]
    assert disguised_jpg["risk_level"] == "high"


def test_static_zip_macro_office_and_executable_entries() -> None:
    macro_zip = _make_zip(
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<w:document/>",
            "word/vbaProject.bin": b"\x00macro",
        }
    )
    result = analyze_attachment_static("report.docx", macro_zip)
    assert result["detected_type"] == "office_zip"
    assert result["is_archive"] is True
    assert "word/vbaProject.bin" in result["entries_preview"]
    assert "macro_enabled_office" in result["flags"]
    assert "archive_contains_macro" in result["flags"]
    assert result["risk_level"] == "high"

    plain_macro_zip = _make_zip({"word/vbaProject.bin": b"macro"})
    plain_result = analyze_attachment_static("sample.zip", plain_macro_zip)
    assert plain_result["detected_type"] == "zip"
    assert "macro_enabled_office" in plain_result["flags"]
    assert plain_result["risk_level"] == "high"

    exe_zip = _make_zip({"docs/readme.txt": b"hi", "payload.exe": b"MZfake"})
    exe_result = analyze_attachment_static("archive.zip", exe_zip)
    assert exe_result["detected_type"] == "zip"
    assert "archive" in exe_result["flags"]
    assert "archive_contains_executable" in exe_result["flags"]
    assert exe_result["risk_level"] == "high"
    assert exe_result["is_archive"] is True

    many_zip = _make_zip({f"file_{index}.txt": b"x" for index in range(60)})
    many_result = analyze_attachment_static("many.zip", many_zip)
    assert len(many_result["entries_preview"]) == 50
    assert many_result["risk_level"] == "medium"

    bad_zip = analyze_attachment_static("broken.zip", b"PK\x03\x04not really a zip")
    assert bad_zip["detected_type"] == "zip"
    assert bad_zip["entries_preview"] == []


def test_static_html_script_and_non_script() -> None:
    html = b"<!DOCTYPE html><html><body><script>alert(1)</script></body></html>"
    result = analyze_attachment_static("page.html", html)
    assert result["detected_type"] == "html"
    assert "html_content" in result["flags"]
    assert "script_content" in result["flags"]
    assert result["risk_level"] == "high"

    plain_html = b"<html><body>Hello</body></html>"
    plain_result = analyze_attachment_static("page.html", plain_html)
    assert "html_content" in plain_result["flags"]
    assert plain_result["risk_level"] == "medium"

    script = b"powershell.exe -enc AAA"
    script_result = analyze_attachment_static("run.ps1", script)
    assert "script_content" in script_result["flags"]
    assert script_result["risk_level"] == "high"


def test_static_empty_unknown_and_large_flags() -> None:
    empty = analyze_attachment_static("empty.txt", b"")
    assert empty["detected_type"] == "empty"
    assert "empty_file" in empty["flags"]
    assert empty["risk_level"] == "low"

    unknown = analyze_attachment_static("blob.bin", b"\x00\x01\x02\x03\xff\xfe")
    assert unknown["detected_type"] == "unknown_binary"
    assert "unknown_binary" in unknown["flags"]
    assert unknown["risk_level"] == "medium"

    large = analyze_attachment_static("big.txt", b"a" * 5_000_001)
    assert "large_file" in large["flags"]
    assert large["risk_level"] == "low"


def test_run_sandboxed_command_static_never_executes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[Any] = []

    def fake_run(*args: Any, **kwargs: Any) -> Any:
        calls.append((args, kwargs))
        raise AssertionError("subprocess.run must not be called in static mode")

    monkeypatch.setattr("scout.attachment_sandbox.subprocess.run", fake_run)
    result = run_sandboxed_command(["echo", "hi"], b"data", mode="static")
    assert calls == []
    assert result["ran"] is False
    assert result["available"] is False
    assert result["exit_code"] is None
    assert "host execution disabled" in result["error"]

    no_command = run_sandboxed_command(None, b"data", mode="static")
    assert no_command == {
        "mode": "static",
        "ran": False,
        "available": True,
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "error": None,
    }
    empty_command = run_sandboxed_command([], b"data", mode="docker")
    assert empty_command["ran"] is False
    assert empty_command["available"] is True


def test_run_sandboxed_command_docker_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}
    cleanup_calls: list[list[str]] = []

    monkeypatch.setattr(
        "scout.attachment_sandbox.shutil.which",
        lambda name: "/usr/bin/docker" if name == "docker" else None,
    )

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        if argv[:2] == ["docker", "rm"]:
            cleanup_calls.append(argv)
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=b"ok\n", stderr=b"")

    monkeypatch.setattr("scout.attachment_sandbox.subprocess.run", fake_run)
    result = run_sandboxed_command(
        ["python", "-c", "print('hi')"],
        b"payload",
        mode="docker",
        timeout_seconds=5,
        memory_limit_mb=128,
        image="scout-sandbox:test",
    )
    argv = captured["argv"]
    assert argv[:4] == ["docker", "run", "--rm", "-i"]
    for flag, value in [
        ("--network", "none"),
        ("--read-only", None),
        ("--tmpfs", "/tmp"),
        ("--cap-drop", "ALL"),
        ("--security-opt", "no-new-privileges"),
        ("--memory", "128m"),
        ("--pids-limit", "64"),
        ("--cpus", "0.5"),
    ]:
        assert flag in argv
        if value is not None:
            assert argv[argv.index(flag) + 1] == value
    assert "--name" in argv
    container_name = argv[argv.index("--name") + 1]
    assert container_name.startswith("scout-attachment-")
    assert cleanup_calls == [["docker", "rm", "-f", container_name]]
    assert "scout-sandbox:test" in argv
    assert argv[-3:] == ["python", "-c", "print('hi')"]
    assert captured["kwargs"]["input"] == b"payload"
    assert captured["kwargs"]["capture_output"] is True
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] == 5.0
    assert result["mode"] == "docker"
    assert result["ran"] is True
    assert result["available"] is True
    assert result["exit_code"] == 0
    assert result["stdout"] == "ok\n"
    assert result["error"] is None


def test_run_sandboxed_command_bubblewrap_argv_and_nonzero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        "scout.attachment_sandbox.shutil.which",
        lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
    )

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=3, stdout="out", stderr="err")

    monkeypatch.setattr("scout.attachment_sandbox.subprocess.run", fake_run)
    result = run_sandboxed_command(["cat"], b"data", mode="bubblewrap")
    argv = captured["argv"]
    assert argv[:2] == ["bwrap", "--ro-bind"]
    assert "--unshare-all" in argv
    assert "--die-with-parent" in argv
    assert argv[argv.index("--tmpfs") + 1] == "/tmp"
    assert argv[-2:] == ["--", "cat"]
    assert result["mode"] == "bubblewrap"
    assert result["ran"] is True
    assert result["exit_code"] == 3
    assert result["stdout"] == "out"
    assert result["stderr"] == "err"
    assert result["error"] == "command exited with code 3"


def test_run_sandboxed_command_auto_missing_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("scout.attachment_sandbox.shutil.which", lambda _: None)
    missing = run_sandboxed_command(["echo", "hi"], b"data", mode="auto")
    assert missing["ran"] is False
    assert missing["available"] is False
    assert "no sandbox runtime available" in missing["error"]
    assert "not executed on host" in missing["error"]

    monkeypatch.setattr(
        "scout.attachment_sandbox.shutil.which",
        lambda name: "/usr/bin/docker" if name == "docker" else None,
    )

    def timeout_run(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd=["docker"], timeout=2)

    monkeypatch.setattr("scout.attachment_sandbox.subprocess.run", timeout_run)
    timed_out = run_sandboxed_command(["sleep", "10"], b"data", mode="auto", timeout_seconds=2)
    assert timed_out["mode"] == "docker"
    assert timed_out["ran"] is False
    assert timed_out["available"] is True
    assert timed_out["exit_code"] is None
    assert timed_out["error"] is not None
    assert "timed out" in timed_out["error"]

    monkeypatch.setattr(
        "scout.attachment_sandbox.subprocess.run",
        lambda *args, **kwargs: (_ for _ in ()).throw(FileNotFoundError("docker gone")),
    )
    gone = run_sandboxed_command(["echo"], b"data", mode="docker")
    assert gone["ran"] is False
    assert gone["available"] is False
    assert "docker gone" in gone["error"]


def test_run_sandboxed_command_docker_timeout_cleans_up_container(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_calls: list[list[str]] = []
    cleanup_calls: list[list[str]] = []
    monkeypatch.setattr(
        "scout.attachment_sandbox.shutil.which",
        lambda name: "/usr/bin/docker" if name == "docker" else None,
    )

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        if argv[:2] == ["docker", "rm"]:
            cleanup_calls.append(argv)
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        run_calls.append(argv)
        raise subprocess.TimeoutExpired(cmd=argv, timeout=2)

    monkeypatch.setattr("scout.attachment_sandbox.subprocess.run", fake_run)
    result = run_sandboxed_command(["sleep", "10"], b"data", mode="docker", timeout_seconds=2)
    assert result["ran"] is False
    assert result["available"] is True
    assert "timed out" in result["error"]
    assert len(run_calls) == 1
    name = run_calls[0][run_calls[0].index("--name") + 1]
    assert cleanup_calls == [["docker", "rm", "-f", name]]


def test_run_sandboxed_command_bubblewrap_prlimit_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        "scout.attachment_sandbox.shutil.which",
        lambda name: f"/usr/bin/{name}" if name in {"bwrap", "prlimit"} else None,
    )

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr("scout.attachment_sandbox.subprocess.run", fake_run)
    result = run_sandboxed_command(
        ["cat"],
        b"data",
        mode="bubblewrap",
        timeout_seconds=2,
        memory_limit_mb=128,
    )
    assert result["ran"] is True
    argv = captured["argv"]
    assert argv[:2] == ["prlimit", "--as=134217728"]
    assert argv[argv.index("--cpu=2")] == "--cpu=2"
    assert argv[argv.index("--") + 1] == "bwrap"
    assert "--unshare-all" in argv
    assert captured["kwargs"]["env"]["HOME"] == "/tmp"


def test_analyze_attachment_security_combines_static_and_sandbox(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("scout.attachment_sandbox.shutil.which", lambda _: None)
    data = b"%PDF-1.4\n/Launch (calc.exe)\n"
    result = analyze_attachment_security(
        "invoice.pdf",
        data,
        sandbox_mode="auto",
        command=["cat"],
        timeout_seconds=5,
    )
    assert result["filename"] == "invoice.pdf"
    assert result["sha256"] == hashlib.sha256(data).hexdigest()
    assert result["size_bytes"] == len(data)
    assert result["detected_type"] == "pdf"
    assert result["static"]["risk_level"] == "high"
    assert "pdf_active_content" in result["flags"]
    assert result["risk_level"] == "high"
    assert result["sandbox"]["ran"] is False
    assert result["sandbox"]["available"] is False
    assert "analyzed_at" in result
    json.dumps(result)
