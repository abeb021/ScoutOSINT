"""Safe attachment filename handling, static inspection, and isolated sandbox execution."""

from __future__ import annotations

import hashlib
import io
import math
import os
import re
import shutil
import subprocess
import uuid
import zipfile
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlparse

from .domain.base import utc_now
from .security.sandbox import bubblewrap_mount_args, minimal_sandbox_env

_WHITESPACE_RE = re.compile(r"\s+")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_UNSAFE_CHARS_RE = re.compile(r"[^A-Za-z0-9._()\[\]+,\-=@ ]")
_DOUBLE_EXTENSION_RE = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|jpg|png|txt)\."
    r"(exe|scr|js|vbs|bat|cmd|ps1|hta|lnk|jar|msi)$",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_EMAIL_DOMAIN_RE = re.compile(r"@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")

_MIME_BY_EXT = {
    "pdf": "application/pdf",
    "png": "image/png",
    "jpeg": "image/jpeg",
    "jpg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
    "txt": "text/plain",
    "html": "text/html",
    "htm": "text/html",
    "json": "application/json",
    "csv": "text/csv",
    "eml": "message/rfc822",
    "doc": "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xls": "application/vnd.ms-excel",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "ppt": "application/vnd.ms-powerpoint",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "zip": "application/zip",
    "rar": "application/vnd.rar",
    "7z": "application/x-7z-compressed",
    "rtf": "application/rtf",
    "exe": "application/vnd.microsoft.portable-executable",
    "dll": "application/vnd.microsoft.portable-executable",
    "js": "text/javascript",
    "vbs": "text/vbscript",
    "ps1": "text/plain",
    "bat": "application/x-msdos-program",
    "cmd": "application/x-msdos-program",
}

_SCRIPT_EXTENSIONS = {"js", "vbs", "vbe", "bat", "cmd", "ps1", "hta", "lnk", "wsf", "scr"}
_EXECUTABLE_ENTRY_EXTENSIONS = (
    ".exe",
    ".scr",
    ".js",
    ".vbs",
    ".bat",
    ".cmd",
    ".ps1",
    ".hta",
    ".lnk",
)

_EXPECTED_TYPES: dict[str, set[str]] = {
    "pdf": {"pdf"},
    "png": {"png"},
    "jpg": {"jpeg"},
    "jpeg": {"jpeg"},
    "gif": {"gif"},
    "webp": {"webp"},
    "txt": {"text", "html", "eml"},
    "html": {"html", "text"},
    "htm": {"html", "text"},
    "json": {"text"},
    "csv": {"text"},
    "eml": {"eml", "text"},
    "doc": {"ole_office", "office_zip", "zip"},
    "docx": {"office_zip", "zip", "ole_office"},
    "xls": {"ole_office", "office_zip", "zip"},
    "xlsx": {"office_zip", "zip", "ole_office"},
    "ppt": {"ole_office", "office_zip", "zip"},
    "pptx": {"office_zip", "zip", "ole_office"},
    "zip": {"zip"},
    "rar": {"rar"},
    "7z": {"7z"},
    "rtf": {"rtf"},
    "exe": {"pe_executable"},
    "dll": {"pe_executable", "elf_executable"},
    "js": {"text", "unknown_binary"},
    "vbs": {"text", "unknown_binary"},
    "vbe": {"text", "unknown_binary"},
    "bat": {"text", "unknown_binary"},
    "cmd": {"text", "unknown_binary"},
    "ps1": {"text", "unknown_binary"},
    "hta": {"text", "unknown_binary"},
    "wsf": {"text", "unknown_binary"},
    "lnk": {"text", "unknown_binary", "ole_office"},
    "scr": {"pe_executable", "text", "unknown_binary"},
}

_HIGH_RISK_FLAGS = {
    "executable_pe",
    "executable_elf",
    "executable_macho",
    "macro_enabled_office",
    "archive_contains_macro",
    "archive_contains_executable",
    "pdf_active_content",
    "script_content",
    "extension_mismatch",
    "double_extension",
}
_MEDIUM_RISK_FLAGS = {
    "archive",
    "html_content",
    "rtf",
    "unknown_binary",
    "ole_office",
}

_SANDBOX_MODES = {"static", "auto", "docker", "bubblewrap"}
_MAX_OUTPUT_CHARS = 50_000
_MAX_URLS = 100
_MAX_JSON_TEXT_BYTES = 2_000_000


def _extension(filename: str) -> str:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    if "." not in name:
        return ""
    ext = name.rsplit(".", 1)[-1].lower()
    return ext


def sanitize_filename(filename: str) -> str:
    """Return a safe basename with no path traversal or control characters."""

    raw = str(filename or "").replace("\\", "/")
    base = raw.rsplit("/", 1)[-1]
    base = _WHITESPACE_RE.sub(" ", base)
    base = _CONTROL_RE.sub("", base)
    base = _UNSAFE_CHARS_RE.sub("_", base)
    base = base.strip().lstrip(".-").strip()
    if not base or base in {".", ".."}:
        return "attachment.bin"
    if len(base) > 200:
        dot = base.rfind(".")
        if 0 < dot < len(base) - 1 and len(base) - dot <= 32:
            ext = base[dot:]
            stem = base[:dot].rstrip(" .")
            max_stem = 200 - len(ext)
            base = (
                ((stem[:max_stem].rstrip(" .") or "attachment") + ext)
                if max_stem > 0
                else base[:200]
            )
        else:
            base = base[:200]
    base = base.strip()
    if not base or base in {".", ".."}:
        return "attachment.bin"
    return base


def guess_content_type(filename: str, data: bytes) -> str:
    """Infer a content type from strong magic signatures, otherwise extension."""

    head = data[:64]
    if head.startswith(b"%PDF-"):
        return "application/pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    ext = _extension(filename)
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        if ext in {"docx", "xlsx", "pptx"}:
            return _MIME_BY_EXT[ext]
        return "application/zip"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        if ext in {"doc", "xls", "ppt"}:
            return _MIME_BY_EXT[ext]
        return "application/x-ole-storage"
    if head.startswith(b"MZ"):
        return "application/vnd.microsoft.portable-executable"
    if head.startswith(b"\x7fELF"):
        return "application/x-executable"
    if head[:5].lower() == b"{\\rtf":
        return "application/rtf"
    return _MIME_BY_EXT.get(ext, "application/octet-stream")


def _is_macho(data: bytes) -> bool:
    return data[:4] in {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    }


def _looks_like_eml(text: str) -> bool:
    found: set[str] = set()
    for line in text[:8192].splitlines():
        low = line.strip().lower()
        if low.startswith("from:"):
            found.add("from")
        elif low.startswith("received:"):
            found.add("received")
        elif low.startswith("subject:"):
            found.add("subject")
        if len(found) >= 2:
            return True
    return False


def _looks_like_text(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:65_536].decode("latin-1")
    printable = sum(1 for ch in sample if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(sample)) > 0.85


def _inspect_zip(data: bytes) -> tuple[list[str], bool, bool, bool]:
    """Return (entries_preview, has_macro, has_executable_entry, is_office_zip)."""

    entries_preview: list[str] = []
    has_macro = False
    has_executable = False
    office_dirs: set[str] = set()
    has_content_types = False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            entries_preview = [str(name)[:200] for name in names[:50]]
            for raw_name in names:
                low = str(raw_name).replace("\\", "/").lower()
                if (
                    "vbaproject.bin" in low
                    or "vbadata.xml" in low
                    or low.startswith("macros/")
                    or "/macros/" in low
                ):
                    has_macro = True
                if low.endswith(_EXECUTABLE_ENTRY_EXTENSIONS):
                    has_executable = True
                if low.lstrip("/") == "[content_types].xml":
                    has_content_types = True
                for directory in ("word", "excel", "ppt"):
                    if low.startswith(f"{directory}/") or f"/{directory}/" in low:
                        office_dirs.add(directory)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError):
        return entries_preview, False, False, False
    return entries_preview, has_macro, has_executable, has_content_types and bool(office_dirs)


def _extract_indicators(data: bytes) -> tuple[str, list[str], list[str]]:
    try:
        text = data[:_MAX_JSON_TEXT_BYTES].decode("utf-8", errors="ignore")
    except Exception:
        text = data[:_MAX_JSON_TEXT_BYTES].decode("latin-1", errors="ignore")
    urls: list[str] = []
    seen_urls: set[str] = set()
    for match in _URL_RE.findall(text):
        url = match.rstrip(".,;:!?")
        if url and url not in seen_urls:
            seen_urls.add(url)
            urls.append(url)
            if len(urls) >= _MAX_URLS:
                break
    domains: set[str] = set()
    for url in urls:
        try:
            host = urlparse(url).hostname
        except ValueError:
            host = None
        if host:
            cleaned = host.lower().strip(".")
            if cleaned:
                domains.add(cleaned)
    for match in _EMAIL_DOMAIN_RE.finditer(text):
        cleaned = match.group(1).lower().strip(".")
        if cleaned:
            domains.add(cleaned)
    return text, urls, sorted(domains)[:_MAX_URLS]


def analyze_attachment_static(filename: str, data: bytes) -> dict[str, Any]:
    """Inspect attachment bytes statically without executing or extracting anything."""

    ext = _extension(filename)
    data_lower = data.lower()
    text, urls, domains = _extract_indicators(data)
    text_lower = text.lower()
    text_head_lower = text_lower.lstrip()

    entries_preview: list[str] = []
    has_macro = False
    has_executable_entry = False
    office_zip = False
    is_zip = data.startswith((b"PK\x03\x04", b"PK\x05\x06"))
    if is_zip:
        entries_preview, has_macro, has_executable_entry, office_zip = _inspect_zip(data)

    if len(data) == 0:
        detected_type = "empty"
    elif data.startswith(b"%PDF-"):
        detected_type = "pdf"
    elif is_zip:
        detected_type = "office_zip" if office_zip else "zip"
    elif data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        detected_type = "ole_office"
    elif data.startswith(b"Rar!\x1a\x07"):
        detected_type = "rar"
    elif data.startswith(b"7z\xbc\xaf\x27\x1c"):
        detected_type = "7z"
    elif data.startswith(b"MZ"):
        detected_type = "pe_executable"
    elif data.startswith(b"\x7fELF"):
        detected_type = "elf_executable"
    elif _is_macho(data):
        detected_type = "macho"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        detected_type = "png"
    elif data.startswith(b"\xff\xd8\xff"):
        detected_type = "jpeg"
    elif data.startswith((b"GIF87a", b"GIF89a")):
        detected_type = "gif"
    elif len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        detected_type = "webp"
    elif data[:5].lower() == b"{\\rtf":
        detected_type = "rtf"
    elif _looks_like_eml(text):
        detected_type = "eml"
    elif (
        text_head_lower.startswith("<!doctype html")
        or text_head_lower.startswith("<html")
        or "<script" in text_lower
    ):
        detected_type = "html"
    elif _looks_like_text(data):
        detected_type = "text"
    else:
        detected_type = "unknown_binary"

    flags: set[str] = set()
    if detected_type == "pe_executable":
        flags.add("executable_pe")
    elif detected_type == "elf_executable":
        flags.add("executable_elf")
    elif detected_type == "macho":
        flags.add("executable_macho")

    if detected_type in {"zip", "rar", "7z", "office_zip"}:
        is_archive = True
    else:
        is_archive = False
    if detected_type in {"zip", "rar", "7z"}:
        flags.add("archive")

    if has_macro:
        flags.add("macro_enabled_office")
        flags.add("archive_contains_macro")
    if has_executable_entry:
        flags.add("archive_contains_executable")

    pdf_active = detected_type == "pdf" and any(
        marker in data_lower
        for marker in (
            b"/javascript",
            b"/js",
            b"/launch",
            b"/openaction",
            b"/embeddedfile",
            b"/richmedia",
        )
    )
    if pdf_active:
        flags.add("pdf_active_content")

    expected = _EXPECTED_TYPES.get(ext)
    extension_mismatch = bool(
        expected and detected_type != "empty" and detected_type not in expected
    )
    if extension_mismatch:
        flags.add("extension_mismatch")

    double_extension = bool(_DOUBLE_EXTENSION_RE.search(filename))
    if double_extension:
        flags.add("double_extension")

    shebang = text_head_lower.startswith("#!")
    script_content = ext in _SCRIPT_EXTENSIONS or shebang
    if not script_content:
        script_content = any(
            marker in text_lower for marker in ("<script", "powershell", "wscript", "cmd.exe")
        )
    if script_content:
        flags.add("script_content")

    if detected_type == "html":
        flags.add("html_content")
    if detected_type == "empty":
        flags.add("empty_file")
    if detected_type == "unknown_binary":
        flags.add("unknown_binary")
    if detected_type == "ole_office":
        flags.add("ole_office")
    if detected_type == "rtf":
        flags.add("rtf")
    if len(data) > 5_000_000:
        flags.add("large_file")

    if flags & _HIGH_RISK_FLAGS:
        risk_level = "high"
    elif flags & _MEDIUM_RISK_FLAGS:
        risk_level = "medium"
    else:
        risk_level = "low"

    sorted_flags = sorted(flags)
    if sorted_flags:
        summary = (
            f"{filename}: detected {detected_type}; risk {risk_level}; "
            f"flags: {', '.join(sorted_flags)}"
        )
    else:
        summary = (
            f"{filename}: detected {detected_type}; risk {risk_level}; no suspicious indicators"
        )
    sandbox_recommended = risk_level in {"medium", "high"} or detected_type in {
        "zip",
        "rar",
        "7z",
        "office_zip",
        "ole_office",
        "pdf",
        "unknown_binary",
    }
    return {
        "filename": filename,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "detected_type": detected_type,
        "content_type_guess": guess_content_type(filename, data),
        "extension": ext,
        "extension_mismatch": extension_mismatch,
        "flags": sorted_flags,
        "risk_level": risk_level,
        "summary": summary,
        "urls": urls,
        "domains": domains,
        "entries_preview": entries_preview,
        "is_archive": is_archive,
        "sandbox_recommended": sandbox_recommended,
    }


def _decode_output(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)
    return text[:_MAX_OUTPUT_CHARS]


def _sandbox_result(
    *,
    mode: str,
    ran: bool = False,
    available: bool = True,
    exit_code: int | None = None,
    stdout: str = "",
    stderr: str = "",
    error: str | None = None,
) -> dict[str, Any]:
    return {
        "mode": mode,
        "ran": ran,
        "available": available,
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "error": error,
    }


def _cleanup_docker_container(name: str) -> None:
    """Force-remove a sandbox container; best effort if it already exited."""

    try:
        subprocess.run(
            ["docker", "rm", "-f", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


def _bubblewrap_command(
    argv: list[str],
    *,
    memory_limit_mb: int,
    timeout_seconds: float,
) -> list[str]:
    """Prefix bubblewrap with prlimit best-effort resource limits when available.

    bubblewrap itself has no rlimit flags; util-linux ``prlimit`` caps address
    space and CPU time for the sandboxed process tree. PID limits are left to
    the outer bubblewrap PID namespace because RLIMIT_NPROC is per host UID.
    """

    if shutil.which("prlimit") is None:
        return argv
    memory_bytes = max(16, int(memory_limit_mb)) * 1024 * 1024
    cpu_seconds = max(1, math.ceil(timeout_seconds))
    return [
        "prlimit",
        f"--as={memory_bytes}",
        f"--cpu={cpu_seconds}",
        "--",
        *argv,
    ]


def run_sandboxed_command(
    command: Sequence[str] | None,
    data: bytes,
    *,
    mode: str = "static",
    timeout_seconds: float = 30.0,
    memory_limit_mb: int = 256,
    image: str | None = None,
) -> dict[str, Any]:
    """Run an explicit command only inside a hardened container or bubblewrap sandbox."""

    if mode not in _SANDBOX_MODES:
        raise ValueError(f"unknown attachment sandbox mode: {mode}")
    try:
        timeout = float(timeout_seconds)
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout_seconds must be a number") from exc
    timeout = max(1.0, min(120.0, timeout))

    if not command:
        return _sandbox_result(mode="static" if mode == "static" else mode)

    argv = [str(part) for part in command]
    if not argv or any(part == "" or "\x00" in part for part in argv):
        return _sandbox_result(
            mode=mode,
            error="invalid sandbox command: empty argument or NUL byte",
        )

    if mode == "static":
        return _sandbox_result(
            mode="static",
            available=False,
            error="host execution disabled; use docker or bubblewrap sandbox or inspect statically",
        )

    effective_mode: str | None
    if mode == "auto":
        if shutil.which("docker"):
            effective_mode = "docker"
        elif shutil.which("bwrap"):
            effective_mode = "bubblewrap"
        else:
            effective_mode = None
    elif mode == "docker":
        effective_mode = "docker" if shutil.which("docker") else None
    else:
        effective_mode = "bubblewrap" if shutil.which("bwrap") else None

    if effective_mode is None:
        return _sandbox_result(
            mode=mode,
            available=False,
            error=(
                "no sandbox runtime available (docker/bubblewrap); command was not executed on host"
            ),
        )

    container_name: str | None = None
    if effective_mode == "docker":
        resolved_image = (
            (image or "").strip()
            or os.environ.get("SCOUT_ATTACHMENT_SANDBOX_IMAGE", "").strip()
            or "python:3.12-slim"
        )
        container_name = f"scout-attachment-{uuid.uuid4().hex[:12]}"
        sandbox_argv = [
            "docker",
            "run",
            "--rm",
            "-i",
            "--name",
            container_name,
            "--user",
            "65534:65534",
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--memory",
            f"{max(16, memory_limit_mb)}m",
            "--pids-limit",
            "64",
            "--cpus",
            "0.5",
            resolved_image,
            *argv,
        ]
    else:
        sandbox_argv = _bubblewrap_command(
            [
                "bwrap",
                *bubblewrap_mount_args(),
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--die-with-parent",
                "--unshare-all",
                "--new-session",
                "--cap-drop",
                "ALL",
                "--",
                *argv,
            ],
            memory_limit_mb=memory_limit_mb,
            timeout_seconds=timeout,
        )

    try:
        completed = subprocess.run(
            sandbox_argv,
            input=data,
            capture_output=True,
            timeout=timeout,
            shell=False,
            check=False,
            env=minimal_sandbox_env(),
        )
    except subprocess.TimeoutExpired:
        return _sandbox_result(
            mode=effective_mode,
            available=True,
            error=f"sandbox command timed out after {timeout:g}s",
        )
    except (FileNotFoundError, OSError) as exc:
        return _sandbox_result(
            mode=effective_mode,
            available=False,
            error=str(exc),
        )
    finally:
        if container_name is not None:
            # Never rely solely on --rm: explicitly kill/remove the container on
            # success, failure, or timeout paths.
            _cleanup_docker_container(container_name)

    exit_code = int(completed.returncode)
    return _sandbox_result(
        mode=effective_mode,
        ran=True,
        available=True,
        exit_code=exit_code,
        stdout=_decode_output(completed.stdout),
        stderr=_decode_output(completed.stderr),
        error=None if exit_code == 0 else f"command exited with code {exit_code}",
    )


def analyze_attachment_security(
    filename: str,
    data: bytes,
    *,
    sandbox_mode: str = "static",
    command: Sequence[str] | None = None,
    timeout_seconds: float = 30.0,
    image: str | None = None,
) -> dict[str, Any]:
    """Combine static inspection with an optional isolated sandbox command run."""

    static = analyze_attachment_static(filename, data)
    sandbox = run_sandboxed_command(
        command,
        data,
        mode=sandbox_mode,
        timeout_seconds=timeout_seconds,
        image=image,
    )
    return {
        "filename": filename,
        "sha256": static["sha256"],
        "size_bytes": static["size_bytes"],
        "detected_type": static["detected_type"],
        "static": static,
        "sandbox": sandbox,
        "risk_level": static["risk_level"],
        "flags": static["flags"],
        "analyzed_at": utc_now().isoformat(),
    }
