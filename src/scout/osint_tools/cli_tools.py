"""Optional local CLI wrappers for Holehe email and Sherlock username checks.

Both tools are open-source optional executables installed by the user. Scout
never installs them automatically and never fabricates results when an
executable is absent: callers receive a clear, actionable error instead.
Subprocesses run with validated argv lists (no shell), bounded timeouts, a
minimal environment (no API keys or unrelated secrets), and bounded output.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO

from ..dns_tools import normalize_domain as _normalize_dns_domain
from .errors import OsintToolError

HOLEHE_INSTALL_HINT = (
    "install Holehe with `uv tool install holehe` (or `pipx install holehe` / "
    "`pip install holehe`) and ensure `holehe` is on PATH"
)
SHERLOCK_INSTALL_HINT = (
    "install Sherlock with `uv tool install sherlock-project` (or "
    "`pipx install sherlock-project` / `pip install sherlock-project`) and ensure "
    "`sherlock` is on PATH"
)
SUBLIST3R_INSTALL_HINT = (
    "install Sublist3r with `uv tool install sublist3r` (or `pipx install sublist3r` / "
    "`pip install sublist3r`) and ensure `sublist3r` is on PATH"
)
PHONEINFOGA_INSTALL_HINT = (
    "download phoneinfoga from https://github.com/sundowndev/phoneinfoga/releases "
    "and ensure `phoneinfoga` is on PATH"
)
OPENCODE_INSTALL_HINT = (
    "optional provider CLI: install OpenCode (https://opencode.ai) and ensure "
    "`opencode` is on PATH (or set SCOUT_OPENCODE_COMMAND)"
)
HOLEHE_TIMEOUT_SECONDS = 35.0
SHERLOCK_TIMEOUT_SECONDS = 40.0
SUBLIST3R_TIMEOUT_SECONDS = 45.0
PHONEINFOGA_TIMEOUT_SECONDS = 40.0
HOLEHE_CLI_REQUEST_TIMEOUT = 8
SHERLOCK_CLI_REQUEST_TIMEOUT = 3
MAX_CLI_OUTPUT_CHARS = 256_000
MAX_PHONE_OUTPUT_CHARS = 20_000
MAX_RESULTS = 250
MAX_SUBDOMAINS = 500
MAX_ISSUE_ITEMS = 100

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9_%+][A-Za-z0-9._%+-]*@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
_PHONE_RE = re.compile(r"^\+?\d[\d ().-]{4,24}$")
_HOLEHE_LINE_RE = re.compile(r"^\[([+\-x!])\]\s+(\S+)(?:\s+(.*))?$")
_HOLEHE_FOOTER_RE = re.compile(r"^(\d+)\s+websites checked in\s+([0-9.]+)\s+seconds?$")
_SHERLOCK_LINE_RE = re.compile(r"^\[([+-])\]\s+(.+?):\s*(.*)$")
_NOT_FOUND_TEXT = "Not Found!"
_ILLEGAL_TEXT = "Illegal Username Format"
_SUBLIST3R_BLOCKED_RE = re.compile(r"Error: (\w+) probably now is blocking")


def normalize_email(value: str) -> str:
    """Validate and normalize an email address for Holehe."""

    if not isinstance(value, str):
        raise OsintToolError("email must be a string")
    candidate = value.strip()
    if not candidate or len(candidate) > 254 or ".." in candidate:
        raise OsintToolError(f"invalid email address: {value!r}")
    if _EMAIL_RE.fullmatch(candidate) is None:
        raise OsintToolError(f"invalid email address: {value!r}")
    local, _, domain = candidate.rpartition("@")
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or not domain
        or len(domain) > 253
    ):
        raise OsintToolError(f"invalid email address: {value!r}")
    tld = domain.rsplit(".", 1)[-1]
    if len(tld) < 2 or not tld.isalpha():
        raise OsintToolError(f"invalid email address: {value!r}")
    return candidate


def normalize_username(value: str) -> str:
    """Validate and normalize a username for Sherlock."""

    if not isinstance(value, str):
        raise OsintToolError("username must be a string")
    candidate = value.strip()
    if candidate.startswith("@"):
        candidate = candidate[1:]
    if not candidate or _USERNAME_RE.fullmatch(candidate) is None:
        raise OsintToolError(
            f"invalid username: {value!r} (use 1-64 letters, digits, '.', '_' or '-')"
        )
    return candidate


def normalize_domain_target(value: str) -> str:
    """Validate a domain target for local CLI wrappers; pasted URLs are reduced to host."""

    if not isinstance(value, str):
        raise OsintToolError("domain must be a string")
    raw = value.strip()
    if not raw or raw.startswith("-"):
        raise OsintToolError(f"invalid domain: {value!r} (enter a domain such as example.com)")
    host = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", raw)
    host = host.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].rstrip(".").lower()
    try:
        normalized = _normalize_dns_domain(host)
    except ValueError as exc:
        raise OsintToolError(
            f"invalid domain: {value!r} (enter a domain such as example.com)"
        ) from exc
    if "_" in normalized:
        raise OsintToolError(f"invalid domain: {value!r} (enter a domain such as example.com)")
    return normalized


def normalize_phone(value: str) -> str:
    """Validate a phone number for phoneinfoga (international/E.164-style allowed)."""

    if not isinstance(value, str):
        raise OsintToolError("phone must be a string")
    candidate = value.strip()
    if not candidate or candidate.startswith("-") or _PHONE_RE.fullmatch(candidate) is None:
        raise OsintToolError(
            f"invalid phone number: {value!r} (use the international format, such as +14155552671)"
        )
    digits = sum(char.isdigit() for char in candidate)
    if not 5 <= digits <= 15:
        raise OsintToolError(
            f"invalid phone number: {value!r} (use 5-15 digits in international format)"
        )
    return candidate


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _excerpt(text: str | None, *, limit: int = 400) -> str:
    if not text:
        return ""
    cleaned = _collapse(_strip_ansi(text))
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit].rstrip() + "..."


def _minimal_env() -> dict[str, str]:
    """Build a scrubbed subprocess environment without API keys or secrets."""

    env: dict[str, str] = {}
    for key in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "VIRTUAL_ENV"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    env.setdefault("LANG", "C.UTF-8")
    env.setdefault("LC_ALL", "C.UTF-8")
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    return env


def _search_path() -> str:
    """Resolve local tools like the interpreter's own venv first, then PATH."""

    interpreter_bin = str(Path(sys.executable).parent)
    current_path = os.environ.get("PATH", "")
    return os.pathsep.join(part for part in (interpreter_bin, current_path) if part)


def _find_executable(
    *,
    env_var: str,
    candidates: tuple[str, ...],
    tool_name: str,
    install_hint: str,
) -> str:
    configured = os.environ.get(env_var, "").strip()
    search_path = _search_path()
    if configured:
        found = shutil.which(configured, path=search_path)
        if found is None:
            raise OsintToolError(
                f"{env_var} is set to {configured!r} but no {tool_name} executable was "
                f"found; check the path or {install_hint}"
            )
        return found
    for candidate in candidates:
        found = shutil.which(candidate, path=search_path)
        if found is not None:
            return found
    names = " or ".join(candidates)
    raise OsintToolError(
        f"{tool_name} executable ({names}) was not found on PATH; {install_hint}, "
        f"or set {env_var} to the executable path"
    )


class _BoundedOutput(str):
    """String carrying whether the subprocess stream was truncated while reading."""

    truncated: bool

    def __new__(cls, value: str, *, truncated: bool = False) -> _BoundedOutput:
        obj = super().__new__(cls, value)
        obj.truncated = truncated
        return obj


_ORIGINAL_SUBPROCESS_RUN = subprocess.run


def _read_bounded_stream(stream: BinaryIO, buffer: bytearray, cap: int, stop: Any) -> None:
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                return
            if len(buffer) + len(chunk) > cap:
                buffer.extend(chunk[: max(cap - len(buffer), 0)])
                stop.set()
                return
            buffer.extend(chunk)
    except (OSError, ValueError):
        return


def _run_bounded_process(
    argv: list[str], *, timeout: float, tool_name: str
) -> tuple[bytes, bytes, bool]:
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_minimal_env(),
            shell=False,
        )
    except FileNotFoundError as exc:
        raise OsintToolError(
            f"{tool_name} executable was not found; install it and ensure it is on PATH"
        ) from exc
    except OSError as exc:
        raise OsintToolError(f"failed to run {tool_name}: {exc}") from exc
    if proc.stdout is None or proc.stderr is None:
        proc.kill()
        raise OsintToolError(f"failed to capture output from {tool_name}")
    byte_cap = MAX_CLI_OUTPUT_CHARS * 4 + 64
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    stop = threading.Event()
    stdout_thread = threading.Thread(
        target=_read_bounded_stream,
        args=(proc.stdout, stdout_buf, byte_cap, stop),
        daemon=True,
    )
    stderr_thread = threading.Thread(
        target=_read_bounded_stream,
        args=(proc.stderr, stderr_buf, min(byte_cap, 64_000), stop),
        daemon=True,
    )
    stdout_thread.start()
    stderr_thread.start()
    try:
        deadline = time.monotonic() + timeout
        while True:
            if stop.is_set():
                proc.kill()
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait(timeout=2)
                raise OsintToolError(
                    f"{tool_name} timed out after {timeout:g}s; narrow the scope or retry later"
                )
            try:
                proc.wait(timeout=min(0.1, remaining))
                break
            except subprocess.TimeoutExpired:
                continue
        if stop.is_set():
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
        stdout_thread.join(timeout=2.0)
        stderr_thread.join(timeout=1.0)
    finally:
        try:
            proc.stdout.close()
        except OSError:
            pass
        try:
            proc.stderr.close()
        except OSError:
            pass
    truncated = stop.is_set()
    if proc.returncode not in (0, None) and not truncated:
        stderr_text = bytes(stderr_buf).decode("utf-8", errors="replace")
        stdout_text = bytes(stdout_buf).decode("utf-8", errors="replace")
        detail = _excerpt(stderr_text) or _excerpt(stdout_text)
        suffix = f": {detail}" if detail else ""
        raise OsintToolError(f"{tool_name} exited with code {proc.returncode}{suffix}")
    return bytes(stdout_buf), bytes(stderr_buf), truncated


def _run_cli(argv: list[str], *, timeout: float, tool_name: str) -> str:
    if timeout <= 0:
        raise OsintToolError("timeout must be positive")
    if subprocess.run is not _ORIGINAL_SUBPROCESS_RUN:
        # Preserve compatibility with callers/tests that inject a subprocess.run double.
        try:
            completed = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
                env=_minimal_env(),
                shell=False,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired as exc:
            raise OsintToolError(
                f"{tool_name} timed out after {timeout:g}s; narrow the scope or retry later"
            ) from exc
        except FileNotFoundError as exc:
            raise OsintToolError(
                f"{tool_name} executable was not found; install it and ensure it is on PATH"
            ) from exc
        except OSError as exc:
            raise OsintToolError(f"failed to run {tool_name}: {exc}") from exc
        if completed.returncode != 0:
            detail = _excerpt(completed.stderr) or _excerpt(completed.stdout)
            suffix = f": {detail}" if detail else ""
            raise OsintToolError(f"{tool_name} exited with code {completed.returncode}{suffix}")
        output = completed.stdout if isinstance(completed.stdout, str) else ""
        return _BoundedOutput(_strip_ansi(output))
    stdout, _stderr, truncated = _run_bounded_process(argv, timeout=timeout, tool_name=tool_name)
    text = stdout.decode("utf-8", errors="replace")
    if len(text) > MAX_CLI_OUTPUT_CHARS:
        text = text[:MAX_CLI_OUTPUT_CHARS]
        truncated = True
    return _BoundedOutput(_strip_ansi(text), truncated=truncated)


def _bound_output(output: str, limit: int = MAX_CLI_OUTPUT_CHARS) -> tuple[str, bool]:
    if len(output) > limit:
        return output[:limit], True
    if getattr(output, "truncated", False):
        return output[:limit], True
    return output, False


def parse_holehe_output(email: str, output: str) -> dict[str, Any]:
    """Parse Holehe text output into normalized used/not-used site records."""

    text = _strip_ansi(output)
    used_sites: list[dict[str, Any]] = []
    rate_limited: list[str] = []
    site_errors: list[dict[str, Any]] = []
    used_count = 0
    not_used_count = 0
    rate_limit_count = 0
    site_error_count = 0
    websites_checked: int | None = None
    duration_seconds: float | None = None
    truncated = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        footer = _HOLEHE_FOOTER_RE.match(line)
        if footer is not None:
            websites_checked = int(footer.group(1))
            try:
                duration_seconds = float(footer.group(2))
            except ValueError:
                duration_seconds = None
            continue
        if "Email used" in line or "Email not used" in line:
            continue
        match = _HOLEHE_LINE_RE.match(line)
        if match is None:
            continue
        marker, site, details_raw = match.group(1), match.group(2), match.group(3) or ""
        details = _collapse(details_raw) or None
        if "." not in site or site.startswith(".") or site.endswith("."):
            continue
        normalized_site = site.lower()
        if marker == "+":
            used_count += 1
            if len(used_sites) < MAX_RESULTS:
                used_sites.append({"site": normalized_site, "details": details})
            else:
                truncated = True
        elif marker == "-":
            not_used_count += 1
        elif marker == "x":
            rate_limit_count += 1
            if len(rate_limited) < MAX_ISSUE_ITEMS:
                rate_limited.append(normalized_site)
            else:
                truncated = True
        elif marker == "!":
            site_error_count += 1
            if len(site_errors) < MAX_ISSUE_ITEMS:
                site_errors.append({"site": normalized_site, "message": details})
            else:
                truncated = True

    return {
        "email": email,
        "source": "holehe",
        "found": used_count > 0,
        "used_count": used_count,
        "used_sites": used_sites,
        "not_used_count": not_used_count,
        "rate_limited_count": rate_limit_count,
        "rate_limited_sites": rate_limited,
        "site_error_count": site_error_count,
        "site_errors": site_errors,
        "not_checked_count": rate_limit_count + site_error_count,
        "incomplete": rate_limit_count + site_error_count > 0,
        "websites_checked": websites_checked,
        "duration_seconds": duration_seconds,
        "truncated": truncated,
    }


def holehe_check(
    email: str,
    *,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Check email registration across sites using an optional local Holehe CLI.

    Holehe is active enumeration against many third-party sites; in Scout's
    template it is classified active/high-noise and requires approval in
    restricted mode. Password-recovery probes are disabled.
    """

    normalized_email = normalize_email(email)
    executable = _find_executable(
        env_var="SCOUT_HOLEHE_BIN",
        candidates=("holehe",),
        tool_name="holehe",
        install_hint=HOLEHE_INSTALL_HINT,
    )
    effective_timeout = HOLEHE_TIMEOUT_SECONDS if timeout is None else timeout
    argv = [
        executable,
        "--no-color",
        "--no-clear",
        "--no-password-recovery",
        "--timeout",
        str(HOLEHE_CLI_REQUEST_TIMEOUT),
        "--",
        normalized_email,
    ]
    output = _run_cli(argv, timeout=effective_timeout, tool_name="holehe")
    bounded, output_truncated = _bound_output(output)
    result = parse_holehe_output(normalized_email, bounded)
    if output_truncated:
        result["truncated"] = True
    if result["used_count"] == 0 and result["not_used_count"] == 0:
        raise OsintToolError(
            f"holehe returned no site answers for {normalized_email}; nothing is known about "
            f"this address (rate limited: {result['rate_limited_count']}, "
            f"site errors: {result['site_error_count']})"
        )
    return result


def parse_sherlock_output(username: str, output: str) -> dict[str, Any]:
    """Parse Sherlock --print-all output into found/absent/unanswered site records."""

    text = _strip_ansi(output)
    found_sites: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    absent_count = 0
    unanswered_count = 0
    truncated = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _SHERLOCK_LINE_RE.match(line)
        if match is None:
            continue
        mark = match.group(1)
        site = _collapse(match.group(2))[:100]
        detail = _collapse(match.group(3))
        if not site or detail.startswith(_ILLEGAL_TEXT):
            continue
        if mark == "+":
            if not detail or len(detail) > 2048:
                continue
            key = (site.lower(), detail)
            if key in seen:
                continue
            seen.add(key)
            if len(found_sites) < MAX_RESULTS:
                found_sites.append({"site": site, "url": detail})
            else:
                truncated = True
        elif detail.startswith(_NOT_FOUND_TEXT):
            absent_count += 1
        else:
            unanswered_count += 1

    return {
        "username": username,
        "source": "sherlock",
        "found": len(seen) > 0,
        "found_count": len(seen),
        "found_sites": found_sites,
        "absent_count": absent_count,
        "unanswered_count": unanswered_count,
        "not_checked_count": unanswered_count,
        "incomplete": unanswered_count > 0,
        "truncated": truncated,
    }


def sherlock_search(
    username: str,
    *,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Search public sites for a username using an optional local Sherlock CLI.

    Sherlock probes many third-party sites; in Scout's template it is
    classified active/high-noise and requires approval in restricted mode.
    """

    normalized_username = normalize_username(username)
    executable = _find_executable(
        env_var="SCOUT_SHERLOCK_BIN",
        candidates=("sherlock", "sherlock-project"),
        tool_name="sherlock",
        install_hint=SHERLOCK_INSTALL_HINT,
    )
    effective_timeout = SHERLOCK_TIMEOUT_SECONDS if timeout is None else timeout
    argv = [
        executable,
        "--no-color",
        "--local",
        "--print-all",
        "--timeout",
        str(SHERLOCK_CLI_REQUEST_TIMEOUT),
        "--",
        normalized_username,
    ]
    output = _run_cli(argv, timeout=effective_timeout, tool_name="sherlock")
    bounded, output_truncated = _bound_output(output)
    result = parse_sherlock_output(normalized_username, bounded)
    if output_truncated:
        result["truncated"] = True
    if not result["found"] and result["absent_count"] == 0:
        raise OsintToolError(
            f"no site gave an answer for '{normalized_username}'; nothing is known about "
            f"this username (unanswered: {result['unanswered_count']})"
        )
    return result


def parse_sublist3r_output(domain: str, output: str) -> dict[str, Any]:
    """Parse Sublist3r stdout into validated subdomains plus honest incompleteness notes."""

    text = _strip_ansi(output)
    blocked = sorted(set(_SUBLIST3R_BLOCKED_RE.findall(text)))
    found: set[str] = set()
    for chunk in re.split(r"<BR>|\n", text, flags=re.IGNORECASE):
        candidate = chunk.strip().lower().rstrip(".")
        if not candidate or candidate == domain:
            continue
        try:
            normalized = _normalize_dns_domain(candidate)
        except ValueError:
            continue
        if normalized.endswith(f".{domain}") and normalized not in found:
            found.add(normalized)
    subdomains = sorted(found)
    truncated = len(subdomains) > MAX_SUBDOMAINS
    if truncated:
        subdomains = subdomains[:MAX_SUBDOMAINS]
    if not subdomains:
        blocked_note = f" {', '.join(blocked)} blocked the request." if blocked else ""
        raise OsintToolError(
            f"sublist3r returned no subdomains for '{domain}'.{blocked_note} "
            "sublist3r does not report sources that failed, so this does not show that "
            "there are none."
        )
    return {
        "source": "sublist3r",
        "domain": domain,
        "found": True,
        "subdomain_count": len(found),
        "subdomains": subdomains,
        "blocked_sources": blocked,
        "incomplete": True,
        "note": "sublist3r does not report all sources that failed; the list may be incomplete.",
        "truncated": truncated,
    }


def sublist3r_search(
    domain: str,
    *,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Enumerate subdomains with an optional local Sublist3r binary (active/noisy)."""

    normalized_domain = normalize_domain_target(domain)
    executable = _find_executable(
        env_var="SCOUT_SUBLIST3R_BIN",
        candidates=("sublist3r",),
        tool_name="sublist3r",
        install_hint=SUBLIST3R_INSTALL_HINT,
    )
    effective_timeout = SUBLIST3R_TIMEOUT_SECONDS if timeout is None else timeout
    argv = [executable, "-d", normalized_domain, "-n"]
    output = _run_cli(argv, timeout=effective_timeout, tool_name="sublist3r")
    bounded, output_truncated = _bound_output(output)
    result = parse_sublist3r_output(normalized_domain, bounded)
    if output_truncated:
        result["truncated"] = True
    return result


def phoneinfoga_search(
    phone: str,
    *,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Run an optional local PhoneInfoga scan (active; network egress is unverified)."""

    normalized_phone = normalize_phone(phone)
    executable = _find_executable(
        env_var="SCOUT_PHONEINFOGA_BIN",
        candidates=("phoneinfoga",),
        tool_name="phoneinfoga",
        install_hint=PHONEINFOGA_INSTALL_HINT,
    )
    effective_timeout = PHONEINFOGA_TIMEOUT_SECONDS if timeout is None else timeout
    argv = [executable, "scan", "-n", normalized_phone]
    output = _run_cli(argv, timeout=effective_timeout, tool_name="phoneinfoga")
    if not output.strip():
        raise OsintToolError(
            f"phoneinfoga returned no output for '{normalized_phone}'; nothing is known "
            "about this number."
        )
    bounded, truncated = _bound_output(output.strip(), MAX_PHONE_OUTPUT_CHARS)
    return {
        "source": "phoneinfoga",
        "phone": normalized_phone,
        "found": True,
        "output": bounded,
        "truncated": truncated,
        "verification": "unverified",
        "note": "phoneinfoga network egress has not been traffic-capture verified; "
        "treat its output as a lead and verify independently.",
    }


# ----------------------------------------------------- optional CLI discovery


def _probe_cli_version(executable: str) -> str | None:
    """Best-effort bounded version probe; never raises for absent/broken CLIs."""

    try:
        completed = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
            check=False,
            env=_minimal_env(),
            shell=False,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    output = "\n".join(
        part
        for part in (
            completed.stdout if isinstance(completed.stdout, str) else "",
            completed.stderr if isinstance(completed.stderr, str) else "",
        )
        if part
    )
    for raw in _strip_ansi(output).splitlines():
        line = _collapse(raw)
        if line:
            return line[:120]
    return None


def detect_optional_clis() -> list[dict[str, Any]]:
    """Report availability/version/install hints for optional OSINT/provider CLIs."""

    specs: tuple[dict[str, Any], ...] = (
        {
            "name": "holehe",
            "env_var": "SCOUT_HOLEHE_BIN",
            "candidates": ("holehe",),
            "install_hint": HOLEHE_INSTALL_HINT,
            "active": True,
            "tool": "holehe_check",
        },
        {
            "name": "sherlock",
            "env_var": "SCOUT_SHERLOCK_BIN",
            "candidates": ("sherlock", "sherlock-project"),
            "install_hint": SHERLOCK_INSTALL_HINT,
            "active": True,
            "tool": "sherlock_search",
        },
        {
            "name": "sublist3r",
            "env_var": "SCOUT_SUBLIST3R_BIN",
            "candidates": ("sublist3r",),
            "install_hint": SUBLIST3R_INSTALL_HINT,
            "active": True,
            "tool": "sublist3r_search",
        },
        {
            "name": "phoneinfoga",
            "env_var": "SCOUT_PHONEINFOGA_BIN",
            "candidates": ("phoneinfoga",),
            "install_hint": PHONEINFOGA_INSTALL_HINT,
            "active": True,
            "tool": "phoneinfoga_search",
        },
        {
            "name": "opencode",
            "env_var": "SCOUT_OPENCODE_COMMAND",
            "candidates": ("opencode",),
            "install_hint": OPENCODE_INSTALL_HINT,
            "active": False,
            "tool": None,
            "split_command": True,
        },
    )
    search_path = _search_path()
    results: list[dict[str, Any]] = []
    for spec in specs:
        env_var = str(spec["env_var"])
        configured = os.environ.get(env_var, "").strip()
        candidates = tuple(str(item) for item in spec["candidates"])
        configured_target = configured
        if configured and spec.get("split_command"):
            try:
                parts = shlex.split(configured)
            except ValueError:
                parts = []
            configured_target = parts[0] if parts else ""
        found: str | None = None
        note: str | None = None
        if configured:
            target = configured_target
            if not target:
                note = f"{env_var} is set but could not be parsed as an executable command"
            else:
                found = shutil.which(target, path=search_path)
                if found is None:
                    note = f"{env_var} is set to {target!r} but no executable was found"
        else:
            for candidate in candidates:
                found = shutil.which(candidate, path=search_path)
                if found is not None:
                    break
        version = _probe_cli_version(found) if found is not None else None
        results.append(
            {
                "name": str(spec["name"]),
                "available": found is not None,
                "path": found,
                "version": version,
                "env_var": env_var,
                "override_configured": bool(configured),
                "install_hint": str(spec["install_hint"]),
                "active": bool(spec["active"]),
                "tool": spec["tool"],
                "note": note,
            }
        )
    return results
