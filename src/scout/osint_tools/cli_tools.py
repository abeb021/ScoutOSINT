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
import shutil
import subprocess
from typing import Any

from .errors import OsintToolError

HOLEHE_INSTALL_HINT = (
    "install Holehe with `pipx install holehe` (or `pip install holehe`) and "
    "ensure `holehe` is on PATH"
)
SHERLOCK_INSTALL_HINT = (
    "install Sherlock with `pipx install sherlock-project` (or `pip install sherlock-project`) "
    "and ensure `sherlock` is on PATH"
)
HOLEHE_TIMEOUT_SECONDS = 35.0
SHERLOCK_TIMEOUT_SECONDS = 40.0
HOLEHE_CLI_REQUEST_TIMEOUT = 8
SHERLOCK_CLI_REQUEST_TIMEOUT = 10
MAX_CLI_OUTPUT_CHARS = 256_000
MAX_RESULTS = 250
MAX_ISSUE_ITEMS = 100

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9_%+][A-Za-z0-9._%+-]*@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
_HOLEHE_LINE_RE = re.compile(r"^\[([+\-x!])\]\s+(\S+)(?:\s+(.*))?$")
_HOLEHE_FOOTER_RE = re.compile(r"^(\d+)\s+websites checked in\s+([0-9.]+)\s+seconds?$")
_SHERLOCK_LINE_RE = re.compile(r"^\[\+\]\s+(.+):\s+(https?://\S+)\s*$")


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


def _find_executable(
    *,
    env_var: str,
    candidates: tuple[str, ...],
    tool_name: str,
    install_hint: str,
) -> str:
    configured = os.environ.get(env_var, "").strip()
    if configured:
        found = shutil.which(configured)
        if found is None:
            raise OsintToolError(
                f"{env_var} is set to {configured!r} but no {tool_name} executable was "
                f"found; check the path or {install_hint}"
            )
        return found
    for candidate in candidates:
        found = shutil.which(candidate)
        if found is not None:
            return found
    names = " or ".join(candidates)
    raise OsintToolError(
        f"{tool_name} executable ({names}) was not found on PATH; {install_hint}, "
        f"or set {env_var} to the executable path"
    )


def _run_cli(argv: list[str], *, timeout: float, tool_name: str) -> str:
    if timeout <= 0:
        raise OsintToolError("timeout must be positive")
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
    return _strip_ansi(output)


def _bound_output(output: str) -> tuple[str, bool]:
    if len(output) > MAX_CLI_OUTPUT_CHARS:
        return output[:MAX_CLI_OUTPUT_CHARS], True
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
        "--only-used",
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
    return result


def parse_sherlock_output(username: str, output: str) -> dict[str, Any]:
    """Parse Sherlock text output into normalized found site/URL records."""

    text = _strip_ansi(output)
    found_sites: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    truncated = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _SHERLOCK_LINE_RE.match(line)
        if match is None:
            continue
        site = _collapse(match.group(1))[:100]
        url = match.group(2).strip()
        if not site or len(url) > 2048:
            continue
        key = (site.lower(), url)
        if key in seen:
            continue
        seen.add(key)
        if len(found_sites) < MAX_RESULTS:
            found_sites.append({"site": site, "url": url})
        else:
            truncated = True

    return {
        "username": username,
        "source": "sherlock",
        "found": len(seen) > 0,
        "found_count": len(seen),
        "found_sites": found_sites,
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
        "--print-found",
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
    return result
