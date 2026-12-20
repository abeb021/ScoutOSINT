"""Shared bubblewrap mount/environment hardening for local sandboxed subprocesses."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

_SYSTEM_RO_PATHS = (
    "/usr",
    "/bin",
    "/lib",
    "/lib64",
    "/nix",
    "/run/current-system/sw",
)
_ETC_FILES = (
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    "/etc/protocols",
    "/etc/services",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
)
_SAFE_ENV_KEYS = (
    "PATH",
    "LANG",
    "LC_ALL",
    "TERM",
    "TZ",
)


def bubblewrap_mount_args(
    *,
    include_etc: bool = False,
    extra_readonly_paths: Sequence[str] = (),
) -> list[str]:
    """Return minimal read-only host mounts; never bind the whole root filesystem."""

    args: list[str] = []
    mounted: list[str] = []

    def add_ro(path_str: str) -> None:
        candidate = Path(path_str)
        if not candidate.exists():
            return
        normalized = str(candidate)
        if any(
            normalized == parent or normalized.startswith(parent.rstrip("/") + "/")
            for parent in mounted
        ):
            return
        args.extend(["--ro-bind", normalized, normalized])
        mounted.append(normalized)

    for system_path in _SYSTEM_RO_PATHS:
        add_ro(system_path)
    if include_etc:
        for etc_path in _ETC_FILES:
            add_ro(etc_path)
    for extra in extra_readonly_paths:
        if isinstance(extra, str) and extra.startswith("/"):
            add_ro(extra)
    return args


def minimal_sandbox_env() -> dict[str, str]:
    """Return a scrubbed environment with no provider/API/local tokens."""

    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        value = os.environ.get(key)
        if value:
            env[key] = value
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["HOME"] = "/tmp"
    env["TMPDIR"] = "/tmp"
    env.setdefault("LANG", "C.UTF-8")
    env.setdefault("LC_ALL", "C.UTF-8")
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    return env


__all__ = ["bubblewrap_mount_args", "minimal_sandbox_env"]
