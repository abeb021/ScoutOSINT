from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def test_all_workflow_actions_are_pinned_to_full_commit_shas() -> None:
    workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    assert workflows
    uses_pattern = re.compile(r"^\s*(?:-\s*)?uses:\s*(?P<ref>[^\s#]+)")
    for workflow in workflows:
        refs = []
        for line in workflow.read_text(encoding="utf-8").splitlines():
            match = uses_pattern.match(line)
            if match:
                refs.append(match.group("ref"))
        assert refs, f"no uses entries found in {workflow.name}"
        for ref in refs:
            if ref.startswith("./"):
                continue
            assert re.fullmatch(r"[^@\s]+@[0-9a-f]{40}", ref), (
                f"{workflow.name} uses unpinned action ref: {ref}"
            )


def test_ci_enforces_lockfile_and_javascript_checks() -> None:
    ci = _read(".github/workflows/ci.yml")
    assert "uv lock --check" in ci
    assert "actions/setup-node@" in ci
    assert re.search(
        r"actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\s*#\s*v7\.0\.1",
        ci,
    )
    assert ci.count("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1") == 2
    assert "skipping JavaScript checks" not in ci
    assert "node scripts/check_js_modules.mjs" in ci
    assert "node --test tests/js/*.test.mjs" in ci
    setup_node_index = ci.index("actions/setup-node@")
    pytest_index = ci.index("uv run pytest")
    js_checks_index = ci.index("JavaScript syntax, module graph, and unit checks")
    assert setup_node_index < pytest_index < js_checks_index
    assert "tests/test_ui_static.py" not in ci


def test_ci_container_smoke_opts_in_to_remote_ui() -> None:
    ci = _read(".github/workflows/ci.yml")
    assert re.search(
        r"docker run[^\n]*-e\s+SCOUT_ALLOW_REMOTE_UI=1[^\n]*scout-osint:ci",
        ci,
    )


def test_dockerfile_reproducible_and_hardened() -> None:
    dockerfile = _read("Dockerfile")
    base_images = re.findall(
        r"^FROM\s+python:3\.12-slim@sha256:([0-9a-f]{64})(?:\s+AS\s+\w+)?$",
        dockerfile,
        flags=re.MULTILINE,
    )
    assert len(base_images) == 2
    assert len(set(base_images)) == 1
    assert "uv.lock" in dockerfile
    assert "uv sync --frozen --no-dev" in dockerfile
    assert re.search(r"^USER\s+scout$", dockerfile, flags=re.MULTILINE)
    assert re.search(r"^HEALTHCHECK\b", dockerfile, flags=re.MULTILINE)
    assert "urllib.request" in dockerfile
    assert "/data" in dockerfile
    cmd_match = re.search(r"^CMD\s+(\[.*\])$", dockerfile, flags=re.MULTILINE)
    assert cmd_match is not None
    cmd = json.loads(cmd_match.group(1))
    assert cmd == ["scout", "serve", "--host", "0.0.0.0", "--port", "8765"]
    assert "--allow-remote-ui" not in cmd
    assert not any("SCOUT_ALLOW_REMOTE_UI" in part for part in cmd)


def test_compose_runs_hardened() -> None:
    compose = _read("docker-compose.yml")
    assert "127.0.0.1:8765:8765" in compose
    assert re.search(r"^\s*restart:\s*unless-stopped$", compose, flags=re.MULTILINE)
    assert re.search(r"^\s*read_only:\s*true$", compose, flags=re.MULTILINE)
    assert re.search(
        r"^\s*tmpfs:\s*\n\s*-\s*/tmp:size=512m,[^\n]*noexec[^\n]*nosuid[^\n]*nodev",
        compose,
        flags=re.MULTILINE,
    )
    assert re.search(r"^\s*cap_drop:\s*\n\s*-\s*ALL$", compose, flags=re.MULTILINE)
    assert re.search(r"^\s*-\s*no-new-privileges:true$", compose, flags=re.MULTILINE)
    assert re.search(r"^\s*logging:\s*\n\s*driver:\s*json-file$", compose, flags=re.MULTILINE)
    assert re.search(r'^\s*max-size:\s*"?[0-9]+[mk]"?$', compose, flags=re.MULTILINE)
    assert re.search(r"^\s*max-file:\s*\"?[0-9]+\"?$", compose, flags=re.MULTILINE)
    assert re.search(r"^\s*mem_limit:\s*\S+$", compose, flags=re.MULTILINE)
    assert re.search(r"^\s*cpus:\s*[0-9.]+$", compose, flags=re.MULTILINE)
    assert "./scout-data:/data" in compose
    assert re.search(r'^\s*SCOUT_ALLOW_REMOTE_UI:\s*"?1"?$', compose, flags=re.MULTILINE)
    assert "local owner API token" in compose


def test_systemd_unit_hardened_and_writable_data_path_kept() -> None:
    unit = _read("deploy/systemd/scout.service")
    required = [
        "UMask=0077",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "PrivateDevices=true",
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "ProtectKernelTunables=true",
        "ProtectKernelModules=true",
        "ProtectKernelLogs=true",
        "ProtectControlGroups=true",
        "RestrictSUIDSGID=true",
        "RestrictRealtime=true",
        "LockPersonality=true",
        "SystemCallArchitectures=native",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "ReadWritePaths=%h/.local/share/scout",
    ]
    for directive in required:
        assert re.search(rf"^{re.escape(directive)}$", unit, flags=re.MULTILINE), (
            f"missing hardening directive: {directive}"
        )
    assert "--data-dir %h/.local/share/scout" in unit


def test_cron_command_sets_restrictive_umask() -> None:
    cron = _read("deploy/cron/scout-watchlist.cron")
    assert "SHELL=/bin/sh" in cron
    schedule_pattern = re.compile(r"^(?:\S+\s+){5}(?P<command>.+)$")
    commands = []
    for raw_line in cron.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue
        match = schedule_pattern.match(line)
        if match:
            commands.append(match.group("command").strip())
    assert commands, "no cron schedule entries found"
    for command in commands:
        assert command.startswith("umask 077;"), (
            f"cron command does not set umask 077 first: {command}"
        )


def test_deploy_docs_cover_secret_permissions_and_container_hardening() -> None:
    readme = _read("deploy/README.md")
    assert "chmod 700" in readme
    assert "0600" in readme
    assert "read_only" in readme or "read-only" in readme
    assert "uv lock --check" in readme
    windows = _read("deploy/windows/README.md")
    assert "icacls" in windows
