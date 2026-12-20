#!/usr/bin/env python3
"""Build (optional) and verify ScoutOSINT wheel/sdist release artifacts.

This script never publishes anything. It checks that distributions build from
the current tree and contain the expected package modules, static UI assets,
playbooks, knowledge pack, license/readme metadata, and console entry point.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent.parent

WHEEL_REQUIRED = (
    "scout/__init__.py",
    "scout/api/app.py",
    "scout/mcp_fixture/server.py",
    "scout/web/static/index.html",
    "scout/web/static/styles.css",
    "scout/web/static/js/app.js",
    "scout/playbooks/person_username.json",
    "scout/playbooks/company_registry.json",
    "scout/playbooks/domain_infrastructure.json",
    "scout/knowledge/skills.json",
    "scout/benchmarks/runner.py",
    "scout/benchmarks/live.py",
    "scout/benchmarks/tasks.py",
)
SDIST_REQUIRED = (
    "pyproject.toml",
    "README.md",
    "LICENSE",
    "src/scout/__init__.py",
    "src/scout/api/app.py",
    "src/scout/web/static/index.html",
    "src/scout/playbooks/person_username.json",
    "src/scout/knowledge/skills.json",
)
FORBIDDEN_STATIC = ("@demo", "synthetic", "fixture", "demo")


def _project_version() -> str:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = pyproject["project"]["version"]
    init_text = (ROOT / "src/scout/__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', init_text, re.MULTILINE)
    if not match:
        raise SystemExit("could not find __version__ in src/scout/__init__.py")
    init_version = match.group(1)
    if init_version != version:
        raise SystemExit(
            f"version mismatch: pyproject.toml={version!r}, scout.__version__={init_version!r}"
        )
    return str(version)


def _build(out_dir: Path) -> None:
    uv = shutil.which("uv")
    if uv is None:
        raise SystemExit("uv is required to build release artifacts")
    subprocess.run(
        [uv, "build", "--out-dir", str(out_dir)],
        cwd=ROOT,
        check=True,
    )


def _verify_wheel(path: Path, version: str) -> None:
    with ZipFile(path) as archive:
        names = set(archive.namelist())
        for required in WHEEL_REQUIRED:
            if required not in names:
                raise SystemExit(f"wheel missing required file: {required}")
        metadata_name = next((name for name in names if name.endswith(".dist-info/METADATA")), None)
        if metadata_name is None:
            raise SystemExit("wheel missing METADATA")
        metadata = archive.read(metadata_name).decode("utf-8")
        for expected in (
            "Name: scout-osint",
            f"Version: {version}",
            "License: MIT",
            "Requires-Python: >=3.12",
        ):
            if expected not in metadata:
                raise SystemExit(f"wheel METADATA missing expected line: {expected}")
        entry_points_name = next(
            (name for name in names if name.endswith(".dist-info/entry_points.txt")), None
        )
        if entry_points_name is None:
            raise SystemExit("wheel missing entry_points.txt")
        entry_points = archive.read(entry_points_name).decode("utf-8")
        if "scout = scout.cli:main" not in entry_points:
            raise SystemExit("wheel entry point scout = scout.cli:main not found")
        if not any(name.endswith(".dist-info/licenses/LICENSE") for name in names):
            raise SystemExit("wheel missing dist-info license file")
        for name in names:
            if not name.startswith("scout/web/static/"):
                continue
            raw = archive.read(name).decode("utf-8", errors="replace").lower()
            for forbidden in FORBIDDEN_STATIC:
                if forbidden in raw:
                    raise SystemExit(f"wheel static asset {name} contains forbidden {forbidden!r}")


def _verify_sdist(path: Path, version: str) -> None:
    with tarfile.open(path) as archive:
        names = archive.getnames()
    prefix = f"scout_osint-{version}"
    normalized = {
        name[len(prefix) + 1 :] if name.startswith(prefix + "/") else name for name in names
    }
    for required in SDIST_REQUIRED:
        if required not in normalized:
            raise SystemExit(f"sdist missing required file: {required}")


def _verify_wheel_import(path: Path, version: str) -> None:
    with tempfile.TemporaryDirectory(prefix="scout-wheel-smoke-") as tmp:
        extract_dir = Path(tmp) / "site"
        extract_dir.mkdir()
        with ZipFile(path) as archive:
            for name in archive.namelist():
                if name.startswith("/") or "\\" in name:
                    raise SystemExit(f"unsafe wheel member path: {name}")
                if ".." in Path(name).parts:
                    raise SystemExit(f"unsafe wheel member path: {name}")
            archive.extractall(extract_dir)
        env = {
            key: value
            for key, value in os.environ.items()
            if key not in {"PYTHONPATH", "PYTHONHOME"}
        }
        env["PYTHONPATH"] = str(extract_dir)
        command = [
            sys.executable,
            "-c",
            (
                "import scout; "
                "from scout.cli import build_parser; "
                "from scout.benchmarks.tasks import load_benchmark_tasks; "
                "parser = build_parser(); "
                f"assert scout.__version__ == {version!r}; "
                "print('wheel import ok', scout.__version__)"
            ),
        ]
        subprocess.run(command, cwd=extract_dir, env=env, check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dist-dir",
        type=Path,
        default=None,
        help="Directory with already-built wheel/sdist (builds to a temp dir if omitted)",
    )
    args = parser.parse_args(argv)

    version = _project_version()

    def verify_from(dist_dir: Path) -> None:
        wheels = sorted(dist_dir.glob(f"scout_osint-{version}-*.whl"))
        sdists = sorted(dist_dir.glob(f"scout_osint-{version}.tar.gz"))
        if len(wheels) != 1:
            raise SystemExit(
                f"expected exactly one wheel for {version} in {dist_dir}, got {wheels}"
            )
        if len(sdists) != 1:
            raise SystemExit(
                f"expected exactly one sdist for {version} in {dist_dir}, got {sdists}"
            )
        wheel, sdist = wheels[0], sdists[0]

        _verify_wheel(wheel, version)
        _verify_sdist(sdist, version)
        _verify_wheel_import(wheel, version)
        print(f"release artifacts verified for scout-osint {version}")
        print(f"  wheel: {wheel}")
        print(f"  sdist: {sdist}")

    if args.dist_dir is not None:
        dist_dir = args.dist_dir.resolve()
        if not dist_dir.is_dir():
            raise SystemExit(f"dist directory not found: {dist_dir}")
        verify_from(dist_dir)
    else:
        with tempfile.TemporaryDirectory(prefix="scout-release-build-") as tmp:
            build_dir = Path(tmp)
            _build(build_dir)
            verify_from(build_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
