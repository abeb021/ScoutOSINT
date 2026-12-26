from __future__ import annotations

import importlib.util
import re
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Any, cast

ROOT = Path(__file__).resolve().parents[1]


def _load_release_script() -> Any:
    path = ROOT / "scripts" / "check_release.py"
    spec = importlib.util.spec_from_file_location("scout_check_release", path)
    assert spec is not None and spec.loader is not None
    module: ModuleType = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return cast(Any, module)


def test_release_version_sources_match_pyproject() -> None:
    release = _load_release_script()
    version = release._project_version()
    release._verify_version_sources(version)

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == version

    init_text = (ROOT / "src/scout/__init__.py").read_text(encoding="utf-8")
    assert f'__version__ = "{version}"' in init_text

    app_text = (ROOT / "src/scout/api/app.py").read_text(encoding="utf-8")
    app_versions = [
        *re.findall(r'\bversion\s*=\s*["\']([^"\']+)["\']', app_text),
        *re.findall(r'"version"\s*:\s*["\']([^"\']+)["\']', app_text),
    ]
    if app_versions:
        assert set(app_versions) == {version}
    else:
        assert "__version__" in app_text


def test_release_checks_require_all_packaged_static_assets() -> None:
    release = _load_release_script()
    static_root = ROOT / "src" / "scout" / "web" / "static"
    static_assets = sorted(
        path.relative_to(static_root).as_posix()
        for path in static_root.rglob("*")
        if path.is_file()
    )
    wheel_required = set(release._wheel_required_files())
    sdist_required = set(release._sdist_required_files())
    for asset in static_assets:
        assert f"scout/web/static/{asset}" in wheel_required
        assert f"src/scout/web/static/{asset}" in sdist_required
    assert any(asset.endswith(".css") for asset in static_assets)
    assert sum(asset.endswith(".js") for asset in static_assets) >= 20


def test_mcp_server_info_versions_match_package() -> None:
    from scout import __version__
    from scout.dns_mcp import server as dns_server
    from scout.intel_mcp import server as intel_server
    from scout.mcp_fixture import server as fixture_server
    from scout.mcp_server import server as mcp_server
    from scout.osint_mcp import server as osint_server
    from scout.tools import gateway
    from scout.web_mcp import server as web_server

    assert cast(Any, gateway).__version__ == __version__
    for module in (
        mcp_server,
        dns_server,
        web_server,
        osint_server,
        intel_server,
        fixture_server,
    ):
        response = module.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05"},
            }
        )
        assert response is not None
        assert response["result"]["serverInfo"]["version"] == __version__
