from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from scout.api.app import WEB_STATIC_DIR

ROOT = Path(__file__).resolve().parents[1]
STATIC_JS = WEB_STATIC_DIR / "js"
STATIC_CSS = WEB_STATIC_DIR / "css"


def _css_text() -> str:
    return "\n".join(path.read_text(encoding="utf-8") for path in sorted(STATIC_CSS.glob("*.css")))


def test_index_uses_single_es_module_entry_and_preserves_nonce_bootstrap() -> None:
    index = (WEB_STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert '<script type="module" src="/static/js/app.js"></script>' in index
    external = re.findall(r'<script\b[^>]*\bsrc="([^"]+)"', index)
    assert external == ["/static/js/app.js"]
    assert '<script nonce="__SCOUT_NONCE__">' in index
    assert "scout-theme" in index
    assert "interactive-widget=resizes-content" in index


def test_es_module_graph_has_explicit_exports_and_no_window_helper_coupling() -> None:
    app = (STATIC_JS / "app.js").read_text(encoding="utf-8")
    assert 'from "./shell.js"' in app
    assert 'from "./chat.js"' in app
    assert 'from "./core.js"' in app
    for path in sorted(STATIC_JS.glob("*.js")):
        text = path.read_text(encoding="utf-8")
        assert "export {" in text, path.name
        if path.name != "app.js":
            assert not re.search(r"window\.[A-Za-z_$][A-Za-z0-9_$]*\s*=", text), path.name
        assert "document.write(" not in text, path.name
    assert "window.scoutLegacyHooks" in app


def test_motion_polish_avoids_layout_and_filter_hover_jank() -> None:
    motion = (STATIC_CSS / "motion.css").read_text(encoding="utf-8")
    assert "translateY(-1px)" not in motion
    assert "translateX(1px)" not in motion
    assert "@media (prefers-reduced-motion: reduce)" in motion
    css = _css_text()
    assert "transition: all" not in css
    assert "transition:all" not in css
    assert "filter: drop-shadow" not in css
    assert "@keyframes" in motion
    tokens = (STATIC_CSS / "tokens.css").read_text(encoding="utf-8")
    for token in (
        "--motion-instant",
        "--motion-fast",
        "--motion-medium",
        "--motion-slow",
        "--ease-standard",
        "--ease-decelerate",
    ):
        assert token in tokens


def test_mobile_safe_area_touch_and_dvh_polish_markers() -> None:
    refine = (STATIC_CSS / "refine.css").read_text(encoding="utf-8")
    for marker in (
        "env(safe-area-inset-top)",
        "env(safe-area-inset-bottom)",
        "env(safe-area-inset-left)",
        "env(safe-area-inset-right)",
        "var(--app-height, 100vh)",
        "backdrop-filter: none !important",
        "-webkit-overflow-scrolling: touch",
        "overscroll-behavior: contain",
        "(pointer: coarse)",
        "font-size: 16px !important",
        ".sidebar-resizer,",
        ".workspace-resizer { display: none !important; }",
    ):
        assert marker in refine, marker
    minimal = (STATIC_CSS / "minimal.css").read_text(encoding="utf-8")
    assert ".avatar-menu-btn" in minimal
    avatar_rule = re.search(r"\.avatar-menu-btn\s*\{([^}]*)\}", minimal)
    assert avatar_rule is not None
    assert "border-radius: 50%" not in avatar_rule.group(1)
    assert "background: transparent" in avatar_rule.group(1)
    assert ".lc-node:hover rect:first-of-type" in minimal
    assert "filter: brightness" not in minimal
    identity = (STATIC_CSS / "identity.css").read_text(encoding="utf-8")
    assert ".lc-node .lc-card" in identity
    assert "transition: fill" in identity
    artifacts = (STATIC_CSS / "artifacts.css").read_text(encoding="utf-8")
    assert "overscroll-behavior-x: contain" in artifacts
    map_css = (STATIC_CSS / "map.css").read_text(encoding="utf-8")
    assert "overscroll-behavior-x: contain" in map_css
    features = (STATIC_CSS / "features.css").read_text(encoding="utf-8")
    assert "env(safe-area-inset-left)" in features
    assert "var(--app-height, 100vh)" in features


def test_js_render_and_touch_smoothness_markers() -> None:
    core = (STATIC_JS / "core.js").read_text(encoding="utf-8")
    assert "function isRenderUnchanged" in core
    assert "function resetRenderCache" in core
    chat = (STATIC_JS / "chat.js").read_text(encoding="utf-8")
    assert "state._chatRenderedNodes" in chat
    assert "thread.innerHTML" not in chat
    assert "previousNodes" in chat
    assert "requestAnimationFrame" in chat
    assert "visualViewport" in chat
    assert "closeSidebarDrawer" in chat
    assert 'workspace.hasAttribute("inert")' in chat
    resize = (STATIC_JS / "resize.js").read_text(encoding="utf-8")
    assert "initViewportHeight" in resize
    assert "--app-height" in resize
    assert 'event.pointerType !== "mouse"' in resize
    assert "visualViewport" in resize
    assert "closeSidebarDrawer" in resize
    diagram = (STATIC_JS / "diagram.js").read_text(encoding="utf-8")
    assert "moveFrame = requestAnimationFrame" in diagram
    assert "{ passive: true }" in diagram
    assert 'resetRenderCache("diagram")' in diagram
    map_js = (STATIC_JS / "map.js").read_text(encoding="utf-8")
    assert 'isRenderUnchanged("map"' in map_js
    assert "scheduleUpdate" in map_js
    assert "timelineFilterCleanup" in map_js
    evidence = (STATIC_JS / "evidence.js").read_text(encoding="utf-8")
    assert 'isRenderUnchanged("evidence-list"' in evidence
    assert 'isRenderUnchanged("evidence-compare"' in evidence
    watchlists = (STATIC_JS / "watchlists.js").read_text(encoding="utf-8")
    assert "watchlistListRenderSignature" in watchlists
    assert "watchlistDetailRenderSignature" in watchlists
    app = (STATIC_JS / "app.js").read_text(encoding="utf-8")
    assert "preferNewlineOnEnter" in app
    assert 'matchMedia("(pointer: coarse)")' in app
    assert 'event.key === "Enter" && !event.shiftKey && !event.isComposing' in app


def test_node_module_graph_and_js_unit_tests() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node executable is unavailable")
    module_check = subprocess.run(
        [node, str(ROOT / "scripts" / "check_js_modules.mjs")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert module_check.returncode == 0, module_check.stderr or module_check.stdout
    test_files = sorted((ROOT / "tests" / "js").glob("*.test.mjs"))
    assert test_files
    result = subprocess.run(
        [node, "--test", *[str(path) for path in test_files]],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout
