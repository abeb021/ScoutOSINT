from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout.api.app import WEB_STATIC_DIR, create_app
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService


@contextmanager
def make_client(tmp_path: Path) -> Iterator[TestClient]:
    service = ScoutService(
        data_dir=tmp_path / f"ui-static-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client
    finally:
        client.close()
        service.close()


def _module_graph(client: TestClient, entry: str = "/static/js/app.js") -> dict[str, str]:
    """Fetch the ES module graph reachable from the single browser entrypoint."""
    seen: dict[str, str] = {}
    queue = [entry]
    while queue:
        path = queue.pop()
        if path in seen:
            continue
        response = client.get(path)
        assert response.status_code == 200, path
        body = response.text
        seen[path] = body
        for spec in re.findall(r'^import\s+\{[^}]*\}\s+from\s+"(\./[^"]+)";', body, re.M):
            queue.append(f"/static/js/{spec[2:]}")
    return seen


def test_ui_assets_are_served_from_modules_and_artifacts_start_hidden(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        index = client.get("/")
        assert index.status_code == 200
        text = index.text
        assert 'id="artifact-discovery"' in text
        assert 'id="artifacts-pane" class="artifacts-pane hidden"' in text
        assert 'class="session-workspace"' in text
        assert 'id="tab-diagram"' in text
        assert 'id="diagram-body"' in text
        assert 'id="diagram-add-entity-btn"' in text
        assert 'id="diagram-controls"' in text
        assert 'id="diagram-search-input"' in text
        assert 'id="diagram-type-filter"' in text
        assert 'id="diagram-status-filter"' in text
        assert 'id="diagram-fit-btn"' in text
        assert 'id="diagram-layout-btn"' in text
        assert 'id="diagram-force-btn"' in text
        assert 'id="diagram-zoom-label"' in text
        assert 'id="diagram-download-markdown-btn"' in text
        assert 'id="diagram-legend"' in text
        assert 'id="dossier-copy-ai-btn"' in text
        assert '<script type="module" src="/static/js/app.js"></script>' in text
        assert len(re.findall(r'<script[^>]+src="[^"]+"', text)) == 1
        graph = _module_graph(client)
        assert "/static/js/diagram.js" in graph
        assert 'from "./diagram.js"' in graph["/static/js/app.js"]
        assert 'id="sidebar-resizer"' in text
        assert 'id="workspace-resizer"' in text
        assert 'id="sidebar-toggle-btn"' in text
        assert 'id="reset-layout-btn"' in text
        assert 'id="topbar-menu"' in text
        assert 'id="i-stop"' in text
        assert 'id="delivery-menu"' in text
        assert 'data-delivery-mode="steer"' in text
        assert 'data-delivery-mode="queue"' in text
        assert 'id="new-run-mode"' in text
        assert 'id="new-run-model-select"' in text
        assert 'id="run-model-select"' in text
        assert 'role="separator"' in text
        assert "/static/js/providers.js" in graph
        assert "/static/js/markdown.js" in graph
        assert "/static/js/chat.js" in graph
        assert 'from "./markdown.js"' in graph["/static/js/chat.js"]
        assert 'from "./resize.js"' in graph["/static/js/app.js"]

        assets = sorted(set(re.findall(r'(?:src|href)="(/static/[^"]+)"', text)))
        assert any(asset.endswith("/styles.css") for asset in assets)
        assert any(asset.endswith("/js/app.js") for asset in assets)
        for asset in assets:
            response = client.get(asset)
            assert response.status_code == 200, asset

        assert client.get("/static/css/identity.css").status_code == 200
        identity_css = client.get("/static/css/identity.css").text
        assert "css/identity.css" in client.get("/static/styles.css").text
        for css_marker in (
            ".lc-status-ring",
            ".lc-focus-overlay",
            ".lc-hatch",
            ".lc-brackets",
            ".identity-inspector-hero",
            ".entity-card-actions",
            ".identity-avatar img[hidden]",
        ):
            assert css_marker in identity_css

        core_js = client.get("/static/js/core.js").text
        for marker in (
            "PROXIED_MEDIA_CACHE",
            "/api/media?url=",
            "loadProxiedMediaUrl",
            "URL.createObjectURL",
            "hydrateProxiedPhotos",
            "X-Scout-Token",
        ):
            assert marker in core_js
        diagram_js = client.get("/static/js/diagram.js").text
        for marker in (
            "DIAGRAM_ENTITY_TYPES",
            "DIAGRAM_MARK_FAMILIES",
            "diagramMarkShape",
            "diagramForceLayout",
            "diagramAutoLayout",
            "updateDiagramFocusOverlay",
            "diagramEvidenceItemMarkup",
            "diagramStatusSwatchSvg",
            "photo_url",
            "renderDiagramInspector",
            "applyDiagramFilters",
            "applyDiagramZoom",
            "bindIdentityPhotoFallbacks",
            "hydrateProxiedPhotos",
            "data-photo-url",
            "openEditEntityModal",
            "openDeleteEntityModal",
            "openMergeEntityModal",
            "data-inspector-edit-entity",
            "data-inspector-merge-entity",
            "data-inspector-delete-entity",
            "diagram-download-markdown-btn",
            "diagram-force-btn",
            "diagram-retry-btn",
            "state.diagramError",
        ):
            assert marker in diagram_js
        map_js = client.get("/static/js/map.js").text
        for marker in (
            "openMapEntityModal",
            "mapEntityPairs",
            "mapEntityPhoto",
            "g-node-entity",
            "MAP_MARK_FAMILIES",
            "mapShapeSvg",
            "mapShapeGeometryMarkup",
            "mapEntityBodyMarkup",
            "mapEntityRingMarkup",
            "data-mark-shape",
            "data-mark-family",
            "data-photo-url",
            "data-map-edit-entity",
            "data-map-merge-entity",
            "data-map-delete-entity",
        ):
            assert marker in map_js
        dossier_js = client.get("/static/js/dossier.js").text
        for marker in (
            "dossierIdentityFieldRows",
            "dossierPhotoUrl",
            "dossierIdentityStatusPills",
            "relationshipsBody",
            "data-photo-url",
            "hydrateProxiedPhotos",
            "data-dossier-edit-entity",
            "data-dossier-merge-entity",
            "data-dossier-delete-entity",
        ):
            assert marker in dossier_js

        # Product-facing UI must not advertise demo/fixture/synthetic content.
        css_text = [client.get(asset).text for asset in assets if asset.endswith(".css")]
        static_text = "\n".join([text, *graph.values(), *css_text])
        lowered = static_text.lower()
        for forbidden in ("@demo", "synthetic", "fixture", "demo"):
            assert forbidden not in lowered, forbidden


def test_ui_provider_modal_is_preset_first_with_collapsed_advanced(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        providers_js = client.get("/static/js/providers.js").text
        assert "PROVIDER_PRESETS" in providers_js
        assert 'id="provider-model"' in providers_js
        assert 'id="provider-api-key"' in providers_js
        assert '<details class="provider-advanced">' in providers_js
        assert "renderComposerModelSelectors" in providers_js
        assert "providerLabelForRun" in providers_js
        assert "loadProviderModels" in providers_js
        assert "isCurrentModalRequest" in providers_js
        assert "modalRequestToken" in providers_js
        assert "providerRequestGuard" in providers_js
        assert "/models`" in providers_js
        assert "provider-current-strip" in providers_js
        assert "provider-preset-pills" in providers_js
        assert "provider-simple-list" in providers_js
        assert "visiblePresets" in providers_js
        assert "loadOpenCodeCatalog" in providers_js
        assert "/api/opencode/go/models" in providers_js
        assert 'name: "OpenCode Go"' in providers_js
        assert "https://opencode.ai/inference/go/openai/v1" in providers_js
        assert "opencode run --model {model} --format json {prompt}" in providers_js
        chat_js = client.get("/static/js/chat.js").text
        assert "selectedRunModelOptions" in chat_js
        assert "provider_profile" in chat_js
        assert "chat-msg-meta" in chat_js
        assert "stopActiveRun" in chat_js
        assert "Stop agent" in chat_js
        assert "queueChatMessage" in chat_js
        assert "steerActiveRunFromComposer" in chat_js
        assert "processQueuedMessages" in chat_js
        assert "chatQueuedBubble" in chat_js
        assert "initComposerDeliveryMenu" in chat_js
        assert 'state.messageDeliveryMode === "queue" ? "queue" : "steer"' in chat_js
        app_js = client.get("/static/js/app.js").text
        assert "handleComposerSend" in app_js
        assert "initComposerDeliveryMenu" in app_js


def test_spa_deep_links_theme_routing_and_feature_markers(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        for deep_link in (
            "/cases/case_example",
            "/cases/case_example/artifacts/dossier",
            "/cases/case_example/artifacts/map",
            "/cases/case_example/evidence/ev_example",
            "/cases/case_example/runs/run_example",
            "/search?q=alice",
            "/watchlists",
            "/watchlists/watch_example",
        ):
            response = client.get(deep_link)
            assert response.status_code == 200, deep_link
            assert response.headers["content-type"].startswith("text/html"), deep_link
            assert 'name="scout-token" content="test-token"' in response.text
            assert "<title>Scout</title>" in response.text
            assert 'id="artifacts-pane" class="artifacts-pane hidden"' in response.text

        missing_api = client.get("/api/definitely-not-a-route")
        assert missing_api.status_code == 404
        assert missing_api.headers["content-type"].startswith("application/json")
        assert missing_api.json()["detail"] == "Not Found"

        missing_static = client.get("/static/does-not-exist.js")
        assert missing_static.status_code == 404
        assert "<title>Scout</title>" not in missing_static.text

        file_like = client.get("/favicon.ico")
        assert file_like.status_code == 404
        assert "<title>Scout</title>" not in file_like.text

        index = client.get("/").text
        for marker in (
            'data-theme="dark"',
            'id="theme-toggle-btn"',
            'id="theme-toggle-label"',
            'id="global-search-btn"',
            'id="global-search-menu-btn"',
            'id="search-overlay"',
            'id="global-search-input"',
            'id="global-search-results"',
            'id="global-search-scope"',
            'id="evidence-compare-bar"',
            'id="evidence-compare-panel"',
            'id="bulk-review-bar"',
            'id="bulk-approve-approvals"',
            'id="bulk-deny-approvals"',
            'id="bulk-confirm-findings"',
            'id="bulk-reject-findings"',
            'id="branch-merge-panel"',
            'id="shortcuts-btn"',
            'id="watchlists-nav-btn"',
            'id="open-watchlists-btn"',
            'id="watchlists-view"',
            'id="watchlists-title"',
            'id="new-watchlist-btn"',
            'id="refresh-watchlists-btn"',
            'id="watchlists-status"',
            'id="watchlist-list"',
            'id="watchlist-detail"',
            'id="watchlist-count"',
        ):
            assert marker in index, marker
        graph = _module_graph(client)
        for module_path in (
            "/static/js/theme.js",
            "/static/js/stream.js",
            "/static/js/search.js",
            "/static/js/watchlists.js",
            "/static/js/shortcuts.js",
        ):
            assert module_path in graph, module_path
        assert 'from "./watchlists.js"' in graph["/static/js/app.js"]

        styles = client.get("/static/styles.css").text
        assert "css/theme.css" in styles
        assert "css/features.css" in styles
        assert "css/watchlists.css" in styles
        theme_css = client.get("/static/css/theme.css").text
        assert ':root[data-theme="light"]' in theme_css
        assert "--bg:" in theme_css and "--accent:" in theme_css
        assert ".lc-node:hover .lc-card" in theme_css
        features_css = client.get("/static/css/features.css").text
        assert ".search-overlay" in features_css
        assert ".evidence-compare-grid" in features_css
        assert ".bulk-review-bar" in features_css
        assert ".branch-diff-columns" in features_css
        assert ".timeline-filter-bar" in features_css
        watchlists_css = client.get("/static/css/watchlists.css").text
        for css_marker in (
            ".watchlists-view",
            ".watchlists-layout",
            ".watchlist-card",
            ".watchlist-detail",
            ".watchlist-change-card",
            ".watchlist-run-item",
            ".watchlist-toggle",
            "@media (prefers-reduced-motion: reduce)",
        ):
            assert css_marker in watchlists_css, css_marker

        core_js = client.get("/static/js/core.js").text
        for marker in (
            "parseAppRoute",
            "routeUrlForState",
            "syncRoute",
            "ROUTE_SEGMENT_PATTERN",
            "watchlistsOpen",
            "watchlistRouteId",
            "/watchlists/",
            "themeColor",
            "error.status",
        ):
            assert marker in core_js, marker
        theme_js = client.get("/static/js/theme.js").text
        assert 'THEME_STORAGE_KEY = "scout-theme"' in theme_js
        assert "applyTheme" in theme_js and "toggleTheme" in theme_js
        stream_js = client.get("/static/js/stream.js").text
        for marker in (
            "/events/stream?after_seq=",
            "text/event-stream",
            "X-Scout-Token",
            "getReader",
            "AbortController",
            "stopLiveUpdates",
            "ensureLiveStream",
            "startPollTimer",
            "heartbeat",
            "run_id=",
            "activeStreamRunId",
            "run_completed",
            "run_cancelled",
            "sawTerminal",
        ):
            assert marker in stream_js, marker
        search_js = client.get("/static/js/search.js").text
        for marker in (
            "/api/search?",
            "openSearchOverlay",
            "closeSearchOverlay",
            "navigateToSearchResult",
            "localSearchFallback",
            "runGlobalSearch",
            "[404, 405, 501]",
            "state.watchlistsOpen",
            'refText === "evidence"',
        ):
            assert marker in search_js, marker
        runs_js = client.get("/static/js/runs.js").text
        for marker in (
            "openBranchMergePanel",
            "mergeBranchSelection",
            "submitBranchMerge",
            "conflict_policy",
            "node_ids",
            "edge_ids",
            "conflict_count",
            "/diff/",
            "mergeConflicts",
            "error.data.conflicts",
        ):
            assert marker in runs_js, marker
        watchlists_js = client.get("/static/js/watchlists.js").text
        for marker in (
            "/api/watchlists",
            "/changes`",
            "/runs`",
            "/run`",
            "openWatchlistsView",
            "leaveWatchlistsView",
            "selectWatchlist",
            "renderWatchlistList",
            "renderWatchlistDetail",
            "openWatchlistForm",
            "runWatchlistNow",
            "toggleWatchlist",
            "deleteWatchlist",
            "scheduleWatchlistPoll",
            "clearWatchlistPoll",
            "window.confirm",
            "last_case_id",
            "added_evidence",
            "changed_findings",
            "removed_entities",
            "awaiting_approval",
            "watchlist-enabled",
            "watchlist-provider-profile",
            "watchlist-interval-seconds",
            "watchlist-max-steps",
            "watchlist-scope",
            "watchlist-authorization",
            "data-watchlist-run",
            "data-watchlist-edit",
            "data-watchlist-delete",
            "data-watchlist-open-case",
            "watchlists-nav-btn",
            "open-watchlists-btn",
            'role="alert"',
        ):
            assert marker in watchlists_js, marker
        shell_js = client.get("/static/js/shell.js").text
        for marker in (
            'parsed.kind === "watchlists"',
            "openWatchlistsView",
            "leaveWatchlistsView",
            "state.watchlistsOpen",
        ):
            assert marker in shell_js, marker
        app_js = client.get("/static/js/app.js").text
        assert 'bootRoute.kind === "watchlists"' in app_js
        assert "initWatchlists" in app_js
        evidence_js = client.get("/static/js/evidence.js").text
        for marker in (
            "evidenceCompareIds",
            "loadEvidenceComparison",
            "renderEvidenceCompare",
            "raw_text",
            "is-different",
        ):
            assert marker in evidence_js, marker
        review_js = client.get("/static/js/review.js").text
        for marker in (
            "bulkResolveApprovals",
            "bulkDecideFindings",
            "reviewSelectedApprovals",
            "reviewSelectedFindings",
            "window.confirm",
        ):
            assert marker in review_js, marker
        map_js = client.get("/static/js/map.js").text
        for marker in (
            "timeline-search",
            "timeline-type-filter",
            "timeline-date-from",
            "timeline-date-to",
            "filterTimelineEntries",
            "themeColor",
        ):
            assert marker in map_js, marker
        diagram_js = client.get("/static/js/diagram.js").text
        assert "themeColor" in diagram_js
        app_js = client.get("/static/js/app.js").text
        assert "popstate" in app_js
        assert "applyAppRoute" in app_js
        assert "parseAppRoute" in app_js
        assert "data-new-suggestion" not in app_js

        chat_css = client.get("/static/css/chat.css").text
        assert ".chat-approval-note input" in chat_css
        assert ".chat-approval-actions input" not in chat_css
        refine_css = client.get("/static/css/refine.css").text
        assert ".chat-approval-actions input:focus-visible" not in refine_css
        assert ".chat-approval-note input:focus-visible" in refine_css
        minimal_css = client.get("/static/css/minimal.css").text
        assert ".chat-approval-actions input" not in minimal_css
        identity_css = client.get("/static/css/identity.css").text
        assert ".lc-pulse-ring" not in identity_css
        modals_js = client.get("/static/js/modals.js").text
        for marker in (
            "renderConfigLoadError",
            "config-retry-load-btn",
            "Could not load local configuration",
        ):
            assert marker in modals_js, marker
        benchmark_js = client.get("/static/js/benchmark.js").text
        for marker in (
            "Could not load benchmark",
            "Could not run benchmark",
            "Could not run live benchmark",
            "Stale result",
        ):
            assert marker in benchmark_js, marker
        actions_js = client.get("/static/js/actions.js").text
        assert "_reportRequestSeq" in actions_js
        for module_path, marker in (
            ("/static/js/map.js", "statusMarkup"),
            ("/static/js/dossier.js", "statusMarkup"),
            ("/static/js/report.js", "statusMarkup"),
            ("/static/js/watchlists.js", "statusMarkup"),
        ):
            body = client.get(module_path).text
            assert marker in body, module_path

        # Scan every served static asset (including imported CSS) for forbidden
        # product-facing demo/fixture/synthetic wording.
        css_queue = [asset for asset in re.findall(r'"(css/[^"]+)"', styles)]
        css_texts: list[str] = [styles]
        while css_queue:
            css_path = css_queue.pop()
            if not css_path.startswith("css/"):
                continue
            css_body = client.get(f"/static/{css_path}").text
            css_texts.append(css_body)
            css_queue.extend(re.findall(r'url\("(css/[^"]+)"\)', css_body))
        js_texts = list(graph.values())
        static_text = "\n".join([index, *css_texts, *js_texts]).lower()
        for forbidden in ("@demo", "synthetic", "fixture", "demo"):
            assert forbidden not in static_text, forbidden


def test_static_js_files_pass_node_syntax_check() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node executable is unavailable")
    js_dir = WEB_STATIC_DIR / "js"
    files = sorted(js_dir.glob("*.js"))
    assert files
    for path in files:
        result = subprocess.run(
            [node, "--check", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, f"{path.name}: {result.stderr}"


def test_final_ui_ux_polish_markers_states_and_a11y(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        index = client.get("/").text
        for marker in (
            'aria-haspopup="menu" aria-expanded="false" aria-controls="topbar-menu-pop"',
            'id="map-views" role="group" aria-label="Research map view"',
            'data-map-view="board" aria-pressed="true"',
            'data-map-view="timeline" aria-pressed="false"',
            'id="branch-merge-panel" class="branch-panel hidden" role="region"',
            'class="menu-sep" role="separator"',
            '<script nonce="',
        ):
            assert marker in index, marker
        raw_index = (WEB_STATIC_DIR / "index.html").read_text(encoding="utf-8")
        assert 'nonce="__SCOUT_NONCE__"' in raw_index

        styles = client.get("/static/styles.css").text
        imported = set(re.findall(r'url\("(css/[^"]+)"\)', styles))
        served_css = {f"css/{path.name}" for path in (WEB_STATIC_DIR / "css").glob("*.css")}
        assert served_css == imported, served_css ^ imported
        for css_path in sorted(imported):
            response = client.get(f"/static/{css_path}")
            assert response.status_code == 200, css_path

        tokens_css = client.get("/static/css/tokens.css").text
        assert "--shadow-hover:" in tokens_css
        assert "--diagram-shadow:" in tokens_css
        theme_css = client.get("/static/css/theme.css").text
        assert "--accent: #a84806;" in theme_css
        assert "--border-strong: #768090;" in theme_css
        assert "--faint: #5c6675;" in theme_css
        assert ':root[data-theme="light"] .workspace' in theme_css

        features_css = client.get("/static/css/features.css").text
        for marker in (
            ".search-highlight",
            ".diff-flag",
            ".timeline-filter-status",
            '.bulk-review-bar[aria-busy="true"]',
            ".branch-diff-item:focus-within",
        ):
            assert marker in features_css, marker
        identity_css = client.get("/static/css/identity.css").text
        for marker in (
            "var(--diagram-card-hover",
            ".lc-edge:focus-visible .lc-edge-path",
            ".graph-svg .g-node-entity:focus-visible",
            ".diagram-relationship-card:focus-visible",
        ):
            assert marker in identity_css, marker
        map_css = client.get("/static/css/map.css").text
        for marker in (
            ".node-card:focus-visible",
            ".graph-svg .g-node:focus-visible",
            ".map-evidence-table",
        ):
            assert marker in map_css, marker
        watchlists_css = client.get("/static/css/watchlists.css").text
        for marker in (
            "overflow-y: auto",
            "@media (pointer: coarse)",
            ".watchlist-card-select { min-height: 44px; }",
        ):
            assert marker in watchlists_css, marker
        minimal_css = client.get("/static/css/minimal.css").text
        for marker in (".menu-sep", '.menu-item[aria-current="page"]'):
            assert marker in minimal_css, marker
        assert ".btn-sidebar.is-active" in client.get("/static/css/shell.css").text
        refine_css = client.get("/static/css/refine.css").text
        assert ".search-input-wrap:focus-within" in refine_css
        assert ".icon-btn { width: 44px; height: 44px; }" in refine_css

        core_js = client.get("/static/js/core.js").text
        for marker in ("function dropFailedPhoto", 'closest(".identity-inspector-hero")'):
            assert marker in core_js, marker
        search_js = client.get("/static/js/search.js").text
        for marker in (
            "function highlightSearchText",
            "function focusSearchResult",
            "search-clear-query-btn",
            'setAttribute("aria-busy"',
            'event.key === "ArrowDown"',
        ):
            assert marker in search_js, marker
        watchlists_js = client.get("/static/js/watchlists.js").text
        for marker in (
            "function updateWatchlistsNavState",
            "function updateWatchlistsTopbarTitle",
            "watchlists-retry-btn",
            'setAttribute("aria-invalid", "true")',
            'setAttribute("aria-busy"',
            "Watchlist not found:",
        ):
            assert marker in watchlists_js, marker
        evidence_js = client.get("/static/js/evidence.js").text
        for marker in (
            "retry-evidence-detail-btn",
            "evidence-compare-retry-btn",
            "diff-flag",
            'aria-pressed="${item.id === state.selectedEvidenceId',
            "Loading evidence ${esc(evidenceId)}",
        ):
            assert marker in evidence_js, marker
        review_js = client.get("/static/js/review.js").text
        assert "Applying bulk decisions" in review_js
        assert 'setAttribute("aria-busy"' in review_js
        runs_js = client.get("/static/js/runs.js").text
        for marker in (
            "function restoreBranchFocusToken",
            "function closeBranchMergePanel",
            "Select at least one change to merge",
        ):
            assert marker in runs_js, marker
        map_js = client.get("/static/js/map.js").text
        for marker in (
            "function bindMapNodeActivation",
            "timeline-filter-status",
            'setAttribute("aria-pressed"',
            "map-evidence-table",
            'role="group" aria-label="Research map identity graph',
        ):
            assert marker in map_js, marker
        diagram_js = client.get("/static/js/diagram.js").text
        for marker in (
            "function setDiagramFormError",
            "function bindDiagramFormErrorReset",
            'setAttribute("aria-invalid", "true")',
            "zoomIn.disabled",
            'role="group" aria-label="Interactive identity link chart',
            "Escape to clear selection",
        ):
            assert marker in diagram_js, marker
        app_js = client.get("/static/js/app.js").text
        for marker in ("syncMenuExpanded", "closedRunId", 'event.key === "Tab"'):
            assert marker in app_js, marker
        assert "#watchlists-nav-btn" in client.get("/static/js/resize.js").text
        assert "Loading session" in client.get("/static/js/shell.js").text
        assert "Move through menus" in client.get("/static/js/shortcuts.js").text


def test_final_role_aware_ui_and_cleanup_markers(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        index = client.get("/").text
        assert 'id="role-readonly-notice"' in index
        for dead in (
            "ai-fallback-banner",
            "open-providers-banner-btn",
            "provider-badge",
            "actor-badge",
        ):
            assert dead not in index, dead
        chat_pane = index.split('id="chat-pane"', 1)[1].split("</section>", 1)[0]
        assert 'class="sr-only" aria-hidden="true"' not in chat_pane
        assert 'id="case-title"' in chat_pane
        assert 'id="case-meta"' in chat_pane

        core_js = client.get("/static/js/core.js").text
        for marker in (
            "function actorRole",
            "function isAdmin",
            "function isAnalyst",
            "function canWrite",
            "function readOnlyMessage",
            "function readApiError",
        ):
            assert marker in core_js, marker
        shell_js = client.get("/static/js/shell.js").text
        assert "include_checkpoint=false" in shell_js
        assert "status ${esc(humanizeStatusLabel(c.status))}" in shell_js
        team_js = client.get("/static/js/team.js").text
        assert "Admin role required to manage team members." in team_js
        assert 'api("/api/team")' in team_js
        modals_js = client.get("/static/js/modals.js").text
        for marker in (
            "No sandbox (host)",
            "Bubblewrap sandbox (recommended)",
            "Docker container",
            "Admin role required to view local settings and diagnostics.",
            "Admin role required to view MCP configuration and tools.",
        ):
            assert marker in modals_js, marker
        app_js = client.get("/static/js/app.js").text
        assert "await loadMe();" in app_js
        assert "if (isAdmin()) await loadConfig();" in app_js
        assert app_js.index("await loadMe();") < app_js.index("if (isAdmin()) await loadConfig();")
        search_js = client.get("/static/js/search.js").text
        assert "showing saved results" in search_js
        assert "server search unavailable" not in search_js
        assert "searchNavigationFocusTarget" in search_js
        benchmark_js = client.get("/static/js/benchmark.js").text
        assert "/api/benchmarks/live/latest" in benchmark_js
        assert "selectBenchmarkResult" in benchmark_js
        watchlists_js = client.get("/static/js/watchlists.js").text
        assert "watchlistSkipMessage" in watchlists_js
        assert "watchlistChangeValue" in watchlists_js
        diagram_js = client.get("/static/js/diagram.js").text
        assert "diagramIdentityStatusMarkup" in diagram_js
        map_js = client.get("/static/js/map.js").text
        assert "defaultOpen" in map_js
