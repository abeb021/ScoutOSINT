from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from scout.api.app import create_app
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
        assert "/static/js/diagram.js" in text
        assert text.index("/static/js/diagram.js") < text.index("/static/js/app.js")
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
        assert "/static/js/providers.js" in text
        assert "/static/js/markdown.js" in text
        assert "/static/js/chat.js" in text
        assert text.index("/static/js/markdown.js") < text.index("/static/js/chat.js")
        assert text.index("/static/js/resize.js") < text.index("/static/js/app.js")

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
            ".lc-pulse-ring",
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
        static_text = "\n".join(client.get(asset).text for asset in assets) + text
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
