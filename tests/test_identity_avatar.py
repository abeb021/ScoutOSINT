from __future__ import annotations

import io
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from scout.api.app import create_app
from scout.media import MediaResult
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutClient

HEADERS = {"X-Scout-Token": "test-token"}
CASE_PAYLOAD = {
    "title": "Avatar hash case",
    "question": "Who is in these profile photos?",
    "selector": "@avatar",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


def make_pattern_png(seed: int = 0, size: tuple[int, int] = (64, 64)) -> bytes:
    image = Image.new("L", size)
    pixels = image.load()
    assert pixels is not None
    for y in range(size[1]):
        for x in range(size[0]):
            pixels[x, y] = (x * 37 + y * 53 + seed * 11) % 256
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def make_solid_png() -> bytes:
    image = Image.new("L", (32, 32), 127)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


@contextmanager
def make_client(
    tmp_path: Path,
) -> Iterator[tuple[TestClient, ScoutService]]:
    service = ScoutService(
        data_dir=tmp_path / f"avatar-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client, service
    finally:
        client.close()
        service.close()


def _create_case(client: TestClient) -> str:
    response = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD)
    assert response.status_code == 200, response.text
    return cast(str, response.json()["id"])


def _add_entity(client: TestClient, case_id: str, **payload: Any) -> dict[str, Any]:
    response = client.post(f"/api/cases/{case_id}/entities", headers=HEADERS, json=payload)
    assert response.status_code == 200, response.text
    return cast(dict[str, Any], response.json()["node"])


def test_service_computes_and_persists_avatar_hash_with_audit(tmp_path: Path) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"avatar-service-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Avatar service",
            question="Who is this?",
            selector="@avatar",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        entity = service.add_entity(
            case.id,
            name="Avatar Subject",
            entity_type="profile",
            photo_url="https://example.test/avatar.png",
            attributes={"source": "fixture"},
        )
        entity_id = str(entity["node"]["id"])
        image_bytes = make_pattern_png()
        result = service.compute_entity_avatar_hash(
            case.id,
            entity_id,
            fetcher=image_bytes,
        )
        digest = str(result["avatar_dhash"])
        assert len(digest) == 16
        assert result["node"]["attributes"]["avatar_dhash"] == digest
        assert result["node"]["attributes"]["source"] == "fixture"
        assert "attributes" in result["updated_fields"]

        store = service.manager.get_store(case.id)
        events = store.list_events()
        updated_events = []
        for event in events:
            if event.type.value != "node_updated":
                continue
            payload = cast(dict[str, Any], event.payload)
            node_payload = cast(dict[str, Any], payload.get("node") or {})
            if node_payload.get("id") == entity_id:
                updated_events.append(payload)
        assert updated_events
        assert "attributes" in cast(list[str], updated_events[-1]["updated_fields"])

        fetched_urls: list[str] = []

        def fetcher(url: str) -> bytes:
            fetched_urls.append(url)
            return make_pattern_png(seed=2)

        second = service.compute_entity_avatar_hash(
            case.id,
            entity_id,
            fetcher=fetcher,
            operator="owner",
        )
        assert fetched_urls == ["https://example.test/avatar.png"]
        assert second["avatar_dhash"] != digest
        assert second["node"]["attributes"]["avatar_dhash"] == second["avatar_dhash"]
    finally:
        service.close()


def test_service_avatar_hash_rejects_missing_url_bad_images_and_degenerate(
    tmp_path: Path,
) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"avatar-errors-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Avatar errors",
            question="Who is this?",
            selector="@avatar",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        missing_url = service.add_entity(
            case.id,
            name="No Photo",
            entity_type="profile",
        )
        missing_id = str(missing_url["node"]["id"])
        with pytest.raises(ValueError, match="photo_url"):
            service.compute_entity_avatar_hash(case.id, missing_id)
        with pytest.raises(KeyError):
            service.compute_entity_avatar_hash(case.id, "ent_missing", fetcher=b"x")

        with_url = service.add_entity(
            case.id,
            name="Photo Subject",
            entity_type="profile",
            photo_url="https://example.test/avatar.png",
        )
        entity_id = str(with_url["node"]["id"])
        with pytest.raises(ValueError):
            service.compute_entity_avatar_hash(
                case.id,
                entity_id,
                fetcher=b"not an image",
            )
        with pytest.raises(ValueError):
            service.compute_entity_avatar_hash(
                case.id,
                entity_id,
                fetcher=make_solid_png(),
            )
        with pytest.raises(ValueError):
            service.compute_entity_avatar_hash(
                case.id,
                entity_id,
                fetcher=123,  # type: ignore[arg-type]
            )
    finally:
        service.close()


def test_avatar_hash_api_and_sdk_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    image_bytes = make_pattern_png(seed=3)
    with make_client(tmp_path) as (client, service):
        case_id = _create_case(client)
        entity = _add_entity(
            client,
            case_id,
            name="API Avatar",
            entity_type="profile",
            photo_url="https://example.test/api-avatar.png",
        )
        entity_id = str(entity["id"])

        def fake_fetch(url: str) -> MediaResult:
            return MediaResult(
                content=image_bytes,
                content_type="image/png",
                sha256="0" * 64,
                from_cache=False,
                url=url,
            )

        monkeypatch.setattr(service.media_proxy, "fetch", fake_fetch)
        unauthenticated = client.post(f"/api/cases/{case_id}/entities/{entity_id}/avatar-hash")
        assert unauthenticated.status_code == 401
        response = client.post(
            f"/api/cases/{case_id}/entities/{entity_id}/avatar-hash",
            headers=HEADERS,
        )
        assert response.status_code == 200, response.text
        payload = cast(dict[str, Any], response.json())
        digest = str(payload["avatar_dhash"])
        assert payload["node"]["attributes"]["avatar_dhash"] == digest
        assert len(digest) == 16
        assert payload["updated_fields"] == ["attributes"]

        sdk = ScoutClient(client=client, token="test-token")
        try:
            sdk_result = sdk.compute_entity_avatar_hash(case_id, entity_id)
            assert sdk_result["avatar_dhash"] == digest
            classified = sdk.classify_target("alice@example.test")
            assert classified["type"] == "email"
        finally:
            sdk.close()

        # Missing photo URL -> 400 with a clear message.
        no_url = _add_entity(client, case_id, name="No URL", entity_type="profile")
        bad = client.post(
            f"/api/cases/{case_id}/entities/{no_url['id']}/avatar-hash",
            headers=HEADERS,
        )
        assert bad.status_code == 400
        assert "photo_url" in bad.json()["detail"]

        # Non-image bytes -> 400.
        with_url = _add_entity(
            client,
            case_id,
            name="Broken Image",
            entity_type="profile",
            photo_url="https://example.test/broken.png",
        )
        monkeypatch.setattr(
            service.media_proxy,
            "fetch",
            lambda url: MediaResult(
                content=b"not-an-image",
                content_type="image/png",
                sha256="1" * 64,
                from_cache=False,
                url=url,
            ),
        )
        broken = client.post(
            f"/api/cases/{case_id}/entities/{with_url['id']}/avatar-hash",
            headers=HEADERS,
        )
        assert broken.status_code == 400
        assert (
            "decode" in broken.json()["detail"].lower()
            or "image" in str(broken.json()["detail"]).lower()
        )


def test_avatar_hash_signal_used_by_suggestions_without_network(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"avatar-suggest-{uuid4().hex}",
        provider=ScriptedProvider([]),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Avatar suggestions",
            question="Who matches?",
            selector="@avatar",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        digest = "00ff00ff00ff00ff"
        first = service.add_entity(
            case.id,
            name="Alpha Account",
            entity_type="profile",
            attributes={"avatar_dhash": digest},
        )
        second = service.add_entity(
            case.id,
            name="Beta Account",
            entity_type="profile",
            attributes={"avatar_dhash": "00ff00ff00ff00fe"},
        )

        def fail_fetch(url: str) -> MediaResult:
            raise AssertionError(f"suggestions must not fetch media: {url}")

        monkeypatch.setattr(service.media_proxy, "fetch", fail_fetch)
        payload = service.suggest_identity_candidates(case.id)
        assert payload["matcher"] == "heuristic"
        assert len(payload["candidates"]) == 1
        candidate = payload["candidates"][0]
        assert {candidate["source_id"], candidate["target_id"]} == {
            first["node"]["id"],
            second["node"]["id"],
        }
        assert any(signal["id"] == "avatar_phash_match" for signal in candidate["signals"])
        assert any("Hamming distance 1" in reason for reason in candidate["reasons"])
    finally:
        service.close()
