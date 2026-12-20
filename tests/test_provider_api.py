from __future__ import annotations

import json
import shlex
import stat
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutClient
from scout.team import Role

HEADERS = {"X-Scout-Token": "test-token"}

CASE_PAYLOAD = {
    "title": "Provider API case",
    "question": "Which profiles belong to @demo?",
    "selector": "@demo",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


def _command_profile(profile_id: str, script: Path) -> dict[str, Any]:
    return {
        "id": profile_id,
        "label": "Local command",
        "kind": "opencode",
        "model": "local-test",
        "command": f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}",
    }


@contextmanager
def make_client(tmp_path: Path) -> Iterator[tuple[TestClient, ScoutService]]:
    service = ScoutService(
        data_dir=tmp_path / f"api-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    app = create_app(service)
    client = TestClient(app)
    try:
        yield client, service
    finally:
        client.close()
        service.close()


def wait_for_run(
    client: TestClient,
    case_id: str,
    run_id: str,
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    deadline = time.time() + timeout
    last: dict[str, Any] = {}
    while time.time() < deadline:
        response = client.get(f"/api/cases/{case_id}/runs/{run_id}", headers=HEADERS)
        assert response.status_code == 200
        last = cast(dict[str, Any], response.json())
        if last["status"] in {
            "completed",
            "failed",
            "cancelled",
            "awaiting_approval",
            "paused",
        }:
            return last
        time.sleep(0.05)
    raise AssertionError(f"run did not reach a settled state: {last}")


def test_provider_api_crud_default_selection_and_secret_handling(tmp_path: Path) -> None:
    with make_client(tmp_path) as (client, service):
        listing = client.get("/api/providers", headers=HEADERS)
        assert listing.status_code == 200
        body = listing.json()
        profiles = {item["id"]: item for item in body["profiles"]}
        assert set(profiles) == {"default"}
        assert body["default_profile"] == "default"
        assert body["active_provider"]["name"] == "demo"
        assert profiles["default"]["available"] is True
        assert "api_key_set" in profiles["default"]
        assert body["active_provider"]["provider_label"] == "Local planner"

        profile_payload = {
            "id": "deepseek",
            "label": "DeepSeek",
            "kind": "openai",
            "base_url": "https://api.deepseek.com/v1",
            "model": "deepseek-chat",
        }
        saved = client.post(
            "/api/providers",
            headers=HEADERS,
            json={
                "profile": profile_payload,
                "api_key": "secret-value-123",
            },
        )
        assert saved.status_code == 200, saved.text
        saved_body = saved.json()
        saved_profiles = {item["id"]: item for item in saved_body["profiles"]}
        assert saved_profiles["deepseek"]["api_key_set"] is True
        assert saved_profiles["deepseek"]["available"] is True
        assert saved_profiles["deepseek"]["provider_label"] == "DeepSeek"
        assert "secret-value-123" not in saved.text

        data_dir = service.data_dir
        providers_text = (data_dir / "providers.json").read_text(encoding="utf-8")
        assert "secret-value-123" not in providers_text
        secrets_path = data_dir / "provider_secrets.json"
        assert secrets_path.exists()
        assert stat.S_IMODE(secrets_path.stat().st_mode) == 0o600
        assert (
            json.loads(secrets_path.read_text(encoding="utf-8"))["deepseek"] == "secret-value-123"
        )

        mismatch = client.put(
            "/api/providers/other-id",
            headers=HEADERS,
            json={"profile": profile_payload},
        )
        assert mismatch.status_code == 400

        updated_payload = {**profile_payload, "label": "DeepSeek updated", "model": "deepseek-v3"}
        updated = client.put(
            "/api/providers/deepseek",
            headers=HEADERS,
            json={"profile": updated_payload},
        )
        assert updated.status_code == 200
        updated_profiles = {item["id"]: item for item in updated.json()["profiles"]}
        assert updated_profiles["deepseek"]["label"] == "DeepSeek updated"
        assert updated_profiles["deepseek"]["api_key_set"] is True

        set_default = client.post("/api/providers/deepseek/default", headers=HEADERS)
        assert set_default.status_code == 200
        assert set_default.json()["default_profile"] == "deepseek"
        assert set_default.json()["active_provider"]["model"] == "deepseek-v3"
        config = client.get("/api/config", headers=HEADERS).json()
        assert config["default_provider_profile"] == "deepseek"
        assert config["provider"]["model"] == "deepseek-v3"
        assert config["provider"]["mode"] == "configured"
        config_profiles = {item["id"]: item for item in config["provider_profiles"]}
        assert config_profiles["deepseek"]["api_key_set"] is True
        assert "secret-value-123" not in json.dumps(config)

        script = tmp_path / "provider_ok.py"
        script.write_text('print("ok")\n', encoding="utf-8")
        inline_test = client.post(
            "/api/providers/test",
            headers=HEADERS,
            json={"profile": _command_profile("inline-command", script)},
        )
        assert inline_test.status_code == 200
        assert inline_test.json()["ok"] is True
        assert inline_test.json()["profile_id"] == "inline-command"
        assert inline_test.json()["provider"] == "opencode"

        rejected_demo = client.post(
            "/api/providers",
            headers=HEADERS,
            json={
                "profile": {
                    "id": "legacy-demo",
                    "label": "Legacy demo",
                    "kind": "demo",
                }
            },
        )
        assert rejected_demo.status_code == 422

        bad_test = client.post(
            "/api/providers/test",
            headers=HEADERS,
            json={
                "profile": {
                    "id": "broken",
                    "label": "Broken",
                    "kind": "openai",
                    "model": "gpt-test",
                },
                "api_key": "inline-secret-value",
            },
        )
        assert bad_test.status_code == 200
        assert bad_test.json()["ok"] is False
        assert bad_test.json()["error"]
        assert "inline-secret-value" not in bad_test.text

        custom_env = {
            "id": "my-env",
            "label": "My env provider",
            "kind": "env",
        }
        saved_env = client.post(
            "/api/providers",
            headers=HEADERS,
            json={"profile": custom_env, "set_default": True},
        )
        assert saved_env.status_code == 200
        assert saved_env.json()["default_profile"] == "my-env"
        assert saved_env.json()["active_provider"]["name"] == "demo"

        case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD)
        assert case.status_code == 200
        case_id = case.json()["id"]
        started = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={"mode": "unrestricted", "max_steps": 8},
        )
        assert started.status_code == 200
        run = wait_for_run(client, case_id, started.json()["id"])
        assert run["status"] == "completed"
        assert run["provider_profile"] == "my-env"
        assert run["provider_name"] == "demo"

        deleted_env = client.delete("/api/providers/my-env", headers=HEADERS)
        assert deleted_env.status_code == 200
        assert deleted_env.json()["default_profile"] == "default"

        removed_demo = client.delete("/api/providers/demo", headers=HEADERS)
        assert removed_demo.status_code == 404
        protected_default = client.delete("/api/providers/default", headers=HEADERS)
        assert protected_default.status_code == 400
        missing = client.delete("/api/providers/missing", headers=HEADERS)
        assert missing.status_code == 404

        diagnostics_text = service.diagnostics.path.read_text(encoding="utf-8")
        assert "provider_profile_saved" in diagnostics_text
        assert "provider_profile_tested" in diagnostics_text
        for secret in (
            "secret-value-123",
            "inline-secret-value",
        ):
            assert secret not in diagnostics_text
            assert secret not in providers_text


def test_provider_api_lists_models_from_remote_endpoint(tmp_path: Path, monkeypatch: Any) -> None:
    with make_client(tmp_path) as (client, _service):
        payload = {
            "profile": {
                "id": "deepseek",
                "label": "DeepSeek",
                "kind": "openai",
                "base_url": "https://api.deepseek.com/v1",
                "model": "deepseek-chat",
            },
            "api_key": "remote-models-secret",
        }
        saved = client.post("/api/providers", headers=HEADERS, json=payload)
        assert saved.status_code == 200, saved.text
        captured: dict[str, Any] = {}

        def fake_fetch(**kwargs: Any) -> dict[str, Any]:
            captured.update(kwargs)
            return {
                "profile_id": kwargs["profile_id"],
                "provider_label": kwargs["provider_label"],
                "models": [
                    {"id": "deepseek-flash", "name": "DeepSeek-V4.1-Flash"},
                    {"id": "deepseek-v4-pro", "name": "DeepSeek-V4-Pro"},
                ],
                "source": "remote",
                "error": None,
            }

        monkeypatch.setattr("scout.providers.profiles.fetch_provider_models", fake_fetch)
        models = client.get("/api/providers/deepseek/models", headers=HEADERS)
        assert models.status_code == 200, models.text
        body = models.json()
        assert body["provider_label"] == "DeepSeek"
        assert [item["id"] for item in body["models"]] == [
            "deepseek-flash",
            "deepseek-v4-pro",
        ]
        assert [item["name"] for item in body["models"]] == [
            "DeepSeek-V4.1-Flash",
            "DeepSeek-V4-Pro",
        ]
        assert captured["profile_id"] == "deepseek"
        assert captured["kind"] == "openai"
        assert captured["base_url"] == "https://api.deepseek.com/v1"
        assert captured["api_key"] == "remote-models-secret"
        assert "remote-models-secret" not in models.text

        missing = client.get("/api/providers/missing/models", headers=HEADERS)
        assert missing.status_code == 404
        unauth = client.get("/api/providers/deepseek/models")
        assert unauth.status_code == 401


def test_provider_api_run_uses_selected_profile_and_model_override(tmp_path: Path) -> None:
    with make_client(tmp_path) as (client, _service):
        script = tmp_path / "finish.py"
        script.write_text(
            'print(\'{"action":"finish","summary":"model override"}\')\n',
            encoding="utf-8",
        )
        profile = client.post(
            "/api/providers",
            headers=HEADERS,
            json={"profile": _command_profile("local-finish", script)},
        )
        assert profile.status_code == 200, profile.text
        created = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD)
        assert created.status_code == 200
        case_id = created.json()["id"]
        started = client.post(
            f"/api/cases/{case_id}/runs",
            headers=HEADERS,
            json={
                "mode": "unrestricted",
                "max_steps": 4,
                "provider_profile": "local-finish",
                "model": "local-reasoner",
            },
        )
        assert started.status_code == 200, started.text
        assert started.json()["provider_profile"] == "local-finish"
        assert started.json()["model_name"] == "local-reasoner"
        settled = wait_for_run(client, case_id, started.json()["id"])
        assert settled["status"] == "completed"
        assert settled["provider_name"] == "opencode"
        assert settled["model_name"] == "local-reasoner"
        config = client.get("/api/config", headers=HEADERS).json()
        config_profiles = {item["id"]: item for item in config["provider_profiles"]}
        assert config_profiles["local-finish"]["provider_label"] == "OpenCode"


def test_opencode_go_models_api_fetches_public_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with make_client(tmp_path) as (client, _service):
        captured: dict[str, Any] = {}

        def fake_fetch(**kwargs: Any) -> dict[str, Any]:
            captured.update(kwargs)
            return {
                "profile_id": "opencode-go",
                "provider_label": "OpenCode Go",
                "models": [
                    {"id": "deepseek-v4.1-flash", "name": "DeepSeek V4.1 Flash 1214"},
                    {"id": "glm-5.3", "name": "GLM-5.3"},
                ],
                "source": "remote",
                "error": None,
            }

        monkeypatch.setattr("scout.runtime.service.fetch_provider_models", fake_fetch)
        response = client.get("/api/opencode/go/models", headers=HEADERS)
        assert response.status_code == 200
        body = response.json()
        assert body["provider_label"] == "OpenCode Go"
        assert [item["id"] for item in body["models"]] == ["deepseek-v4.1-flash", "glm-5.3"]
        assert captured["base_url"] == "https://opencode.ai/inference/go/openai/v1"
        assert client.get("/api/opencode/go/models").status_code == 401

        monkeypatch.setattr(
            "scout.runtime.service.fetch_provider_models",
            lambda **kwargs: {
                "profile_id": "opencode-go",
                "provider_label": "OpenCode Go",
                "models": [],
                "source": "remote",
                "error": "HTTP 503",
            },
        )
        failed = client.get("/api/opencode/go/models", headers=HEADERS)
        assert failed.status_code == 200
        assert failed.json()["models"] == []
        assert failed.json()["error"] == "HTTP 503"


def test_provider_api_role_enforcement(tmp_path: Path) -> None:
    with make_client(tmp_path) as (client, service):
        member, viewer_token = service.team.add_member("Provider Viewer", Role.VIEWER)
        assert member["role"] == "viewer"
        viewer_headers = {"X-Scout-Token": viewer_token}

        listing = client.get("/api/providers", headers=viewer_headers)
        assert listing.status_code == 200

        payload = {
            "profile": {
                "id": "viewer-custom",
                "label": "Viewer custom",
                "kind": "env",
            }
        }
        assert (
            client.post("/api/providers", headers=viewer_headers, json=payload).status_code == 403
        )
        assert (
            client.put(
                "/api/providers/viewer-custom", headers=viewer_headers, json=payload
            ).status_code
            == 403
        )
        assert (
            client.delete("/api/providers/viewer-custom", headers=viewer_headers).status_code == 403
        )
        assert (
            client.post("/api/providers/default/default", headers=viewer_headers).status_code == 403
        )
        assert (
            client.post(
                "/api/providers/test",
                headers=viewer_headers,
                json={"profile_id": "default"},
            ).status_code
            == 403
        )


def test_sdk_provider_management_methods(tmp_path: Path) -> None:
    with make_client(tmp_path) as (test_client, _service):
        with ScoutClient(token="test-token", client=test_client) as client:
            initial = client.list_providers()
            assert {item["id"] for item in initial["profiles"]} == {"default"}

            saved = client.save_provider(
                {
                    "id": "sdk-openai",
                    "label": "SDK OpenAI",
                    "kind": "openai",
                    "base_url": "https://example.invalid/v1",
                    "model": "sdk-model",
                },
                api_key="sdk-secret-value",
                set_default=True,
            )
            assert saved["default_profile"] == "sdk-openai"
            sdk_profile = next(p for p in saved["profiles"] if p["id"] == "sdk-openai")
            assert sdk_profile["api_key_set"] is True
            assert "sdk-secret-value" not in json.dumps(saved)

            script = tmp_path / "sdk_provider_ok.py"
            script.write_text('print("ok")\n', encoding="utf-8")
            client.save_provider(_command_profile("sdk-local", script))
            tested = client.test_provider(profile_id="sdk-local")
            assert tested["ok"] is True
            assert tested["profile_id"] == "sdk-local"

            reset = client.set_default_provider("default")
            assert reset["default_profile"] == "default"

            deleted = client.delete_provider("sdk-openai")
            assert "sdk-openai" not in {item["id"] for item in deleted["profiles"]}
            client.delete_provider("sdk-local")
