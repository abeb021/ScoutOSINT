from __future__ import annotations

import json
import stat
from pathlib import Path
from uuid import uuid4

import pytest

from scout.domain.policy import AutonomyMode
from scout.providers import profiles as profiles_module
from scout.providers.demo import DemoProvider
from scout.providers.openai_compatible import OpenAICompatibleProvider
from scout.providers.profiles import (
    ProviderConfigStore,
    ProviderProfile,
    build_provider_for_profile,
    load_provider_profiles,
)
from scout.runtime.service import ScoutService
from scout.store.models import RunStatus

API_KEY_ENV_VARS = (
    "SCOUT_LLM_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
)


def _clear_api_key_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*API_KEY_ENV_VARS, "SCOUT_LLM_PROVIDER", "SCOUT_LLM_BASE_URL", "SCOUT_LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)


def _openai_profile(profile_id: str = "deepseek") -> ProviderProfile:
    return ProviderProfile(
        id=profile_id,
        label="DeepSeek chat",
        kind="openai",
        base_url="https://api.deepseek.com/v1",
        model="deepseek-chat",
    )


def test_config_store_upsert_secret_masking_and_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_api_key_env(monkeypatch)
    store = ProviderConfigStore(tmp_path)
    profile = _openai_profile()

    store.upsert_profile(profile, api_key="secret-value")

    providers_text = (tmp_path / "providers.json").read_text(encoding="utf-8")
    assert "secret-value" not in providers_text
    saved_profiles = json.loads(providers_text)
    assert saved_profiles["default_profile"] == "default"
    assert [item["id"] for item in saved_profiles["profiles"]] == ["deepseek"]

    secrets_path = tmp_path / "provider_secrets.json"
    assert secrets_path.exists()
    assert stat.S_IMODE(secrets_path.stat().st_mode) == 0o600
    assert json.loads(secrets_path.read_text(encoding="utf-8"))["deepseek"] == "secret-value"
    assert store.get_secret("deepseek") == "secret-value"

    public = {item["id"]: item for item in store.public_profiles()}
    assert set(public) == {"default", "deepseek"}
    assert public["deepseek"]["api_key_set"] is True
    assert public["deepseek"]["available"] is True
    assert "secret-value" not in json.dumps(public)
    assert public["default"]["available"] is True

    provider = store.build_provider("deepseek")
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider.api_key == "secret-value"
    assert provider.model == "deepseek-chat"

    # Updating the profile without passing a new key preserves the stored secret.
    updated = _openai_profile().model_copy(update={"label": "DeepSeek updated"})
    store.upsert_profile(updated, api_key=None)
    assert store.get_secret("deepseek") == "secret-value"
    assert store.get_profile("deepseek").label == "DeepSeek updated"

    store.clear_secret("deepseek")
    assert store.get_secret("deepseek") is None
    public_after_clear = {item["id"]: item for item in store.public_profiles()}
    assert public_after_clear["deepseek"]["api_key_set"] is False
    assert public_after_clear["deepseek"]["available"] is False


def test_build_provider_for_profile_uses_api_key_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PROFILE_TEST_KEY", "env-key")
    profile = _openai_profile().model_copy(update={"api_key_env": "PROFILE_TEST_KEY"})
    from_env = build_provider_for_profile(profile)
    assert isinstance(from_env, OpenAICompatibleProvider)
    assert from_env.api_key == "env-key"
    overridden = build_provider_for_profile(profile, api_key_override="override-key")
    assert isinstance(overridden, OpenAICompatibleProvider)
    assert overridden.api_key == "override-key"


def test_config_store_builtins_protected_and_default_switching(tmp_path: Path) -> None:
    store = ProviderConfigStore(tmp_path)
    protected = ProviderProfile(id="default", label="Changed", kind="env")
    with pytest.raises(ValueError):
        store.upsert_profile(protected)
    with pytest.raises(ValueError):
        store.delete_profile("default")
    with pytest.raises(KeyError):
        store.set_default_profile("demo")
    with pytest.raises(KeyError):
        store.get_profile("demo")

    with pytest.raises(KeyError):
        store.set_default_profile("missing")
    with pytest.raises(KeyError):
        store.get_profile("missing")

    custom = ProviderProfile(id="my-env", label="My env", kind="env")
    store.upsert_profile(custom, api_key="unused-secret", set_default=True)
    assert store.default_profile_id() == "my-env"
    assert store.get_secret("my-env") == "unused-secret"
    persisted = json.loads((tmp_path / "providers.json").read_text(encoding="utf-8"))
    assert persisted["default_profile"] == "my-env"

    assert store.set_default_profile("default") == "default"
    assert store.default_profile_id() == "default"

    store.set_default_profile("my-env")
    store.delete_profile("my-env")
    assert store.default_profile_id() == "default"
    assert store.get_secret("my-env") is None
    assert "my-env" not in {profile.id for profile in store.profiles()}
    with pytest.raises(KeyError):
        store.delete_profile("my-env")


def test_config_store_accepts_legacy_list_and_object_shape(tmp_path: Path) -> None:
    legacy = [
        {
            "id": "scripted",
            "label": "Scripted legacy",
            "kind": "env",
        },
        {
            "id": "default",
            "label": "Attempted builtin override",
            "kind": "openai",
            "base_url": "https://example.invalid/v1",
            "model": "x",
        },
    ]
    (tmp_path / "providers.json").write_text(json.dumps(legacy), encoding="utf-8")
    loaded = {profile.id: profile for profile in load_provider_profiles(tmp_path)}
    assert loaded["scripted"].label == "Scripted legacy"
    assert loaded["default"].kind == "env"
    store = ProviderConfigStore(tmp_path)
    assert store.default_profile_id() == "default"
    assert "scripted" in {profile.id for profile in store.profiles()}

    object_shape = {
        "default_profile": "scripted",
        "profiles": [
            {
                "id": "scripted",
                "label": "Scripted object",
                "kind": "env",
            }
        ],
    }
    (tmp_path / "providers.json").write_text(json.dumps(object_shape), encoding="utf-8")
    assert store.default_profile_id() == "scripted"
    assert store.get_profile("scripted").label == "Scripted object"

    (tmp_path / "providers.json").write_text(
        json.dumps({"default_profile": "unknown", "profiles": []}),
        encoding="utf-8",
    )
    assert store.default_profile_id() == "default"


def test_config_store_test_profile_default_error_and_secret_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_api_key_env(monkeypatch)
    store = ProviderConfigStore(tmp_path)

    default_result = store.test_profile("default")
    assert default_result["ok"] is True
    assert default_result["profile_id"] == "default"
    assert default_result["provider"] == "demo"
    assert default_result["error"] is None
    assert "response_preview" in default_result
    assert isinstance(default_result["latency_ms"], float)
    assert isinstance(default_result["capabilities"], dict)

    invalid = ProviderProfile(
        id="broken-openai",
        label="Broken",
        kind="openai",
        model="gpt-test",
    )
    bad_result = store.test_profile(profile=invalid, api_key="super-secret-value")
    assert bad_result["ok"] is False
    assert bad_result["profile_id"] == "broken-openai"
    assert bad_result["error"] is not None and "base_url" in bad_result["error"]
    assert "super-secret-value" not in json.dumps(bad_result)

    valid = _openai_profile("stored-secret")
    store.upsert_profile(valid, api_key="stored-secret-value")
    captured: dict[str, str | None] = {}

    def fake_build(
        profile: ProviderProfile,
        *,
        default_provider: object | None = None,
        api_key_override: str | None = None,
    ) -> DemoProvider:
        captured["profile_id"] = profile.id
        captured["api_key_override"] = api_key_override
        return DemoProvider()

    monkeypatch.setattr(profiles_module, "build_provider_for_profile", fake_build)
    stored_result = store.test_profile("stored-secret")
    assert stored_result["ok"] is True
    assert captured == {
        "profile_id": "stored-secret",
        "api_key_override": "stored-secret-value",
    }

    override_result = store.test_profile("stored-secret", api_key="fresh-key")
    assert override_result["ok"] is True
    assert captured["api_key_override"] == "fresh-key"
    assert "fresh-key" not in json.dumps(override_result)


def test_service_uses_saved_default_profile_for_runs(tmp_path: Path) -> None:
    data_dir = tmp_path / f"data-{uuid4().hex}"
    service = ScoutService(
        data_dir=data_dir,
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        service.save_provider_profile(
            ProviderProfile(id="my-env", label="My env", kind="env"),
            set_default=True,
        )
        listing = service.list_provider_profiles()
        assert listing["default_profile"] == "my-env"
        assert listing["active_provider"]["name"] == "demo"
        assert service.get_config()["default_provider_profile"] == "my-env"

        case = service.create_case(
            title="Default profile case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        run = service.start_run(
            case.id,
            mode=AutonomyMode.UNRESTRICTED,
            max_steps=8,
            background=False,
        )
        assert run.status is RunStatus.COMPLETED
        assert run.provider_profile == "my-env"
        assert run.provider_name == "demo"

        service.delete_provider_profile("my-env")
        deleted = service.list_provider_profiles()
        assert deleted["default_profile"] == "default"
        log_text = service.diagnostics.path.read_text(encoding="utf-8")
        assert "provider_profile_saved" in log_text
        assert "provider_profile_deleted" in log_text
    finally:
        service.close()
