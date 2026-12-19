from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

from scout.domain.policy import AutonomyMode
from scout.providers.demo import DemoProvider
from scout.providers.openai_compatible import OpenAICompatibleProvider
from scout.providers.profiles import (
    ProviderConfigStore,
    ProviderProfile,
    build_provider_for_profile,
    load_provider_profiles,
)
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.store.models import RunStatus


def test_default_and_custom_provider_profiles(tmp_path: Path) -> None:
    defaults = load_provider_profiles(tmp_path)
    assert {profile.id for profile in defaults} == {"default", "demo"}

    (tmp_path / "providers.json").write_text(
        json.dumps(
            {
                "profiles": [
                    {
                        "id": "deepseek",
                        "label": "DeepSeek chat",
                        "kind": "openai",
                        "base_url": "https://api.deepseek.com/v1",
                        "model": "deepseek-chat",
                        "api_key_env": "DEEPSEEK_API_KEY",
                        "input_cost_per_million": 0.2,
                    },
                    {
                        "id": "claude",
                        "label": "Claude",
                        "kind": "anthropic",
                        "model": "claude-test",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    profiles = {profile.id: profile for profile in load_provider_profiles(tmp_path)}
    assert set(profiles) >= {"default", "demo", "deepseek", "claude"}
    provider = build_provider_for_profile(profiles["deepseek"])
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider.model == "deepseek-chat"
    assert provider.base_url == "https://api.deepseek.com/v1"
    assert isinstance(build_provider_for_profile(profiles["demo"]), DemoProvider)
    assert isinstance(
        build_provider_for_profile(profiles["default"], default_provider=DemoProvider()),
        DemoProvider,
    )

    opencode_profile = ProviderProfile(
        id="oc",
        label="OpenCode",
        kind="opencode",
        model="oc-model",
        command="python3 -c 'print(1)' {prompt}",
    )
    opencode = build_provider_for_profile(opencode_profile)
    assert opencode.name == "opencode"


def test_service_run_uses_selected_provider_profile(tmp_path: Path) -> None:
    data_dir = tmp_path / f"data-{uuid4().hex}"
    data_dir.mkdir(parents=True)
    (data_dir / "providers.json").write_text(
        json.dumps(
            [
                {
                    "id": "scripted",
                    "label": "Scripted",
                    "kind": "env",
                }
            ]
        ),
        encoding="utf-8",
    )
    default_provider = ScriptedProvider([{"action": "finish", "summary": "default profile"}])
    service = ScoutService(
        data_dir=data_dir,
        provider=default_provider,
        token="test-token",
    )
    try:
        config = service.get_config()
        assert {p["id"] for p in config["provider_profiles"]} >= {
            "default",
            "demo",
            "scripted",
        }
        case = service.create_case(
            title="Profile case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        demo_run = service.start_run(
            case.id,
            mode=AutonomyMode.RESTRICTED,
            provider_profile="demo",
            max_steps=6,
            background=False,
        )
        assert demo_run.status is RunStatus.COMPLETED
        assert demo_run.provider_profile == "demo"
        assert demo_run.provider_name == "demo"

        default_run = service.start_run(
            case.id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=4,
            background=False,
        )
        assert default_run.provider_profile == "default"
        assert default_run.provider_name == "scripted"
    finally:
        service.close()


def test_provider_config_store_object_shape_and_key_override(tmp_path: Path) -> None:
    store = ProviderConfigStore(tmp_path)
    profile = ProviderProfile(
        id="deepseek",
        label="DeepSeek",
        kind="openai",
        base_url="https://api.deepseek.com/v1",
        model="deepseek-chat",
    )
    store.upsert_profile(profile, api_key="store-key", set_default=True)
    raw = json.loads((tmp_path / "providers.json").read_text(encoding="utf-8"))
    assert raw["default_profile"] == "deepseek"
    assert "store-key" not in json.dumps(raw)
    assert store.default_profile_id() == "deepseek"

    provider = store.build_provider("deepseek")
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider.api_key == "store-key"

    overridden = build_provider_for_profile(profile, api_key_override="override-key")
    assert isinstance(overridden, OpenAICompatibleProvider)
    assert overridden.api_key == "override-key"
    assert load_provider_profiles(tmp_path)[-1].id == "deepseek"
