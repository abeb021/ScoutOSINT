from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from scout.domain.policy import AutonomyMode
from scout.providers.command import OpenCodeProvider
from scout.providers.demo import DemoProvider
from scout.providers.openai_compatible import OpenAICompatibleProvider
from scout.providers.profiles import (
    ProviderConfigStore,
    ProviderProfile,
    build_provider_for_profile,
    fetch_provider_models,
    list_opencode_cli_models,
    load_provider_profiles,
)
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.store.models import RunStatus


def test_default_and_custom_provider_profiles(tmp_path: Path) -> None:
    defaults = load_provider_profiles(tmp_path)
    assert {profile.id for profile in defaults} == {"default"}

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
    assert set(profiles) >= {"default", "deepseek", "claude"}
    assert "demo" not in profiles
    provider = build_provider_for_profile(profiles["deepseek"])
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider.model == "deepseek-chat"
    assert provider.base_url == "https://api.deepseek.com/v1"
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
    script = tmp_path / "finish.py"
    script.write_text(
        'print(\'{"action":"finish","summary":"selected profile"}\')\n',
        encoding="utf-8",
    )
    (data_dir / "providers.json").write_text(
        json.dumps(
            [
                {
                    "id": "local-finish",
                    "label": "Local finish command",
                    "kind": "opencode",
                    "model": "local-test",
                    "command": f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}",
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
        profile_ids = {p["id"] for p in config["provider_profiles"]}
        assert profile_ids == {"default", "local-finish"}
        case = service.create_case(
            title="Profile case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        selected_run = service.start_run(
            case.id,
            mode=AutonomyMode.RESTRICTED,
            provider_profile="local-finish",
            max_steps=6,
            background=False,
        )
        assert selected_run.status is RunStatus.COMPLETED
        assert selected_run.provider_profile == "local-finish"
        assert selected_run.provider_name == "opencode"
        assert selected_run.model_name == "local-test"

        overridden_run = service.start_run(
            case.id,
            mode=AutonomyMode.RESTRICTED,
            provider_profile="local-finish",
            model="local-reasoner",
            max_steps=6,
            background=False,
        )
        assert overridden_run.status is RunStatus.COMPLETED
        assert overridden_run.provider_profile == "local-finish"
        assert overridden_run.model_name == "local-reasoner"
        running_profile = {p["id"]: p for p in service.list_provider_profiles()["profiles"]}
        assert running_profile["local-finish"]["provider_label"] == "OpenCode"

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


def test_fetch_provider_models_extracts_remote_ids_and_names() -> None:
    captured: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["authorization"] = request.headers.get("authorization", "")
        return httpx.Response(
            200,
            json={
                "object": "list",
                "data": [
                    {"id": "deepseek-flash", "name": "DeepSeek-V4.1-Flash"},
                    {"id": "deepseek-v4-pro", "name": "DeepSeek-V4-Pro"},
                    {"id": "deepseek-flash", "name": "duplicate ignored"},
                ],
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = fetch_provider_models(
        profile_id="deepseek",
        provider_label="DeepSeek",
        kind="openai",
        base_url="https://api.deepseek.com/v1",
        api_key="secret-key",
        client=client,
    )
    client.close()
    assert captured["url"] == "https://api.deepseek.com/v1/models"
    assert captured["authorization"] == "Bearer secret-key"
    assert result["error"] is None
    assert result["provider_label"] == "DeepSeek"
    assert result["models"] == [
        {"id": "deepseek-flash", "name": "DeepSeek-V4.1-Flash"},
        {"id": "deepseek-v4-pro", "name": "DeepSeek-V4-Pro"},
    ]


def test_list_opencode_cli_models_and_legacy_command_upgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Completed:
        returncode = 0
        stdout = "opencode/deepseek-v4.1-flash-free\nopencode-go/deepseek-v4-pro\n"

    def fake_run(args: list[str], **kwargs: Any) -> Completed:
        assert args == ["opencode", "models"]
        assert kwargs["timeout"] == 8.0
        return Completed()

    monkeypatch.setattr("scout.providers.profiles.subprocess.run", fake_run)
    assert list_opencode_cli_models() == [
        {"id": "opencode/deepseek-v4.1-flash-free", "name": "opencode/deepseek-v4.1-flash-free"},
        {"id": "opencode-go/deepseek-v4-pro", "name": "opencode-go/deepseek-v4-pro"},
    ]
    legacy = ProviderProfile(
        id="legacy-oc",
        label="Legacy OpenCode",
        kind="opencode",
        model="opencode/deepseek-v4.1-flash-free",
        command="opencode run {prompt}",
    )
    provider = build_provider_for_profile(legacy)
    assert isinstance(provider, OpenCodeProvider)
    assert provider.name == "opencode"
    assert provider.command == [
        "opencode",
        "run",
        "--model",
        "{model}",
        "--format",
        "json",
        "{prompt}",
    ]


def test_opencode_go_model_listing_uses_go_models_endpoint() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(
            200,
            json={
                "object": "list",
                "data": [
                    {"id": "deepseek-v4.1-flash", "name": "DeepSeek V4.1 Flash 1214"},
                    {"id": "glm-5.3", "name": "GLM-5.3"},
                ],
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = fetch_provider_models(
        profile_id="opencode-go",
        provider_label="OpenCode Go",
        kind="openai",
        base_url="https://opencode.ai/inference/go/openai/v1",
        api_key="oc_sk_test",
        client=client,
    )
    client.close()
    assert seen == ["https://opencode.ai/inference/go/v1/models"]
    assert result["models"] == [
        {"id": "deepseek-v4.1-flash", "name": "DeepSeek V4.1 Flash 1214"},
        {"id": "glm-5.3", "name": "GLM-5.3"},
    ]
    profile = ProviderProfile(
        id="opencode-go",
        label="OpenCode Go",
        kind="openai",
        model="deepseek-v4.1-flash",
        base_url="https://opencode.ai/inference/go/openai/v1",
    )
    from scout.providers.profiles import provider_label_for_profile

    assert provider_label_for_profile(profile) == "OpenCode Go"
