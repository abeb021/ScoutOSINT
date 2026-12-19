"""Named LLM provider profiles selectable per run and via local config."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Literal

from pydantic import Field

from ..domain.base import NonEmptyStr, ScoutModel
from .anthropic import AnthropicProvider
from .base import LLMProvider
from .command import OpenCodeProvider
from .demo import DemoProvider
from .factory import provider_from_env
from .openai_compatible import OpenAICompatibleProvider


class ProviderProfile(ScoutModel):
    id: NonEmptyStr
    label: NonEmptyStr
    kind: Literal["env", "demo", "openai", "anthropic", "opencode"]
    model: str | None = None
    base_url: str | None = None
    api_key_env: str | None = None
    command: str | None = None
    timeout: float | None = Field(default=None, gt=0)
    json_mode: bool = True
    input_cost_per_million: float = Field(default=0.0, ge=0.0)
    output_cost_per_million: float = Field(default=0.0, ge=0.0)


def _default_profiles() -> list[ProviderProfile]:
    return [
        ProviderProfile(
            id="default",
            label="Default configured provider (environment)",
            kind="env",
        ),
        ProviderProfile(
            id="demo",
            label="Offline DemoProvider (fixture planner)",
            kind="demo",
            model="scout-demo-planner-v1",
        ),
    ]


def load_provider_profiles(data_dir: Path | None = None) -> list[ProviderProfile]:
    profiles = _default_profiles()
    if data_dir is None:
        return profiles
    path = Path(data_dir).expanduser() / "providers.json"
    if not path.exists():
        return profiles
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw.get("profiles", []) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise ValueError("providers.json must contain a list or a 'profiles' list")
    custom = [ProviderProfile.model_validate(item) for item in items]
    merged: dict[str, ProviderProfile] = {profile.id: profile for profile in profiles}
    for profile in custom:
        merged[profile.id] = profile
    return list(merged.values())


def _env_api_key(api_key_env: str | None) -> str:
    if api_key_env:
        return os.environ.get(api_key_env, "").strip()
    return (
        os.environ.get("SCOUT_LLM_API_KEY", "").strip()
        or os.environ.get("DEEPSEEK_API_KEY", "").strip()
        or os.environ.get("OPENAI_API_KEY", "").strip()
        or os.environ.get("ANTHROPIC_API_KEY", "").strip()
    )


def build_provider_for_profile(
    profile: ProviderProfile,
    *,
    default_provider: LLMProvider | None = None,
) -> LLMProvider:
    if profile.kind == "env":
        return default_provider if default_provider is not None else provider_from_env()
    if profile.kind == "demo":
        return DemoProvider()
    if profile.kind == "openai":
        if not profile.base_url or not profile.model:
            raise ValueError(f"provider profile '{profile.id}' requires base_url and model")
        return OpenAICompatibleProvider(
            base_url=profile.base_url,
            model=profile.model,
            api_key=_env_api_key(profile.api_key_env),
            timeout=profile.timeout or float(os.environ.get("SCOUT_LLM_TIMEOUT", "60")),
            input_cost_per_million=profile.input_cost_per_million,
            output_cost_per_million=profile.output_cost_per_million,
            json_mode=profile.json_mode,
        )
    if profile.kind == "anthropic":
        if not profile.model:
            raise ValueError(f"provider profile '{profile.id}' requires model")
        return AnthropicProvider(
            model=profile.model,
            api_key=_env_api_key(profile.api_key_env),
            base_url=profile.base_url or "https://api.anthropic.com",
            timeout=profile.timeout or float(os.environ.get("SCOUT_LLM_TIMEOUT", "60")),
            input_cost_per_million=profile.input_cost_per_million,
            output_cost_per_million=profile.output_cost_per_million,
        )
    if profile.kind == "opencode":
        command = profile.command or os.environ.get(
            "SCOUT_OPENCODE_COMMAND", "opencode run {prompt}"
        )
        return OpenCodeProvider(
            command=command,
            model=profile.model or "opencode",
            timeout=profile.timeout or float(os.environ.get("SCOUT_LLM_TIMEOUT", "120")),
        )
    raise ValueError(f"unsupported provider profile kind: {profile.kind}")
