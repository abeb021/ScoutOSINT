"""Provider selection from environment configuration."""

from __future__ import annotations

import os

from .anthropic import AnthropicProvider
from .base import LLMProvider
from .command import OpenCodeProvider
from .demo import DemoProvider
from .openai_compatible import OpenAICompatibleProvider


def provider_from_env() -> LLMProvider:
    """Build the configured provider or fall back to the offline DemoProvider."""

    kind = os.environ.get("SCOUT_LLM_PROVIDER", "").strip().lower()
    if kind in {"", "openai", "openai-compatible", "openai_compatible"}:
        provider = OpenAICompatibleProvider.from_env()
        if provider is not None:
            return provider
        if kind:
            raise ValueError(
                "OpenAI-compatible provider selected but SCOUT_LLM_BASE_URL/SCOUT_LLM_MODEL missing"
            )
        return DemoProvider()
    if kind == "anthropic":
        anthropic = AnthropicProvider.from_env()
        if anthropic is None:
            raise ValueError(
                "Anthropic provider selected but model/API key configuration is missing"
            )
        return anthropic
    if kind == "opencode":
        opencode = OpenCodeProvider.from_env()
        if opencode is None:
            raise ValueError("OpenCode provider could not be configured")
        return opencode
    raise ValueError(f"unknown SCOUT_LLM_PROVIDER: {kind}")
