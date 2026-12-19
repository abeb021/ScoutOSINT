"""Scripted provider for deterministic runtime tests."""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from .base import LLMProvider, LLMResponse, ProviderCapabilities, ProviderError, ProviderUsage


class ScriptedProvider(LLMProvider):
    name = "scripted"
    model = "scripted-v1"
    capabilities = ProviderCapabilities(
        tool_calling=False,
        json_schema=True,
        streaming=False,
        usage_reporting=True,
        context_limit=8192,
    )

    def __init__(self, actions: Iterable[dict[str, Any] | str]) -> None:
        self._actions = list(actions)
        self.calls = 0

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        self.calls += 1
        if not self._actions:
            raise ProviderError("ScriptedProvider has no remaining actions")
        item = self._actions.pop(0)
        content = item if isinstance(item, str) else json.dumps(item)
        return LLMResponse(
            provider=self.name,
            model=self.model,
            content=content,
            usage=ProviderUsage(input_tokens=10, output_tokens=10, cost_usd=0.0),
            latency_ms=0.0,
            raw_redacted={"scripted_call": self.calls},
        )
