"""Deterministic provider used for offline demos, fixtures, and benchmarks."""

from __future__ import annotations

import json
import time
from typing import Any

from .base import LLMProvider, LLMResponse, ProviderCapabilities, ProviderError, ProviderUsage


class DemoProvider(LLMProvider):
    name = "demo"
    model = "scout-demo-planner-v1"
    capabilities = ProviderCapabilities(
        tool_calling=False,
        json_schema=False,
        streaming=False,
        usage_reporting=True,
        context_limit=8192,
    )

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
    ) -> LLMResponse:
        started = time.monotonic()
        if not messages or messages[-1].get("role") != "user":
            raise ProviderError("DemoProvider expects a final user message")
        try:
            state = json.loads(messages[-1]["content"])
        except json.JSONDecodeError as exc:
            raise ProviderError("DemoProvider expects JSON planner state") from exc
        if not isinstance(state, dict):
            raise ProviderError("DemoProvider expects a JSON object planner state")
        action = self._decide(state)
        content = json.dumps(action, sort_keys=True)
        latency = (time.monotonic() - started) * 1000.0
        tokens_in = max(1, len(messages[-1]["content"]) // 4)
        tokens_out = max(1, len(content) // 4)
        return LLMResponse(
            provider=self.name,
            model=self.model,
            content=content,
            usage=ProviderUsage(input_tokens=tokens_in, output_tokens=tokens_out, cost_usd=0.0),
            latency_ms=latency,
            raw_redacted={"mode": "deterministic-demo"},
        )

    def _decide(self, state: dict[str, Any]) -> dict[str, Any]:
        case = state.get("case", {})
        selector = str(case.get("selector", "")).strip()
        username = selector.lstrip("@").lower()
        tools = [item for item in state.get("tools", []) if isinstance(item, dict)]
        tools_by_name = {str(tool.get("name")): tool for tool in tools}
        observations = [item for item in state.get("observations", []) if isinstance(item, dict)]
        map_data = state.get("map", {})
        nodes = [item for item in map_data.get("nodes", []) if isinstance(item, dict)]
        findings = [node for node in nodes if node.get("kind") == "finding"]
        gaps = [node for node in nodes if node.get("kind") == "gap"]

        search_obs = [obs for obs in observations if obs.get("tool_name") == "search_username"]
        if not search_obs:
            tool = tools_by_name.get("search_username")
            if tool is not None:
                return {
                    "action": "call_tool",
                    "tool_id": tool.get("id"),
                    "arguments": {"username": username},
                    "rationale": "Enumerate fixture profiles matching the case selector.",
                }
            return {
                "action": "record_gap",
                "question": f"Can we enumerate profiles for @{username}?",
                "reason": "No username search tool is configured.",
            }

        if findings:
            return {
                "action": "finish",
                "summary": (
                    f"Completed fixture investigation for @{username}; "
                    f"{len(findings)} finding(s) present."
                ),
            }

        last_search = search_obs[-1]
        result_text = str(last_search.get("result_text", ""))
        matches: list[dict[str, Any]] = []
        try:
            parsed = json.loads(result_text)
            if isinstance(parsed, dict) and isinstance(parsed.get("matches"), list):
                matches = [m for m in parsed["matches"] if isinstance(m, dict)]
        except json.JSONDecodeError:
            matches = []

        if not matches:
            if not gaps:
                return {
                    "action": "record_gap",
                    "question": f"Are there profiles matching @{username}?",
                    "reason": "The fixture search returned no matching profiles.",
                }
            return {
                "action": "finish",
                "summary": f"No fixture profiles found for @{username}; gap recorded.",
            }

        first = matches[0]
        profile_id = str(first.get("profile_id", ""))
        fetch_obs = [obs for obs in observations if obs.get("tool_name") == "fetch_profile"]
        fetch_tool = tools_by_name.get("fetch_profile")
        if fetch_tool is not None and profile_id and not fetch_obs:
            return {
                "action": "call_tool",
                "tool_id": fetch_tool.get("id"),
                "arguments": {"profile_id": profile_id},
                "rationale": "Fetch details for the top candidate fixture profile.",
            }

        profile = first
        if fetch_obs:
            try:
                fetched = json.loads(str(fetch_obs[-1].get("result_text", "")))
                if isinstance(fetched, dict) and isinstance(fetched.get("profile"), dict):
                    profile = fetched["profile"]
            except json.JSONDecodeError:
                profile = first
        display_name = str(profile.get("display_name") or first.get("display_name") or username)
        platform = str(profile.get("platform") or first.get("platform") or "fixture")
        evidence_ids = [
            str(obs.get("evidence_id"))
            for obs in [*search_obs, *fetch_obs]
            if obs.get("evidence_id")
        ]
        return {
            "action": "propose_finding",
            "claim": (
                f"Username @{username} matches synthetic profile {display_name} on {platform}."
            ),
            "evidence_ids": evidence_ids,
            "rationale": "Synthetic fixture match supported by retained profile evidence.",
        }
