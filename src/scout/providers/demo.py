"""Deterministic provider used for offline demos, fixtures, and benchmarks."""

from __future__ import annotations

import json
import time
from typing import Any

from .base import LLMProvider, LLMResponse, ProviderCapabilities, ProviderError, ProviderUsage


def _parse_result(observation: dict[str, Any]) -> dict[str, Any]:
    try:
        parsed = json.loads(str(observation.get("result_text", "")))
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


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
        response_schema: dict[str, Any] | None = None,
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
        playbook = state.get("playbook", {})
        playbook_name = (
            str(playbook.get("name", "person_username"))
            if isinstance(playbook, dict)
            else "person_username"
        )
        tools = [item for item in state.get("tools", []) if isinstance(item, dict)]
        tools_by_name = {str(tool.get("name")): tool for tool in tools}
        observations = [item for item in state.get("observations", []) if isinstance(item, dict)]
        map_data = state.get("map", {})
        nodes = [item for item in map_data.get("nodes", []) if isinstance(item, dict)]
        findings = [node for node in nodes if node.get("kind") == "finding"]
        gaps = [node for node in nodes if node.get("kind") == "gap"]

        if findings:
            return {
                "action": "finish",
                "summary": (
                    f"Completed investigation for {selector}; {len(findings)} finding(s) present."
                ),
            }
        if gaps:
            return {
                "action": "finish",
                "summary": f"Investigation for {selector} stopped with a recorded gap.",
            }

        web_tool_names = {
            "web_search",
            "fetch_public_page",
            "wikipedia_search",
            "wikipedia_summary",
            "wikidata_search",
            "wikidata_entity",
            "github_user_search",
            "github_user_profile",
        }
        if web_tool_names & set(tools_by_name):
            from .web_local import decide_web

            return decide_web(state)

        if playbook_name == "company_registry":
            return self._decide_company(selector, tools_by_name, observations)
        if playbook_name == "domain_infrastructure":
            return self._decide_domain(selector, tools_by_name, observations)
        return self._decide_person(selector, tools_by_name, observations)

    def _decide_person(
        self,
        selector: str,
        tools_by_name: dict[str, dict[str, Any]],
        observations: list[dict[str, Any]],
    ) -> dict[str, Any]:
        username = selector.lstrip("@").lower()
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

        last_search = search_obs[-1]
        parsed = _parse_result(last_search)
        matches = [m for m in parsed.get("matches", []) if isinstance(m, dict)]
        if not matches:
            return {
                "action": "record_gap",
                "question": f"Are there profiles matching @{username}?",
                "reason": "The fixture search returned no matching profiles.",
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
            fetched = _parse_result(fetch_obs[-1])
            if isinstance(fetched.get("profile"), dict):
                profile = fetched["profile"]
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

    def _decide_company(
        self,
        selector: str,
        tools_by_name: dict[str, dict[str, Any]],
        observations: list[dict[str, Any]],
    ) -> dict[str, Any]:
        query = selector.lstrip("@").lower()
        search_obs = [obs for obs in observations if obs.get("tool_name") == "search_company"]
        if not search_obs:
            tool = tools_by_name.get("search_company")
            if tool is not None:
                return {
                    "action": "call_tool",
                    "tool_id": tool.get("id"),
                    "arguments": {"query": query},
                    "rationale": "Search the synthetic registry fixture for matching entities.",
                }
            return {
                "action": "record_gap",
                "question": f"Can we search the registry for {selector}?",
                "reason": "No company search tool is configured.",
            }

        parsed = _parse_result(search_obs[-1])
        matches = [m for m in parsed.get("matches", []) if isinstance(m, dict)]
        if not matches:
            return {
                "action": "record_gap",
                "question": f"Does a registry entity match {selector}?",
                "reason": "The fixture company search returned no matching entities.",
            }

        first = matches[0]
        company_id = str(first.get("company_id", ""))
        lookup_obs = [obs for obs in observations if obs.get("tool_name") == "lookup_company"]
        lookup_tool = tools_by_name.get("lookup_company")
        if lookup_tool is not None and company_id and not lookup_obs:
            return {
                "action": "call_tool",
                "tool_id": lookup_tool.get("id"),
                "arguments": {"company_id": company_id},
                "rationale": "Fetch full synthetic registry details for the candidate entity.",
            }

        company = first
        if lookup_obs:
            looked_up = _parse_result(lookup_obs[-1])
            if isinstance(looked_up.get("company"), dict):
                company = looked_up["company"]
        legal_name = str(company.get("legal_name") or selector)
        registration = str(company.get("registration_number") or "unknown")
        jurisdiction = str(company.get("jurisdiction") or "unknown")
        evidence_ids = [
            str(obs.get("evidence_id"))
            for obs in [*search_obs, *lookup_obs]
            if obs.get("evidence_id")
        ]
        return {
            "action": "propose_finding",
            "claim": (
                f"Synthetic registry entity {legal_name} matches selector {selector} "
                f"(registration {registration}, jurisdiction {jurisdiction})."
            ),
            "evidence_ids": evidence_ids,
            "rationale": "Synthetic registry match supported by retained lookup evidence.",
        }

    def _decide_domain(
        self,
        selector: str,
        tools_by_name: dict[str, dict[str, Any]],
        observations: list[dict[str, Any]],
    ) -> dict[str, Any]:
        domain = selector.strip().lower()
        if "://" in domain:
            domain = domain.split("://", 1)[1]
        domain = domain.split("/", 1)[0].split(":", 1)[0].lstrip(".")
        whois_obs = [obs for obs in observations if obs.get("tool_name") == "whois_domain"]
        if not whois_obs:
            tool = tools_by_name.get("whois_domain")
            if tool is not None:
                return {
                    "action": "call_tool",
                    "tool_id": tool.get("id"),
                    "arguments": {"domain": domain},
                    "rationale": "Look up passive WHOIS metadata for the selector domain.",
                }
            return {
                "action": "record_gap",
                "question": f"Can we resolve registration data for {domain}?",
                "reason": "No domain WHOIS tool is configured.",
            }

        whois = _parse_result(whois_obs[-1])
        if whois.get("found") is False:
            return {
                "action": "record_gap",
                "question": f"Does domain {domain} have a registration record?",
                "reason": "The fixture WHOIS lookup returned no record.",
            }

        dns_obs = [obs for obs in observations if obs.get("tool_name") == "dns_lookup"]
        dns_tool = tools_by_name.get("dns_lookup")
        if dns_tool is not None and not dns_obs:
            return {
                "action": "call_tool",
                "tool_id": dns_tool.get("id"),
                "arguments": {"domain": domain},
                "rationale": "Resolve passive DNS records for the domain.",
            }

        dns = _parse_result(dns_obs[-1]) if dns_obs else {}
        raw_records = dns.get("records")
        records: dict[str, Any] = raw_records if isinstance(raw_records, dict) else {}
        raw_a = records.get("A")
        a_records: list[Any] = raw_a if isinstance(raw_a, list) else []
        ip = str(a_records[0]) if a_records else "unknown"
        registrant = str(whois.get("registrant") or "unknown")
        asn = str(dns.get("asn") or "unknown")
        evidence_ids = [
            str(obs.get("evidence_id")) for obs in [*whois_obs, *dns_obs] if obs.get("evidence_id")
        ]
        return {
            "action": "propose_finding",
            "claim": (
                f"Domain {domain} is registered to {registrant} and resolves to {ip} ({asn}) "
                "in the synthetic fixture."
            ),
            "evidence_ids": evidence_ids,
            "rationale": "Synthetic domain registration and DNS evidence support the claim.",
        }
