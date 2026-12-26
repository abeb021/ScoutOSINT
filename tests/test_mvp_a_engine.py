from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from scout.domain.policy import AutonomyMode
from scout.domain.research_map import HypothesisNode
from scout.domain.tools import RateLimit
from scout.providers.base import LLMProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.store.models import RunStatus
from scout.tools.gateway import MCPGateway, MCPServerConfig, SandboxMode, ToolOverride


@contextmanager
def make_service(
    tmp_path: Path, provider: LLMProvider, gateway: MCPGateway | None = None
) -> Iterator[ScoutService]:
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=provider,
        gateway=gateway,
        token="test-token",
    )
    try:
        yield service
    finally:
        service.close()


def _case(service: ScoutService) -> str:
    return service.create_case(
        title="Engine test",
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    ).id


def test_planner_invalid_json_is_repaired_and_audited(tmp_path: Path) -> None:
    provider = ScriptedProvider(
        [
            "this is not json",
            {"action": "add_hypothesis", "statement": "Recovered hypothesis"},
            {"action": "finish", "summary": "Done."},
        ]
    )
    with make_service(tmp_path, provider) as service:
        case_id = _case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=8, background=False
        )
        assert run.status is RunStatus.COMPLETED
        assert provider.calls == 3
        hypotheses = [
            node for node in service.get_map(case_id).nodes if isinstance(node, HypothesisNode)
        ]
        assert [node.statement for node in hypotheses] == ["Recovered hypothesis"]
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        model_turns = [event for event in events if event.type.value == "model_turn"]
        assert any("parse_error" in event.payload for event in model_turns)
        success = next(
            event for event in model_turns if event.payload.get("action") == "add_hypothesis"
        )
        assert success.payload["repair_attempts"] == 1


def test_per_tool_rate_limit_enforced_between_calls(tmp_path: Path) -> None:
    from scout.providers.scripted import ScriptedProvider

    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.search_username",
                "arguments": {"username": "demo"},
            },
            {
                "action": "call_tool",
                "tool_id": "fixture.search_username",
                "arguments": {"username": "demo"},
            },
            {"action": "finish", "summary": "Done."},
        ]
    )
    gateway = MCPGateway(
        [
            MCPServerConfig(
                id="fixture",
                command="/run/current-system/sw/bin/python3",
                args=["-m", "scout.mcp_fixture.server"],
                sandbox=SandboxMode.DIRECT,
                tool_overrides={
                    "search_username": ToolOverride(
                        rate_limit=RateLimit(max_calls=1, per_seconds=60)
                    )
                },
            )
        ],
        timeout=10,
    )
    import sys

    gateway.configs[0].command = sys.executable
    with make_service(tmp_path, provider, gateway=gateway) as service:
        case_id = _case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=8, background=False
        )
        assert run.status is RunStatus.COMPLETED
        store = service.manager.get_store(case_id)
        assert len(store.list_evidence()) == 1
        denied = [
            event
            for event in store.list_events(run_id=run.id)
            if event.type.value == "tool_call_denied"
        ]
        assert len(denied) == 1
        assert denied[0].payload["decision"] == "rate_limited"
