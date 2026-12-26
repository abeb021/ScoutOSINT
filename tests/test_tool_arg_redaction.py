from __future__ import annotations

import copy
import io
import json
import time
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

from scout.domain.events import EventType
from scout.domain.policy import AutonomyMode
from scout.domain.tools import NoiseLevel, ToolClass, ToolManifest
from scout.providers.base import LLMProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime import engine as engine_module
from scout.runtime.engine import RunEngine
from scout.runtime.service import ScoutService
from scout.store.case_store import StoreManager
from scout.store.models import ApprovalRecord, ApprovalStatus, RunStatus
from scout.tools.gateway import (
    MCPGateway,
    ToolCallResult,
    ToolGatewayError,
    ToolNotFoundError,
)


class _Gateway:
    def __init__(self, manifest: ToolManifest, *, error: str | None = None) -> None:
        self.manifest = manifest
        self.error = error
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def list_manifests(self) -> list[ToolManifest]:
        return [self.manifest]

    def get_manifest(self, tool_id: str) -> ToolManifest:
        if tool_id != self.manifest.id:
            raise ToolNotFoundError(tool_id)
        return self.manifest

    def call_tool(self, tool_id: str, arguments: dict[str, Any]) -> ToolCallResult:
        self.calls.append((tool_id, copy.deepcopy(arguments)))
        if self.error is not None:
            raise ToolGatewayError(self.error)
        payload = {"ok": True, "tool": self.manifest.name}
        return ToolCallResult(
            tool_id=self.manifest.id,
            tool_name=self.manifest.name,
            server_id=self.manifest.server_id,
            raw_text=json.dumps(payload),
            content_type="application/json",
            parsed_json=payload,
            duration_ms=1.0,
        )

    def close(self) -> None:
        return None


def _manifest(*, active: bool = False) -> ToolManifest:
    return ToolManifest(
        id="fixture.active_probe" if active else "fixture.search",
        server_id="fixture",
        name="active_probe" if active else "search",
        description="Tool argument redaction fixture",
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        tool_class=ToolClass.ACTIVE if active else ToolClass.PASSIVE,
        noise_level=NoiseLevel.HIGH if active else NoiseLevel.NONE,
        parser_version="mcp_fixture.test@0.1.0",
    )


@contextmanager
def _service(tmp_path: Path, provider: LLMProvider, gateway: _Gateway) -> Iterator[ScoutService]:
    service = ScoutService(
        data_dir=tmp_path / f"redaction-{uuid4().hex}",
        provider=provider,
        gateway=cast(MCPGateway, gateway),
        token="test-token",
    )
    try:
        yield service
    finally:
        service.close()


def _case(service: ScoutService) -> str:
    return service.create_case(
        title="Tool argument redaction",
        question="What is known about @alice?",
        selector="@alice",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    ).id


def _secret_arguments() -> dict[str, Any]:
    return {
        "query": "alice",
        "api_key": "supersecret123",
        "env": {"SHODAN_API_KEY": "envsecret123", "MODE": "prod"},
        "note": "Bearer abcdefgh123456",
        "nested": {
            "items": [
                {"password": "nested-password-123", "count": 7, "active": True},
                "Bearer zyxwvuts987654",
                None,
            ]
        },
    }


SECRETS = (
    "supersecret123",
    "envsecret123",
    "abcdefgh123456",
    "nested-password-123",
    "zyxwvuts987654",
)


def _assert_no_secrets(value: Any) -> None:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    for secret in SECRETS:
        assert secret not in text, f"leaked secret {secret!r}"


def _assert_persisted_artifacts_clean(service: ScoutService, case_id: str, run_id: str) -> None:
    store = service.manager.get_store(case_id)
    _assert_no_secrets([event.model_dump(mode="json") for event in store.list_events()])
    _assert_no_secrets([record.model_dump(mode="json") for record in store.list_evidence()])
    _assert_no_secrets([approval.model_dump(mode="json") for approval in store.list_approvals()])
    _assert_no_secrets([run.model_dump(mode="json") for run in store.list_runs()])
    _assert_no_secrets(service.replay_run(case_id, run_id))
    for record in store.list_evidence():
        if record.blob_ref and store.blobs.exists(record.blob_ref):
            _assert_no_secrets(store.blobs.get(record.blob_ref).decode("utf-8", errors="replace"))
    bundle = store.export_bundle()
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        for name in archive.namelist():
            _assert_no_secrets(archive.read(name).decode("utf-8", errors="replace"))


def test_tool_arguments_are_redacted_in_events_evidence_and_checkpoint(tmp_path: Path) -> None:
    arguments = _secret_arguments()
    action = {
        "action": "call_tool",
        "tool_id": "fixture.search",
        "arguments": arguments,
        "rationale": "Search with API credentials",
    }
    provider = ScriptedProvider(
        [action, copy.deepcopy(action), {"action": "finish", "summary": "done"}]
    )
    gateway = _Gateway(_manifest())
    with _service(tmp_path, provider, gateway) as service:
        case_id = _case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=8, background=False
        )
        assert run.status is RunStatus.COMPLETED
        assert gateway.calls == [("fixture.search", arguments)]
        store = service.manager.get_store(case_id)
        events = store.list_events(run_id=run.id)
        requested = next(event for event in events if event.type is EventType.TOOL_CALL_REQUESTED)
        redacted = requested.payload["arguments"]
        assert isinstance(redacted, dict)
        assert redacted["query"] == "alice"
        assert redacted["api_key"] == "[REDACTED:sensitive_argument]"
        assert redacted["env"] == {
            "SHODAN_API_KEY": "[REDACTED:sensitive_argument]",
            "MODE": "prod",
        }
        assert redacted["note"] == "[REDACTED:bearer_token]"
        nested = redacted["nested"]
        assert isinstance(nested, dict)
        items = nested["items"]
        assert isinstance(items, list)
        first_item = items[0]
        assert isinstance(first_item, dict)
        assert first_item == {
            "password": "[REDACTED:sensitive_argument]",
            "count": 7,
            "active": True,
        }
        assert items[1] == "[REDACTED:bearer_token]"
        assert items[2] is None

        model_turns = [event for event in events if event.type is EventType.MODEL_TURN]
        assert all(
            "[REDACTED:sensitive_argument]" in str(event.payload.get("response_text"))
            for event in model_turns
            if event.payload.get("action") == "call_tool"
        )

        records = store.list_evidence()
        assert len(records) == 1
        assert records[0].tool_inputs["api_key"] == "[REDACTED:sensitive_argument]"
        assert "sensitive_argument" in records[0].redactions
        assert "bearer_token" in records[0].redactions

        # Identical repeat is still deduplicated and did not re-execute the tool.
        assert len(gateway.calls) == 1
        assert any(
            item.get("status") == "cached"
            for item in cast(list[dict[str, Any]], run.checkpoint.get("observations", []))
        )
        completed = run.checkpoint.get("completed_tool_calls")
        assert isinstance(completed, dict) and len(completed) == 1
        key = next(iter(completed))
        assert ":hmac-sha256:" in key
        assert "fixture.search" in key

        _assert_persisted_artifacts_clean(service, case_id, run.id)


def test_approved_tool_call_receives_raw_arguments_but_persists_redacted(
    tmp_path: Path,
) -> None:
    arguments = _secret_arguments()
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": arguments,
                "rationale": "Active probe needs approval",
            },
            {"action": "finish", "summary": "done"},
        ]
    )
    gateway = _Gateway(_manifest(active=True))
    with _service(tmp_path, provider, gateway) as service:
        case_id = _case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=6, background=False
        )
        assert run.status is RunStatus.AWAITING_APPROVAL
        pending = service.list_approvals(case_id, status=ApprovalStatus.PENDING)
        assert len(pending) == 1
        approval = pending[0]
        assert approval.arguments["api_key"] == "[REDACTED:sensitive_argument]"
        pending_action = run.checkpoint.get("pending_action")
        assert isinstance(pending_action, dict)
        assert pending_action["arguments_redacted"] is True
        assert cast(dict[str, Any], pending_action["arguments"])["api_key"] == (
            "[REDACTED:sensitive_argument]"
        )
        _assert_persisted_artifacts_clean(service, case_id, run.id)

        resolved = service.resolve_approval(
            case_id, approval.id, approved=True, note="ok", background=False
        )
        assert resolved["run"]["status"] == "completed"
        assert gateway.calls == [("fixture.active_probe", arguments)]
        _assert_no_secrets(resolved)
        _assert_persisted_artifacts_clean(service, case_id, run.id)


def test_tool_error_path_redacts_arguments_and_error_payload(tmp_path: Path) -> None:
    arguments = _secret_arguments()
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.search",
                "arguments": arguments,
                "rationale": "Trigger error path",
            },
            {"action": "finish", "summary": "done"},
        ]
    )
    gateway = _Gateway(
        _manifest(),
        error="upstream failed api_key=supersecret123 with Bearer abcdefgh123456",
    )
    with _service(tmp_path, provider, gateway) as service:
        case_id = _case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=6, background=False
        )
        assert run.status is RunStatus.COMPLETED
        assert gateway.calls == [("fixture.search", arguments)]
        store = service.manager.get_store(case_id)
        records = store.list_evidence()
        assert len(records) == 1
        assert records[0].tool_inputs["api_key"] == "[REDACTED:sensitive_argument]"
        note = records[0].tool_inputs["note"]
        assert isinstance(note, str)
        assert "[REDACTED:bearer_token]" in note
        assert "sensitive_argument" in records[0].redactions
        _assert_persisted_artifacts_clean(service, case_id, run.id)


def test_legacy_checkpoint_argument_keys_and_pending_action_are_migrated(
    tmp_path: Path,
) -> None:
    arguments: dict[str, Any] = {"query": "alice", "api_key": "supersecret123"}
    legacy_key = "fixture.search:" + json.dumps(arguments, sort_keys=True)
    provider = ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.search",
                "arguments": arguments,
            },
            {"action": "finish", "summary": "done"},
        ]
    )
    gateway = _Gateway(_manifest())
    with _service(tmp_path, provider, gateway) as service:
        case_id = _case(service)
        run = service.create_run_record(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6)
        store = service.manager.get_store(case_id)
        run.checkpoint = {
            "completed_tool_calls": {legacy_key: {"evidence_id": "evi_legacy", "status": "ok"}}
        }
        store.save_run(run)
        engine = RunEngine(
            store,
            provider,
            cast(MCPGateway, gateway),
            service.policy,
            redactor=service.redactor,
        )
        result = engine.execute(run.id)
        assert result.status is RunStatus.COMPLETED
        assert gateway.calls == []
        stored = store.get_run(run.id)
        assert stored is not None
        completed = stored.checkpoint.get("completed_tool_calls")
        assert isinstance(completed, dict) and len(completed) == 1
        key = next(iter(completed))
        assert ":hmac-sha256:" in key
        _assert_persisted_artifacts_clean(service, case_id, run.id)

    # Legacy pending_action raw arguments are redacted on load while still executing raw.
    provider2 = ScriptedProvider([{"action": "finish", "summary": "done"}])
    gateway2 = _Gateway(_manifest(active=True))
    with _service(tmp_path, provider2, gateway2) as service:
        case_id = _case(service)
        run = service.create_run_record(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6)
        store = service.manager.get_store(case_id)
        approval = ApprovalRecord(
            id="appr_legacy",
            case_id=case_id,
            run_id=run.id,
            tool_id="fixture.active_probe",
            tool_name="active_probe",
            arguments=arguments,
            status=ApprovalStatus.APPROVED,
        )
        store.save_approval(approval)
        run.checkpoint = {
            "pending_action": {
                "tool_call_id": "call_legacy",
                "approval_id": approval.id,
                "tool_id": "fixture.active_probe",
                "tool_name": "active_probe",
                "arguments": arguments,
                "rationale": "legacy pending",
            }
        }
        store.save_run(run)
        engine = RunEngine(
            store,
            provider2,
            cast(MCPGateway, gateway2),
            service.policy,
            redactor=service.redactor,
        )
        result = engine.execute(run.id)
        assert result.status is RunStatus.COMPLETED
        assert gateway2.calls == [("fixture.active_probe", arguments)]
        stored = store.get_run(run.id)
        assert stored is not None
        pending = stored.checkpoint.get("pending_action")
        assert pending is None
        _assert_no_secrets(stored.checkpoint)


def _pending_cache_contains(secret: str) -> bool:
    return any(
        secret in json.dumps(entry[1], default=str)
        for cache in engine_module._PENDING_ARGUMENT_CACHE.values()
        for entry in cache.values()
    )


def _approval_provider(secret: str) -> ScriptedProvider:
    return ScriptedProvider(
        [
            {
                "action": "call_tool",
                "tool_id": "fixture.active_probe",
                "arguments": {"target": "alice", "api_key": secret},
                "rationale": "Needs approval",
            },
            {"action": "finish", "summary": "done"},
        ]
    )


def test_pending_argument_cache_scoped_bounded_ttl_and_cross_restore(
    tmp_path: Path,
) -> None:
    provider = ScriptedProvider([])
    gateway = _Gateway(_manifest(active=True))
    with _service(tmp_path, provider, gateway) as service:
        case_a = service.create_case(
            title="Cache case A",
            question="q",
            selector="@a",
            scope="s",
            authorization="a",
        )
        case_b = service.create_case(
            title="Cache case B",
            question="q",
            selector="@b",
            scope="s",
            authorization="a",
        )
        store_a = service.manager.get_store(case_a.id)
        store_b = service.manager.get_store(case_b.id)
        pending = {"tool_call_id": "call_shared", "approval_id": "appr_shared"}
        engine_module._remember_pending_arguments(
            store_a, "run_shared", pending, {"api_key": "caseargsecret"}
        )
        assert _pending_cache_contains("caseargsecret")
        # Same identifiers in another case cannot retrieve another case's args.
        assert engine_module._take_pending_arguments(store_b, "run_shared", pending) is None
        assert engine_module._take_pending_arguments(store_a, "run_shared", pending) == {
            "api_key": "caseargsecret"
        }
        assert not _pending_cache_contains("caseargsecret")

        # A restored/reopened store with the same case/run/approval IDs cannot
        # retrieve the previous process/store's raw arguments.
        engine_module._remember_pending_arguments(
            store_a, "run_shared", pending, {"api_key": "restoresecret"}
        )
        target = StoreManager(tmp_path / "restore-target")
        try:
            imported = target.import_case(service.export_case(case_a.id))
            restored_store = target.get_store(imported.id)
            assert (
                engine_module._take_pending_arguments(restored_store, "run_shared", pending) is None
            )
        finally:
            target.close()
        engine_module.clear_pending_argument_cache(store_a)

        old_ttl = engine_module._PENDING_ARGUMENT_CACHE_TTL_SECONDS
        old_limit = engine_module._PENDING_ARGUMENT_CACHE_LIMIT
        try:
            engine_module._PENDING_ARGUMENT_CACHE_TTL_SECONDS = 0.01
            engine_module._remember_pending_arguments(
                store_a, "run_ttl", pending, {"api_key": "ttlsecret"}
            )
            time.sleep(0.03)
            assert engine_module._take_pending_arguments(store_a, "run_ttl", pending) is None

            engine_module._PENDING_ARGUMENT_CACHE_TTL_SECONDS = 60.0
            engine_module._PENDING_ARGUMENT_CACHE_LIMIT = 2
            for index in range(4):
                engine_module._remember_pending_arguments(
                    store_a,
                    f"run_{index}",
                    {
                        "tool_call_id": f"call_{index}",
                        "approval_id": f"appr_{index}",
                    },
                    {"api_key": f"bounded-{index}"},
                )
            cache = engine_module._PENDING_ARGUMENT_CACHE.get(store_a)
            assert cache is not None
            assert len(cache) <= 2
        finally:
            engine_module._PENDING_ARGUMENT_CACHE_TTL_SECONDS = old_ttl
            engine_module._PENDING_ARGUMENT_CACHE_LIMIT = old_limit
            engine_module.clear_pending_argument_cache(store_a)


def test_pending_argument_cache_clears_on_cancel_deny_and_close(tmp_path: Path) -> None:
    # Cancel clears the raw arguments immediately.
    provider = _approval_provider("cancelsecret123")
    gateway = _Gateway(_manifest(active=True))
    with _service(tmp_path, provider, gateway) as service:
        case_id = _case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=6, background=False
        )
        assert run.status is RunStatus.AWAITING_APPROVAL
        assert _pending_cache_contains("cancelsecret123")
        service.cancel_run(case_id, run.id)
        assert not _pending_cache_contains("cancelsecret123")
        pending = service.manager.get_store(case_id).get_run(run.id)
        assert pending is not None and pending.status is RunStatus.CANCELLED

    # Denied approvals discard the cached raw arguments.
    provider = _approval_provider("denysecret123")
    gateway = _Gateway(_manifest(active=True))
    with _service(tmp_path, provider, gateway) as service:
        case_id = _case(service)
        run = service.start_run(
            case_id, mode=AutonomyMode.RESTRICTED, max_steps=6, background=False
        )
        assert run.status is RunStatus.AWAITING_APPROVAL
        approval = service.list_approvals(case_id, status=ApprovalStatus.PENDING)[0]
        assert _pending_cache_contains("denysecret123")
        service.resolve_approval(
            case_id, approval.id, approved=False, note="deny", background=False
        )
        assert not _pending_cache_contains("denysecret123")

    # Closing the service releases paused pending secrets too.
    provider = _approval_provider("closesecret123")
    gateway = _Gateway(_manifest(active=True))
    service = ScoutService(
        data_dir=tmp_path / f"close-{uuid4().hex}",
        provider=provider,
        gateway=cast(MCPGateway, gateway),
        token="test-token",
    )
    case_id = _case(service)
    run = service.start_run(case_id, mode=AutonomyMode.RESTRICTED, max_steps=6, background=False)
    assert run.status is RunStatus.AWAITING_APPROVAL
    assert _pending_cache_contains("closesecret123")
    service.close()
    assert not _pending_cache_contains("closesecret123")
