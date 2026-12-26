from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from scout.api.app import _CaseStreamHub, create_app
from scout.domain.base import Actor, utc_now
from scout.domain.events import EventType
from scout.domain.evidence import EvidenceRecord
from scout.domain.policy import AutonomyMode
from scout.providers.base import LLMProvider, LLMResponse, ProviderUsage
from scout.providers.demo import DemoProvider
from scout.runtime import engine as engine_module
from scout.runtime.engine import RunEngine
from scout.runtime.report import ReportBuilder
from scout.runtime.service import ScoutService
from scout.store.case_store import (
    _STORE_CACHE_LIMIT,
    CaseStore,
    StoreManager,
)
from scout.tools.gateway import MCPGateway


def _create_case(manager: StoreManager, title: str = "Lease case") -> Any:
    return manager.create_case(
        title=title,
        question="Which profiles belong to @demo?",
        selector="@demo",
        scope="Synthetic fixture only",
        authorization="Synthetic fixture data",
    )


def _service(tmp_path: Path, provider: LLMProvider | None = None) -> ScoutService:
    return ScoutService(
        data_dir=tmp_path / "data",
        provider=provider or DemoProvider(),
        token="test-token",
        auto_prune=False,
    )


def test_store_manager_pin_defers_eviction_invalidate_and_close(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path)
    try:
        first = _create_case(manager)
        with manager.lease_store(first.id) as pinned:
            assert pinned.pin_count == 1
            for index in range(_STORE_CACHE_LIMIT + 2):
                _create_case(manager, title=f"Filler {index}")
            assert first.id not in manager._stores
            assert not pinned.closed
            assert pinned.get_case().id == first.id
            pinned.append_event(
                EventType.USER_MESSAGE,
                Actor.ANALYST,
                {"content": "still usable while pinned"},
            )
            assert pinned.list_events()

        assert pinned.closed
        assert pinned.pin_count == 0

        with manager.lease_store(first.id) as invalidated:
            assert invalidated is not pinned
            manager.invalidate(first.id)
            assert not invalidated.closed
            assert invalidated.get_case().id == first.id
        assert invalidated.closed
        assert invalidated.pin_count == 0

        with manager.lease_store(first.id) as closing:
            manager.close()
            assert not closing.closed
            assert closing.get_case().id == first.id
        assert closing.closed
        assert closing.pin_count == 0

        with pytest.raises(ValueError, match="boom"):
            with manager.lease_store(first.id) as leaked:
                raise ValueError("boom")
        assert leaked.pin_count == 0
        reopened = manager.get_store(first.id)
        assert reopened.get_case().id == first.id
        reopened.close()
    finally:
        manager.close()


def test_search_and_prune_process_more_cases_than_store_cache(tmp_path: Path) -> None:
    service = _service(tmp_path)
    try:
        case_ids: list[str] = []
        for index in range(_STORE_CACHE_LIMIT + 2):
            case = service.create_case(
                title=f"Search case {index}",
                question="Which profiles belong to @demo?",
                selector="@demo",
                scope="Synthetic fixture only",
                authorization="Synthetic fixture data",
            )
            case_ids.append(case.id)
            with service.manager.lease_store(case.id) as store:
                store.append_event(
                    EventType.USER_MESSAGE,
                    Actor.ANALYST,
                    {"content": f"lease-search-marker-{index}"},
                )
                digest, size_bytes, blob_ref = store.blobs.put(f"expired-evidence-{index}".encode())
                expired_at = utc_now() - timedelta(days=2)
                record = EvidenceRecord(
                    id=f"evi_expired_{index}",
                    case_id=case.id,
                    source_url=f"https://example.test/expired/{index}",
                    retrieved_at=utc_now() - timedelta(days=3),
                    content_type="text/plain",
                    sha256=digest,
                    size_bytes=size_bytes,
                    blob_ref=blob_ref,
                    tool_call_id=f"call_expired_{index}",
                    parser_version="test@1",
                    expires_at=expired_at,
                )
                store.append_event(
                    EventType.EVIDENCE_STORED,
                    Actor.SYSTEM,
                    {"record": record.model_dump(mode="json")},
                )

        found = service.search(query="lease-search-marker", limit=100)
        assert found["total"] == len(case_ids)
        assert {item["case_id"] for item in found["results"]} == set(case_ids)
        assert all(store.pin_count == 0 for store in service.manager._stores.values())

        prune_now = utc_now() + timedelta(days=1)
        result = service.prune_expired(now=prune_now, dry_run=False, operator="tester")
        assert result["pruned"] == len(case_ids)
        assert result["blobs_deleted"] == len(case_ids)
        assert result["protected_cases"] == []
        assert result["search_cache_cleared"] is True
        for case_id in case_ids:
            with service.manager.lease_store(case_id) as store:
                assert store.list_evidence() == []
        assert all(store.pin_count == 0 for store in service.manager._stores.values())
    finally:
        service.close()


class _EvictingProvider(LLMProvider):
    name = "evicting"
    model = "evicting-v1"

    def __init__(self) -> None:
        self.service: ScoutService | None = None
        self.evicted = False

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        metadata: dict[str, Any] | None = None,
        response_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        _ = messages, metadata, response_schema
        if not self.evicted:
            self.evicted = True
            assert self.service is not None
            for index in range(_STORE_CACHE_LIMIT + 4):
                self.service.manager.create_case(
                    title=f"Evictor {index}",
                    question="q",
                    selector="@demo",
                    scope="s",
                    authorization="a",
                )
        return LLMResponse(
            provider=self.name,
            model=self.model,
            content='{"action":"finish","summary":"survived eviction"}',
            usage=ProviderUsage(input_tokens=1, output_tokens=1),
        )


def test_run_engine_pin_survives_store_eviction_and_releases(tmp_path: Path) -> None:
    provider = _EvictingProvider()
    service = _service(tmp_path, provider)
    provider.service = service
    try:
        case_id = service.create_case(
            title="Run lease case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        ).id
        target_store = service.manager.get_store(case_id)
        run = service.start_run(
            case_id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=4,
            background=False,
        )
        assert provider.evicted is True
        assert run.status.value == "completed"
        assert target_store.closed
        assert target_store.pin_count == 0
        assert all(store.pin_count == 0 for store in service.manager._stores.values())
        reopened = service.manager.get_store(case_id)
        assert reopened.verify_event_chain() is True
        assert any(event.type is EventType.RUN_COMPLETED for event in reopened.list_events())
    finally:
        service.close()


def test_stream_hub_pins_store_until_closed(tmp_path: Path) -> None:
    service = _service(tmp_path)
    try:
        case = service.create_case(
            title="SSE lease case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        hub = _CaseStreamHub(store)
        assert store.pin_count == 1
        for index in range(_STORE_CACHE_LIMIT + 2):
            service.manager.create_case(
                title=f"SSE filler {index}",
                question="q",
                selector="@demo",
                scope="s",
                authorization="a",
            )
        assert case.id not in service.manager._stores
        assert not store.closed
        assert store.list_events()
        hub.close()
        hub.close()
        assert store.closed
        assert store.pin_count == 0
    finally:
        service.close()


def test_store_close_clears_pending_argument_cache_immediately(tmp_path: Path) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store: CaseStore = manager.get_store(case.id)
        pending = {"tool_call_id": "call_close", "approval_id": "appr_close"}
        engine_module._remember_pending_arguments(
            store,
            "run_close",
            pending,
            {"api_key": "closeargsecret"},
        )
        assert store in engine_module._PENDING_ARGUMENT_CACHE
        assert engine_module._take_pending_arguments(store, "run_close", pending) == {
            "api_key": "closeargsecret"
        }
        assert store not in engine_module._PENDING_ARGUMENT_CACHE

        engine_module._remember_pending_arguments(
            store,
            "run_close",
            pending,
            {"api_key": "closeargsecret"},
        )
        assert store in engine_module._PENDING_ARGUMENT_CACHE
        store.acquire_pin()
        try:
            store.close()
            # Raw approval arguments are dropped on close request even while
            # pinned; only the connection close waits for the pin release.
            assert store not in engine_module._PENDING_ARGUMENT_CACHE
            assert not store.closed
            assert store.get_case().id == case.id
        finally:
            store.release_pin()
        assert store.closed
        assert store.pin_count == 0

        reopened = manager.get_store(case.id)
        engine_module._remember_pending_arguments(
            reopened,
            "run_close",
            pending,
            {"api_key": "closeargsecret"},
        )
        assert reopened in engine_module._PENDING_ARGUMENT_CACHE
        reopened.close()
        assert reopened.closed
        assert reopened not in engine_module._PENDING_ARGUMENT_CACHE
        assert not engine_module._PENDING_ARGUMENT_CACHE
    finally:
        manager.close()


def test_stream_route_releases_store_pin_after_response(tmp_path: Path) -> None:
    service = _service(tmp_path)
    client: TestClient | None = None
    try:
        case = service.create_case(
            title="SSE route lease case",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        client = TestClient(create_app(service))
        response = client.get(
            f"/api/cases/{case.id}/events/stream?after_seq=0&timeout_seconds=0.05",
            headers={"X-Scout-Token": "test-token"},
        )
        assert response.status_code == 200
        assert store.pin_count == 0
        assert not store.closed
    finally:
        if client is not None:
            client.close()
        service.close()


def test_run_engine_init_pins_store_before_report_builder_and_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = _service(tmp_path)
    try:
        case = service.create_case(
            title="Engine init eviction",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        original_report_builder = ReportBuilder
        evicted = False

        def evicting_report_builder(target_store: CaseStore, *args: Any, **kwargs: Any) -> Any:
            nonlocal evicted
            if not evicted:
                evicted = True
                for index in range(_STORE_CACHE_LIMIT + 2):
                    service.manager.create_case(
                        title=f"Engine init evictor {index}",
                        question="q",
                        selector="@demo",
                        scope="s",
                        authorization="a",
                    )
            return original_report_builder(target_store, *args, **kwargs)

        monkeypatch.setattr(engine_module, "ReportBuilder", evicting_report_builder)
        engine = RunEngine(store, DemoProvider(), MCPGateway([]))
        try:
            assert evicted is True
            assert engine.case.id == case.id
            assert store.pin_count == 1
            assert case.id not in service.manager._stores
            assert not store.closed
        finally:
            engine.close()
        assert store.pin_count == 0
        assert store.closed
    finally:
        service.close()


def test_run_engine_init_failure_releases_store_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = StoreManager(tmp_path)
    try:
        case = _create_case(manager)
        store = manager.get_store(case.id)

        def fail_get_case() -> Any:
            raise RuntimeError("init boom")

        monkeypatch.setattr(store, "get_case", fail_get_case)
        with pytest.raises(RuntimeError, match="init boom"):
            RunEngine(store, DemoProvider(), MCPGateway([]))
        assert store.pin_count == 0
        assert not store.closed
    finally:
        manager.close()


def test_execute_run_setup_pins_store_across_lru_eviction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = _service(tmp_path)
    try:
        case = service.create_case(
            title="Execute setup eviction",
            question="Which profiles belong to @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        target_store = service.manager.get_store(case.id)
        original_get_provider_profile = service.get_provider_profile
        calls = 0

        def evicting_get_provider_profile(
            profile_id: str | None, *, model_override: str | None = None
        ) -> Any:
            nonlocal calls
            calls += 1
            result = original_get_provider_profile(profile_id, model_override=model_override)
            if calls == 2:
                for index in range(_STORE_CACHE_LIMIT + 2):
                    service.manager.create_case(
                        title=f"Execute setup evictor {index}",
                        question="q",
                        selector="@demo",
                        scope="s",
                        authorization="a",
                    )
            return result

        monkeypatch.setattr(service, "get_provider_profile", evicting_get_provider_profile)
        run = service.start_run(
            case.id,
            mode=AutonomyMode.RESTRICTED,
            max_steps=4,
            background=False,
        )
        assert calls == 2
        assert run.status.value == "completed"
        assert case.id not in service.manager._stores
        assert target_store.closed
        assert target_store.pin_count == 0
        assert all(store.pin_count == 0 for store in service.manager._stores.values())
        reopened = service.manager.get_store(case.id)
        assert reopened.verify_event_chain() is True
        assert any(event.type is EventType.RUN_COMPLETED for event in reopened.list_events())
    finally:
        service.close()
