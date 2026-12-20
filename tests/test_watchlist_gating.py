from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from scout.domain.base import Actor
from scout.domain.events import EventEnvelope, EventType
from scout.domain.research_map import FindingNode
from scout.providers.base import LLMProvider
from scout.providers.demo import DemoProvider
from scout.providers.scripted import ScriptedProvider
from scout.runtime.service import ScoutService
from scout.runtime.watchlists import (
    FINDING_VOLATILE_FIELDS,
    GLOBAL_VOLATILE_FIELDS,
    canonicalize_snapshot_value,
    derive_unavailable_sources,
    diff_watchlist_snapshots,
    strip_volatile_fields,
)
from scout.store.models import RunStatus


@pytest.fixture(autouse=True)
def _clear_watchlist_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "SCOUT_WATCHLIST_INTERVAL_SECONDS",
        "SCOUT_NOTIFY_TELEGRAM_BOT_TOKEN",
        "SCOUT_NOTIFY_TELEGRAM_CHAT_ID",
        "SCOUT_NOTIFY_SMTP_HOST",
        "SCOUT_NOTIFY_SMTP_FROM",
        "SCOUT_NOTIFY_SMTP_TO",
        "SCOUT_NOTIFY_SMTP_USER",
        "SCOUT_NOTIFY_SMTP_PASSWORD",
        "SCOUT_NOTIFY_SMTP_PORT",
    ):
        monkeypatch.delenv(name, raising=False)


class _FakeNotifier:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def notify_change(self, target_name: str) -> bool:
        self.calls.append(target_name)
        return True


@contextmanager
def _make_service(
    tmp_path: Path,
    provider: LLMProvider | None = None,
    *,
    data_dir: Path | None = None,
    notifier: Any = None,
) -> Iterator[ScoutService]:
    resolved = data_dir or (tmp_path / f"gate-data-{uuid4().hex}")
    service = ScoutService(
        data_dir=resolved,
        provider=provider if provider is not None else DemoProvider(),
        token="test-token",
        notifier=notifier,
    )
    try:
        yield service
    finally:
        service.close()


def _watchlist(service: ScoutService) -> str:
    return service.create_watchlist(
        name="Demo monitor",
        selector="@demo",
        question="Which profiles belong to @demo?",
        interval_seconds=600,
    ).id


def _event(event_type: EventType, payload: dict[str, Any], seq: int = 1) -> EventEnvelope:
    return EventEnvelope(
        id=f"evt_test_{seq}",
        case_id="case_test",
        seq=seq,
        type=event_type,
        actor=Actor.SYSTEM,
        payload=payload,
    )


def _snapshot(
    *,
    evidence: list[dict[str, Any]] | None = None,
    findings: list[dict[str, Any]] | None = None,
    entities: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "case_id": "case_test",
        "case_status": "open",
        "evidence": evidence or [],
        "findings": findings or [],
        "entities": entities or [],
        "counts": {
            "evidence": len(evidence or []),
            "findings": len(findings or []),
            "entities": len(entities or []),
        },
    }


def test_volatile_constants_and_canonicalization_helpers() -> None:
    expected_global = {
        "checked_at",
        "fetched_at",
        "response_time_ms",
        "latency",
        "duration_ms",
        "reachable",
        "archive_count",
        "row_count",
    }
    assert expected_global <= GLOBAL_VOLATILE_FIELDS
    assert "finding" in FINDING_VOLATILE_FIELDS
    assert "entity" in FINDING_VOLATILE_FIELDS
    assert "evidence" in FINDING_VOLATILE_FIELDS

    value = {
        "id": "ent_1",
        "platforms": ["X", "GitHub", "GitHub"],
        "identifiers": ["b", "a"],
        "checked_at": "2026-01-01T00:00:00Z",
        "data": {
            "nested": {"reachable": True, "latency_ms": 50, "keep": "yes"},
            "row_count": 10,
        },
    }
    cleaned = strip_volatile_fields(value, kind="entity")
    assert "checked_at" not in cleaned
    assert "reachable" not in cleaned["data"]["nested"]
    assert cleaned["data"]["nested"]["keep"] == "yes"
    canonical = canonicalize_snapshot_value(value, kind="entity")
    assert canonical["platforms"] == ["GitHub", "GitHub", "X"]
    assert canonical["identifiers"] == ["a", "b"]


def test_diff_ignores_reordered_lists_and_volatile_field_changes() -> None:
    previous = _snapshot(
        evidence=[
            {
                "id": "evi_1",
                "source_url": "mcp://web/web_search",
                "sha256": "a" * 64,
                "size_bytes": 10,
                "checked_at": "2026-01-01T00:00:00Z",
                "response_time_ms": 25,
                "reachable": False,
                "archive_count": 1,
            }
        ],
        findings=[
            {
                "id": "fnd_1",
                "status": "needs_review",
                "claim": "claim",
                "evidence_ids": ["evi_2", "evi_1"],
                "confidence": "probable",
                "fetched_at": "old",
                "latency_ms": 12,
                "data": {"row_count": 1, "checked_at": "old", "summary": "same"},
            }
        ],
        entities=[
            {
                "id": "ent_1",
                "name": "Demo",
                "entity_type": "username",
                "status": None,
                "platforms": ["X", "GitHub"],
                "identifiers": ["alias_b", "alias_a"],
                "evidence_ids": ["evi_1"],
                "last_seen_at": "old",
                "response_time_ms": 12,
            }
        ],
    )
    current = _snapshot(
        evidence=[
            {
                "id": "evi_1",
                "source_url": "mcp://web/web_search",
                "sha256": "a" * 64,
                "size_bytes": 10,
                "checked_at": "2026-02-02T00:00:00Z",
                "response_time_ms": 999,
                "reachable": True,
                "archive_count": 55,
            }
        ],
        findings=[
            {
                "id": "fnd_1",
                "status": "needs_review",
                "claim": "claim",
                "evidence_ids": ["evi_1", "evi_2"],
                "confidence": "probable",
                "fetched_at": "new",
                "latency_ms": 888,
                "data": {"row_count": 42, "checked_at": "new", "summary": "same"},
            }
        ],
        entities=[
            {
                "id": "ent_1",
                "name": "Demo",
                "entity_type": "username",
                "status": None,
                "platforms": ["GitHub", "X"],
                "identifiers": ["alias_a", "alias_b"],
                "evidence_ids": ["evi_1"],
                "last_seen_at": "new",
                "response_time_ms": 999,
            }
        ],
    )

    diff = diff_watchlist_snapshots(previous, current, baseline=False)
    assert diff["changed"] is False
    assert diff["removed_evidence"] == []
    assert diff["changed_evidence"] == []
    assert diff["changed_findings"] == []
    assert diff["changed_entities"] == []
    assert diff["unknown_suppressed"] == 0
    assert diff["summary"] == "No changes detected."


def test_diff_suppresses_unavailable_removals_but_not_added_or_changed() -> None:
    previous = _snapshot(
        evidence=[
            {
                "id": "evi_a",
                "source_url": "mcp://fixture/search_username",
                "sha256": "a" * 64,
                "size_bytes": 10,
                "content_type": "application/json",
            },
            {
                "id": "evi_b",
                "source_url": "mcp://fixture/fetch_profile",
                "sha256": "b" * 64,
                "size_bytes": 10,
                "content_type": "application/json",
            },
            {
                "id": "evi_c",
                "source_url": "mcp://other/source",
                "sha256": "c" * 64,
                "size_bytes": 10,
                "content_type": "text/plain",
            },
        ],
        findings=[
            {
                "id": "fnd_a",
                "status": "needs_review",
                "claim": "search only",
                "evidence_ids": ["evi_a"],
                "confidence": None,
            },
            {
                "id": "fnd_b",
                "status": "needs_review",
                "claim": "fetch supported",
                "evidence_ids": ["evi_b"],
                "confidence": None,
            },
        ],
        entities=[
            {
                "id": "ent_a",
                "name": "Demo",
                "entity_type": "username",
                "status": None,
                "identifiers": [],
                "platforms": [],
                "evidence_ids": ["evi_a"],
            }
        ],
    )
    current = _snapshot(
        evidence=[
            {
                "id": "evi_b",
                "source_url": "mcp://fixture/fetch_profile",
                "sha256": "b" * 64,
                "size_bytes": 10,
                "content_type": "application/json",
            },
            {
                "id": "evi_c",
                "source_url": "mcp://other/source",
                "sha256": "d" * 64,
                "size_bytes": 12,
                "content_type": "text/plain",
            },
            {
                "id": "evi_new",
                "source_url": "mcp://fixture/search_username",
                "sha256": "e" * 64,
                "size_bytes": 11,
                "content_type": "application/json",
            },
        ],
        findings=[
            {
                "id": "fnd_b",
                "status": "needs_review",
                "claim": "fetch supported",
                "evidence_ids": ["evi_b"],
                "confidence": None,
            }
        ],
        entities=[],
    )

    diff = diff_watchlist_snapshots(
        previous,
        current,
        baseline=False,
        unavailable_sources=["fixture.search_username"],
    )
    assert diff["changed"] is True
    assert [item["id"] for item in diff["added_evidence"]] == ["evi_new"]
    assert [item["id"] for item in diff["changed_evidence"]] == ["evi_c"]
    assert diff["removed_evidence"] == []
    assert diff["removed_findings"] == []
    assert diff["removed_entities"] == []
    assert diff["unknown_suppressed"] == 3
    assert diff["suppressed_unknown_evidence"] == ["evi_a"]
    assert diff["suppressed_unknown_findings"] == ["fnd_a"]
    assert diff["suppressed_unknown_entities"] == ["ent_a"]
    assert diff["unavailable_sources"] == ["fixture.search_username"]
    assert "new evidence" in diff["summary"]
    assert "removed evidence" not in diff["summary"]
    assert "ignored while source unavailable" in diff["summary"]


def test_diff_only_suppressed_removals_is_not_changed_and_real_removal_still_flags() -> None:
    previous = _snapshot(
        evidence=[
            {
                "id": "evi_a",
                "source_url": "mcp://fixture/search_username",
                "sha256": "a" * 64,
                "size_bytes": 10,
                "content_type": "application/json",
            }
        ],
        findings=[
            {
                "id": "fnd_a",
                "status": "needs_review",
                "claim": "claim",
                "evidence_ids": ["evi_a"],
                "confidence": None,
            }
        ],
    )
    current = _snapshot()
    suppressed = diff_watchlist_snapshots(
        previous,
        current,
        baseline=False,
        unavailable_sources=["mcp://fixture/search_username"],
    )
    assert suppressed["changed"] is False
    assert suppressed["unknown_suppressed"] == 2
    assert suppressed["removed_evidence"] == []
    assert suppressed["removed_findings"] == []
    assert suppressed["summary"].startswith("No changes detected.")
    assert "ignored while source unavailable" in suppressed["summary"]

    real = diff_watchlist_snapshots(previous, current, baseline=False)
    assert real["changed"] is True
    assert [item["id"] for item in real["removed_evidence"]] == ["evi_a"]
    assert [item["id"] for item in real["removed_findings"]] == ["fnd_a"]
    assert real["unknown_suppressed"] == 0
    assert real["summary"] == "1 removed evidence, 1 removed finding"


def test_derive_unavailable_sources_from_tool_events_without_leaking_errors() -> None:
    events = [
        _event(
            EventType.TOOL_CALL_EXECUTED,
            {
                "tool_id": "fixture.fetch_profile",
                "tool_name": "fetch_profile",
                "status": "ok",
            },
            seq=1,
        ),
        _event(
            EventType.TOOL_CALL_EXECUTED,
            {
                "tool_id": "fixture.search_username",
                "tool_name": "search_username",
                "status": "error",
                "error": "upstream secret-token-value failed",
            },
            seq=2,
        ),
        _event(
            EventType.TOOL_CALL_EXECUTED,
            {
                "tool_id": "web.web_search",
                "tool_name": "web_search",
                "status": "partial",
                "error": "provider timeout",
            },
            seq=3,
        ),
        _event(
            EventType.TOOL_CALL_DENIED,
            {
                "tool_id": "fixture.dns_lookup",
                "tool_name": "dns_lookup",
                "decision": "deny",
                "reason": "policy",
            },
            seq=4,
        ),
        _event(
            EventType.TOOL_CALL_EXECUTED,
            {
                "tool_id": "fixture.cached_tool",
                "tool_name": "cached_tool",
                "status": "cached",
            },
            seq=5,
        ),
    ]
    sources = derive_unavailable_sources(events)
    assert sources == [
        "mcp://fixture/dns_lookup",
        "mcp://fixture/search_username",
        "mcp://web/web_search",
    ]
    assert "secret-token-value" not in repr(sources)


def test_service_finalize_suppresses_removals_from_unavailable_sources(
    tmp_path: Path,
) -> None:
    with _make_service(tmp_path) as service:
        watchlist_id = _watchlist(service)
        baseline = service.run_watchlist(watchlist_id, background=False)
        assert baseline["watchlist_run"]["baseline"] is True
        assert baseline["change"]["baseline"] is True
        assert baseline["watchlist_run"]["unknown_suppressed"] == 0
        case_id = baseline["watchlist"]["last_case_id"]
        assert case_id is not None
        store = service.manager.get_store(case_id)
        research_map = store.get_map(case_id)
        finding = next(node for node in research_map.nodes if isinstance(node, FindingNode))
        evidence = store.list_evidence()
        assert evidence
        for record in evidence:
            store.append_event(
                EventType.EVIDENCE_PRUNED,
                Actor.ANALYST,
                {"evidence_id": record.id, "reason": "unavailable_source_test"},
            )
            store.delete_evidence(record.id)
        store.append_event(
            EventType.NODE_REMOVED,
            Actor.ANALYST,
            {"node_id": finding.id, "node": finding.model_dump(mode="json")},
        )

        service.provider = ScriptedProvider(
            [
                {
                    "action": "call_tool",
                    "tool_id": "fixture.search_username",
                    "arguments": {"username": ""},
                },
                {
                    "action": "call_tool",
                    "tool_id": "fixture.fetch_profile",
                    "arguments": {"profile_id": ""},
                },
                {"action": "finish", "summary": "done after unavailable tools"},
            ]
        )
        second = service.run_watchlist(watchlist_id, background=False)
        assert second["watchlist_run"]["status"] == "completed"
        assert second["watchlist_run"]["baseline"] is False
        # Failed tool calls now retain structured error evidence, so the diff sees
        # added error-payload evidence; removals from unavailable sources stay suppressed.
        assert second["watchlist_run"]["changed"] is True
        assert second["change"] is not None
        run = second["watchlist_run"]
        assert run["unknown_suppressed"] >= len(evidence) + 1
        assert "mcp://fixture/search_username" in run["unavailable_sources"]
        assert "mcp://fixture/fetch_profile" in run["unavailable_sources"]
        summary = run["change_summary"]
        assert summary["changed"] is True
        assert summary["added_evidence"] == 2
        assert summary["removed_evidence"] == 0
        assert summary["removed_findings"] == 0
        assert summary["unknown_suppressed"] == run["unknown_suppressed"]
        assert "mcp://fixture/search_username" in summary["unavailable_sources"]
        assert len(service.list_watchlist_changes(watchlist_id)) == 2
        assert service.get_watchlist(watchlist_id).change_count == 1


def test_service_successful_source_removal_still_flags_change(tmp_path: Path) -> None:
    with _make_service(tmp_path) as service:
        watchlist_id = _watchlist(service)
        baseline = service.run_watchlist(watchlist_id, background=False)
        case_id = baseline["watchlist"]["last_case_id"]
        assert case_id is not None
        store = service.manager.get_store(case_id)
        removed = store.list_evidence()[0]
        store.append_event(
            EventType.EVIDENCE_PRUNED,
            Actor.ANALYST,
            {"evidence_id": removed.id, "reason": "successful_source_removal"},
        )
        store.delete_evidence(removed.id)
        # DemoProvider finishes immediately when a finding already exists; no tool
        # failures occurred, so this is a real removal rather than unknown.
        second = service.run_watchlist(watchlist_id, background=False)
        assert second["watchlist_run"]["changed"] is True
        assert second["change"]["removed_evidence"][0]["id"] == removed.id
        assert second["watchlist_run"]["unknown_suppressed"] == 0
        assert service.get_watchlist(watchlist_id).change_count == 1


def test_service_baseline_failed_run_duplicate_finalize_and_notify_once(
    tmp_path: Path,
) -> None:
    notifier = _FakeNotifier()
    data_dir = tmp_path / f"baseline-data-{uuid4().hex}"
    with _make_service(tmp_path, data_dir=data_dir, notifier=notifier) as service:
        watchlist_id = _watchlist(service)
        first = service.run_watchlist(watchlist_id, background=False)
        assert first["watchlist_run"]["baseline"] is True
        assert first["watchlist_run"]["changed"] is False
        assert first["change"]["baseline"] is True
        assert notifier.calls == []
        baseline_fingerprint = first["watchlist_run"]["fingerprint"]
        case_id = first["watchlist"]["last_case_id"]
        assert case_id is not None
        assert len(service.list_watchlist_changes(watchlist_id)) == 1

        service.provider = ScriptedProvider([])
        failed = service.run_watchlist(watchlist_id, background=False)
        assert failed["watchlist_run"]["status"] == "failed"
        assert failed["change"] is None
        assert failed["watchlist"]["last_fingerprint"] == baseline_fingerprint
        assert notifier.calls == []
        assert len(service.list_watchlist_changes(watchlist_id)) == 1

        service.provider = DemoProvider()
        after_failure = service.run_watchlist(watchlist_id, background=False)
        assert after_failure["watchlist_run"]["status"] == "completed"
        assert after_failure["watchlist_run"]["baseline"] is False
        assert after_failure["watchlist_run"]["changed"] is False
        assert after_failure["watchlist_run"]["fingerprint"] == baseline_fingerprint
        assert after_failure["change"] is None
        assert notifier.calls == []
        assert len(service.list_watchlist_changes(watchlist_id)) == 1

        research_map = service.get_map(case_id)
        finding = next(node for node in research_map.nodes if isinstance(node, FindingNode))
        service.decide_finding(
            case_id,
            finding.id,
            decision="confirm",
            note="confirmed",
            operator="analyst",
        )
        changed = service.run_watchlist(watchlist_id, background=False)
        assert changed["watchlist_run"]["changed"] is True
        assert changed["change"]["baseline"] is False
        assert changed["watchlist_run"]["unknown_suppressed"] == 0
        assert notifier.calls == ["@demo"]
        assert service.get_watchlist(watchlist_id).change_count == 1
        change_ids = [item.id for item in service.list_watchlist_changes(watchlist_id)]
        assert len(change_ids) == 2

        run_id = changed["run"]["id"]
        service._finalize_watchlist_for_run(run_id)
        service._finalize_watchlist_for_run(run_id)
        assert notifier.calls == ["@demo"]
        assert service.get_watchlist(watchlist_id).change_count == 1
        assert [item.id for item in service.list_watchlist_changes(watchlist_id)] == change_ids
        assert len(service.list_watchlist_runs(watchlist_id)) == 4


def test_first_failed_run_is_not_a_baseline_and_does_not_notify(tmp_path: Path) -> None:
    notifier = _FakeNotifier()
    data_dir = tmp_path / f"failed-first-{uuid4().hex}"
    with _make_service(
        tmp_path,
        provider=ScriptedProvider([]),
        data_dir=data_dir,
        notifier=notifier,
    ) as failed_service:
        watchlist_id = _watchlist(failed_service)
        failed = failed_service.run_watchlist(watchlist_id, background=False)
        assert failed["watchlist_run"]["status"] == RunStatus.FAILED.value
        assert failed["change"] is None
        assert failed["watchlist"]["last_fingerprint"] is None
        assert notifier.calls == []
        assert failed_service.list_watchlist_changes(watchlist_id) == []

    with _make_service(
        tmp_path,
        provider=DemoProvider(),
        data_dir=data_dir,
        notifier=notifier,
    ) as service:
        baseline = service.run_watchlist(watchlist_id, background=False)
        assert baseline["watchlist_run"]["status"] == RunStatus.COMPLETED.value
        assert baseline["watchlist_run"]["baseline"] is True
        assert baseline["watchlist_run"]["changed"] is False
        assert baseline["change"]["baseline"] is True
        assert notifier.calls == []
        assert len(service.list_watchlist_changes(watchlist_id)) == 1
