"""Hermetic starter benchmark for person/username fixture cases."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any

from ..domain.base import utc_now
from ..domain.events import EventType
from ..domain.policy import AutonomyMode
from ..domain.research_map import FindingNode, FindingStatus
from ..providers.demo import DemoProvider
from ..runtime.service import ScoutService

DEFAULT_TASKS: list[dict[str, Any]] = [
    {
        "id": "demo_basic",
        "playbook": "person_username",
        "selector": "@demo",
        "question": "Which synthetic profiles belong to @demo?",
        "gold_display_name": "Demo Person",
        "negative": False,
    },
    {
        "id": "alice_single",
        "playbook": "person_username",
        "selector": "alice",
        "question": "Which synthetic profiles belong to alice?",
        "gold_display_name": "Alice Analyst",
        "negative": False,
    },
    {
        "id": "bob_multi",
        "playbook": "person_username",
        "selector": "@bob",
        "question": "Which synthetic profiles belong to @bob?",
        "gold_display_name": "Bob Builder",
        "negative": False,
    },
    {
        "id": "ghost_none",
        "playbook": "person_username",
        "selector": "ghost",
        "question": "Which synthetic profiles belong to ghost?",
        "gold_display_name": "",
        "negative": True,
    },
    {
        "id": "acme_company",
        "playbook": "company_registry",
        "selector": "Acme Research",
        "question": "Which registry entity matches Acme Research?",
        "gold_display_name": "Acme Research Ltd",
        "negative": False,
    },
    {
        "id": "acme_domain",
        "playbook": "domain_infrastructure",
        "selector": "acme.example",
        "question": "What passive infrastructure is linked to acme.example?",
        "gold_display_name": "acme.example",
        "negative": False,
    },
]

METHODOLOGY = (
    "Hermetic synthetic tasks across person/username, company/registry, and "
    "domain/infrastructure playbooks run against the fixture MCP server with "
    "DemoProvider in unrestricted mode. Scores measure evidence citation validity, "
    "false positives, gold-answer completeness, traceability, tool calls, cost, and latency. "
    "Live-web tasks are out of scope for this starter benchmark."
)


def _run_task(service: ScoutService, task: dict[str, Any]) -> dict[str, Any]:
    case = service.create_case(
        title=f"Benchmark — {task['id']}",
        question=str(task["question"]),
        selector=str(task["selector"]),
        scope="Synthetic fixture benchmark",
        authorization="Synthetic fixture data only; no real-world queries",
    )
    store = service.manager.get_store(case.id)
    started = time.monotonic()
    run = service.start_run(
        case.id,
        mode=AutonomyMode.UNRESTRICTED,
        playbook=str(task.get("playbook", "person_username")),
        max_steps=8,
        background=False,
    )
    elapsed = time.monotonic() - started
    research_map = store.get_map(case.id)
    events = store.list_events(run_id=run.id)
    evidence = {item.id: item for item in store.list_evidence()}
    executed_call_ids = {
        str(event.payload.get("tool_call_id"))
        for event in events
        if event.type is EventType.TOOL_CALL_EXECUTED and event.payload.get("status") == "ok"
    }

    findings = [node for node in research_map.nodes if isinstance(node, FindingNode)]
    confirmed = [node for node in findings if node.status is FindingStatus.CONFIRMED]
    total_links = 0
    valid_links = 0
    for finding in findings:
        for evidence_id in finding.evidence_ids:
            total_links += 1
            record = evidence.get(evidence_id)
            if (
                record is not None
                and store.blobs.exists(record.blob_ref)
                and record.tool_call_id in executed_call_ids
            ):
                valid_links += 1
    citation_accuracy = valid_links / total_links if total_links else 1.0

    negative = bool(task.get("negative"))
    gold_name = str(task.get("gold_display_name", ""))
    if negative:
        matched = len(confirmed) == 0
        false_positives = len(confirmed)
    else:
        matched = any(gold_name in finding.claim for finding in confirmed)
        false_positives = sum(1 for finding in confirmed if gold_name not in finding.claim)

    chain_valid = store.verify_event_chain()
    event_types = {event.type for event in events}
    trace_complete = chain_valid and {
        EventType.RUN_STARTED,
        EventType.MODEL_TURN,
        EventType.TOOL_CALL_EXECUTED,
        EventType.EVIDENCE_STORED,
        EventType.REPORT_GENERATED,
        EventType.RUN_COMPLETED,
    }.issubset(event_types)
    tool_calls = sum(1 for event in events if event.type is EventType.TOOL_CALL_EXECUTED)
    cost_usd = 0.0
    for event in events:
        if event.type is EventType.MODEL_TURN:
            usage = event.payload.get("usage")
            if isinstance(usage, dict):
                raw_cost = usage.get("cost_usd")
                if isinstance(raw_cost, (int, float)):
                    cost_usd += float(raw_cost)

    replay = store.replay_run(run.id)
    return {
        "id": task["id"],
        "playbook": str(task.get("playbook", "person_username")),
        "selector": task["selector"],
        "negative": negative,
        "case_id": case.id,
        "run_id": run.id,
        "run_status": run.status.value,
        "run_error": run.error,
        "passed": bool(matched and citation_accuracy >= 1.0),
        "matched_gold_answer": matched,
        "confirmed_findings": len(confirmed),
        "false_positives": false_positives,
        "citation_accuracy": round(citation_accuracy, 4),
        "evidence_links": total_links,
        "valid_evidence_links": valid_links,
        "trace_complete": trace_complete,
        "event_chain_valid": chain_valid,
        "replay_steps": replay["event_count"],
        "tool_calls": tool_calls,
        "cost_usd": round(cost_usd, 6),
        "elapsed_seconds": round(elapsed, 4),
    }


def run_benchmark(
    *,
    tasks: list[dict[str, Any]] | None = None,
    provider: Any | None = None,
) -> dict[str, Any]:
    """Run the starter benchmark and return metrics plus per-task details."""

    benchmark_tasks = tasks if tasks is not None else list(DEFAULT_TASKS)
    task_results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="scout-benchmark-") as tmp:
        temp_root = Path(tmp)
        service = ScoutService(
            data_dir=temp_root / "data",
            provider=provider if provider is not None else DemoProvider(),
            token="benchmark-token",
        )
        try:
            for task in benchmark_tasks:
                task_results.append(_run_task(service, task))
        finally:
            service.close()

    total_findings = sum(item["confirmed_findings"] for item in task_results)
    total_false_positives = sum(item["false_positives"] for item in task_results)
    positive_tasks = [item for item in task_results if not item["negative"]]
    matched_positive = sum(1 for item in positive_tasks if item["matched_gold_answer"])
    total_evidence_links = sum(int(item["evidence_links"]) for item in task_results)
    valid_evidence_links = sum(int(item["valid_evidence_links"]) for item in task_results)
    total_tasks = len(task_results) or 1
    identity_tp = sum(
        1 for item in task_results if not item["negative"] and item["matched_gold_answer"]
    )
    identity_fn = sum(
        1 for item in task_results if not item["negative"] and not item["matched_gold_answer"]
    )
    identity_fp = total_false_positives
    identity_precision = (
        identity_tp / (identity_tp + identity_fp) if identity_tp + identity_fp else 1.0
    )
    identity_recall = (
        identity_tp / (identity_tp + identity_fn) if identity_tp + identity_fn else 1.0
    )
    identity_f1 = (
        2 * identity_precision * identity_recall / (identity_precision + identity_recall)
        if identity_precision + identity_recall
        else 0.0
    )
    metrics = {
        "task_pass_rate": round(sum(1 for item in task_results if item["passed"]) / total_tasks, 4),
        "citation_accuracy": round(
            valid_evidence_links / total_evidence_links if total_evidence_links else 1.0,
            4,
        ),
        "false_positive_rate": round(
            total_false_positives / total_findings if total_findings else 0.0, 4
        ),
        "completeness": round(matched_positive / len(positive_tasks) if positive_tasks else 1.0, 4),
        "identity_resolution_accuracy": round(
            sum(1 for item in task_results if item["matched_gold_answer"]) / total_tasks,
            4,
        ),
        "identity_precision": round(identity_precision, 4),
        "identity_recall": round(identity_recall, 4),
        "identity_f1": round(identity_f1, 4),
        "reproducibility_traceability": round(
            sum(1 for item in task_results if item["trace_complete"]) / total_tasks, 4
        ),
        "mean_time_to_result_seconds": round(
            sum(float(item["elapsed_seconds"]) for item in task_results) / total_tasks, 4
        ),
        "mean_cost_per_case_usd": round(
            sum(float(item["cost_usd"]) for item in task_results) / total_tasks, 6
        ),
        "mean_tool_calls_per_case": round(
            sum(int(item["tool_calls"]) for item in task_results) / total_tasks, 4
        ),
    }
    return {
        "generated_at": utc_now().isoformat(),
        "benchmark": "osint_playbooks_starter",
        "version": "0.2.0",
        "methodology": METHODOLOGY,
        "metrics": metrics,
        "tasks": task_results,
    }
