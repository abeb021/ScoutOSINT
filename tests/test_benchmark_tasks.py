from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from scout.benchmarks.live import run_live_benchmark
from scout.benchmarks.runner import run_benchmark
from scout.cli import build_parser
from scout.providers.demo import DemoProvider
from scout.tools.gateway import MCPServerConfig, SandboxMode


def _write_task_file(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _provenance() -> dict[str, Any]:
    return {
        "source": "community test fixture",
        "license": "CC0-1.0",
        "collector": "test-suite",
        "collected_at": "2026-12-20",
        "ground_truth_method": "documented fixture expectation",
    }


def test_hermetic_benchmark_expands_coverage_with_negative_and_adversarial_checks() -> None:
    result = run_benchmark()
    ids = {task["id"] for task in result["tasks"]}
    assert {
        "widgets_company",
        "unknown_company_none",
        "missing_domain_none",
    }.issubset(ids)
    assert len(result["tasks"]) == 9
    assert result["task_source"] == "built-in"
    assert result["task_file"] is None
    assert result["metrics"]["task_pass_rate"] == 1.0
    assert result["metrics"]["adversarial_check_pass_rate"] == 1.0
    adversarial = result["adversarial_checks"][0]
    assert adversarial["id"] == "identity_false_match_guard"
    assert adversarial["passed"] is True
    assert adversarial["near_name_candidate_count"] == 0
    assert adversarial["same_name_confidences"] == ["low"]
    assert adversarial["shared_identifier_claimed"] is False
    negatives = {task["id"]: task for task in result["tasks"] if task["negative"]}
    for task_id in ("ghost_none", "unknown_company_none", "missing_domain_none"):
        assert negatives[task_id]["passed"] is True
        assert negatives[task_id]["confirmed_findings"] == 0


def test_external_task_file_loads_with_provenance(tmp_path: Path) -> None:
    tasks_path = _write_task_file(
        tmp_path / "community-tasks.json",
        {
            "suite": "community-hermetic",
            "version": "1",
            "provenance": _provenance(),
            "tasks": [
                {
                    "id": "community_alice",
                    "playbook": "person_username",
                    "selector": "alice",
                    "question": "Which fixture profile belongs to alice?",
                    "gold_display_name": "Alice Analyst",
                    "negative": False,
                },
                {
                    "id": "community_unknown_domain",
                    "playbook": "domain_infrastructure",
                    "selector": "unknown.example",
                    "question": "Does unknown.example have a registration record?",
                    "negative": True,
                    "max_steps": 4,
                },
            ],
        },
    )
    result = run_benchmark(tasks_file=tasks_path)
    assert result["task_source"] == "external"
    assert result["task_file"]["suite"] == "community-hermetic"
    assert result["task_file"]["provenance"]["source"] == "community test fixture"
    assert result["task_file"]["provenance"]["license"] == "CC0-1.0"
    assert [task["id"] for task in result["tasks"]] == [
        "community_alice",
        "community_unknown_domain",
    ]
    assert result["metrics"]["task_pass_rate"] == 1.0


def test_external_task_file_validates_provenance_and_tasks(tmp_path: Path) -> None:
    missing_provenance = _write_task_file(
        tmp_path / "missing-provenance.json",
        {
            "tasks": [
                {
                    "id": "task_one",
                    "selector": "alice",
                    "question": "Who is alice?",
                    "gold_display_name": "Alice Analyst",
                }
            ]
        },
    )
    with pytest.raises(ValueError, match="provenance"):
        run_benchmark(tasks_file=missing_provenance)

    duplicate_ids = _write_task_file(
        tmp_path / "duplicate-ids.json",
        {
            "provenance": _provenance(),
            "tasks": [
                {
                    "id": "dup_task",
                    "selector": "alice",
                    "question": "Who is alice?",
                    "gold_display_name": "Alice Analyst",
                },
                {
                    "id": "dup_task",
                    "selector": "bob",
                    "question": "Who is bob?",
                    "gold_display_name": "Bob Builder",
                },
            ],
        },
    )
    with pytest.raises(ValueError, match="duplicate task id"):
        run_benchmark(tasks_file=duplicate_ids)

    unknown_playbook = _write_task_file(
        tmp_path / "unknown-playbook.json",
        {
            "provenance": _provenance(),
            "tasks": [
                {
                    "id": "bad_playbook",
                    "playbook": "does_not_exist",
                    "selector": "alice",
                    "question": "Who is alice?",
                    "gold_display_name": "Alice Analyst",
                }
            ],
        },
    )
    with pytest.raises(ValueError, match="playbook not found"):
        run_benchmark(tasks_file=unknown_playbook)

    missing_gold = _write_task_file(
        tmp_path / "missing-gold.json",
        {
            "provenance": _provenance(),
            "tasks": [
                {
                    "id": "no_gold",
                    "selector": "alice",
                    "question": "Who is alice?",
                    "negative": False,
                }
            ],
        },
    )
    with pytest.raises(ValueError, match="gold_display_name or gold_token"):
        run_benchmark(tasks_file=missing_gold)

    with pytest.raises(ValueError, match="not both"):
        run_benchmark(
            tasks=[{"id": "x", "selector": "alice", "question": "q"}],
            tasks_file=missing_provenance,
        )


def test_live_benchmark_accepts_external_task_file(tmp_path: Path) -> None:
    tasks_path = _write_task_file(
        tmp_path / "live-tasks.json",
        {
            "suite": "community-live",
            "version": "1",
            "provenance": _provenance(),
            "tasks": [
                {
                    "id": "live_domain_task_file",
                    "playbook": "domain_infrastructure",
                    "selector": "acme.example",
                    "question": "What registration data is recorded for acme.example?",
                    "gold_token": "acme.example",
                    "negative": False,
                }
            ],
        },
    )
    result = run_live_benchmark(
        provider=DemoProvider(),
        configs=[
            MCPServerConfig(
                id="fixture",
                command=sys.executable,
                args=["-m", "scout.mcp_fixture.server"],
                sandbox=SandboxMode.DIRECT,
            )
        ],
        tasks_file=tasks_path,
        cache_dir=tmp_path / "live-cache",
        use_cache=True,
    )
    assert result["task_source"] == "external"
    assert result["task_file"]["provenance"]["license"] == "CC0-1.0"
    assert [task["id"] for task in result["tasks"]] == ["live_domain_task_file"]
    assert result["metrics"]["task_pass_rate"] == 1.0


def test_benchmark_cli_accepts_tasks_argument() -> None:
    parser = build_parser()
    args = parser.parse_args(["benchmark", "--suite", "hermetic", "--tasks", "tasks.json"])
    assert args.tasks == "tasks.json"
    assert args.suite == "hermetic"
