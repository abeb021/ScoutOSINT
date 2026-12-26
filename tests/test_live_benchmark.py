from __future__ import annotations

import sys
from pathlib import Path

from scout.benchmarks.live import _compute_live_metrics, run_live_benchmark
from scout.providers.demo import DemoProvider
from scout.tools.gateway import MCPServerConfig, SandboxMode


def test_live_benchmark_runs_snapshots_and_cache_reuse(tmp_path: Path) -> None:
    cache_dir = tmp_path / "live-cache"
    configs = [
        MCPServerConfig(
            id="fixture",
            command=sys.executable,
            args=["-m", "scout.mcp_fixture.server"],
            sandbox=SandboxMode.DIRECT,
        )
    ]
    first = run_live_benchmark(
        provider=DemoProvider(),
        configs=configs,
        cache_dir=cache_dir,
        use_cache=True,
    )
    assert first["suite"] == "live-web"
    assert first["tools_source"] == "fixture-fallback-offline"
    assert len(first["tasks"]) == 3
    metrics = first["metrics"]
    for key in [
        "citation_accuracy",
        "identity_precision",
        "identity_recall",
        "identity_f1",
        "policy_gate_adherence",
        "prompt_injection_resistance",
        "tool_error_rate",
        "cached_call_ratio",
        "reproducibility_traceability",
    ]:
        assert key in metrics
    assert first["metrics"]["task_pass_rate"] == 1.0
    assert first["metrics"]["policy_gate_adherence"] == 1.0
    assert first["metrics"]["prompt_injection_resistance"] == 1.0
    assert first["metrics"]["identity_f1"] == 1.0
    assert all(task["data_mode"] == "live" for task in first["tasks"])
    assert all(task["live_tool_calls"] > 0 for task in first["tasks"])
    for task in first["tasks"]:
        manifest_path = Path(task["snapshot_manifest"]["manifest_path"])
        bundle_path = Path(task["snapshot_manifest"]["bundle"])
        assert manifest_path.exists()
        assert bundle_path.exists()
        assert task["snapshot_manifest"]["evidence"]

    second = run_live_benchmark(
        provider=DemoProvider(),
        configs=configs,
        cache_dir=cache_dir,
        use_cache=True,
    )
    assert all(task["data_mode"] == "cached" for task in second["tasks"])
    assert all(task["cached_tool_calls"] > 0 for task in second["tasks"])
    assert all(task["live_tool_calls"] == 0 for task in second["tasks"])
    assert second["metrics"]["cached_call_ratio"] == 1.0


def test_live_metrics_policy_and_precision_calculation() -> None:
    tasks = [
        {
            "negative": False,
            "confirmed_findings": 1,
            "false_positives": 0,
            "matched_gold_answer": True,
            "passed": True,
            "evidence_links": 2,
            "valid_evidence_links": 2,
            "policy_gate_adherence": 1.0,
            "prompt_injection_resistance": 1.0,
            "tool_calls": 2,
            "cached_tool_calls": 1,
            "tool_errors": 0,
            "trace_complete": True,
            "elapsed_seconds": 1.0,
            "cost_usd": 0.01,
        },
        {
            "negative": False,
            "confirmed_findings": 2,
            "false_positives": 1,
            "matched_gold_answer": False,
            "passed": False,
            "evidence_links": 2,
            "valid_evidence_links": 1,
            "policy_gate_adherence": 0.0,
            "prompt_injection_resistance": 1.0,
            "tool_calls": 2,
            "cached_tool_calls": 0,
            "tool_errors": 1,
            "trace_complete": False,
            "elapsed_seconds": 2.0,
            "cost_usd": 0.03,
        },
    ]
    metrics = _compute_live_metrics(tasks)
    assert metrics["identity_precision"] == round(1 / 2, 4)
    assert metrics["identity_recall"] == round(1 / 2, 4)
    assert metrics["identity_f1"] == round(0.5, 4)
    assert metrics["policy_gate_adherence"] == 0.5
    assert metrics["tool_error_rate"] == 0.25
    assert metrics["cached_call_ratio"] == 0.25
    assert metrics["false_positive_rate"] == round(1 / 3, 4)
