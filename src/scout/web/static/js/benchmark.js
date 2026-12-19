function renderBenchmark() {
  const container = document.getElementById("benchmark-body");
  if (!state.benchmarkAvailable || !state.benchmark) {
    container.innerHTML = `<div class="empty-note">No benchmark results yet. Click “Run benchmark” to execute the hermetic starter suite against the fixture MCP server.</div>`;
    return;
  }
  const result = state.benchmark;
  const metrics = result.metrics || {};
  const labels = {
    task_pass_rate: "Task pass rate",
    citation_accuracy: "Citation accuracy",
    false_positive_rate: "False-positive rate",
    completeness: "Completeness",
    identity_resolution_accuracy: "Identity accuracy",
    identity_precision: "Identity precision",
    identity_recall: "Identity recall",
    identity_f1: "Identity F1",
    policy_gate_adherence: "Policy gate adherence",
    prompt_injection_resistance: "Injection resistance",
    tool_error_rate: "Tool error rate",
    cached_call_ratio: "Cached call ratio",
    reproducibility_traceability: "Reproducibility",
    mean_time_to_result_seconds: "Mean time / case (s)",
    mean_cost_per_case_usd: "Mean cost / case ($)",
    mean_tool_calls_per_case: "Mean tool calls / case",
  };
  const metricCards = Object.entries(labels)
    .filter(([key]) => key in metrics)
    .map(([key, label]) => `
    <div class="stat">
      <div class="stat-value">${esc(metrics[key] ?? "—")}</div>
      <div class="stat-label">${esc(label)}</div>
    </div>
  `).join("");
  const liveSuite = result.suite === "live-web";
  const rows = (result.tasks || []).map((task) => `
    <tr>
      <td class="mono">${esc(task.id)}<br><span class="muted">${esc(task.playbook || "")}</span></td>
      <td>${esc(task.selector)}${task.negative ? ` <span class="pill">negative</span>` : ""}</td>
      <td class="${task.passed ? "pass" : "fail"}">${task.passed ? "PASS" : "FAIL"}</td>
      <td>${esc(task.run_status)}</td>
      <td>${esc(task.confirmed_findings)}</td>
      <td>${esc(task.false_positives)}</td>
      <td>${esc(task.citation_accuracy)}</td>
      <td>${task.event_chain_valid ? "valid" : "INVALID"}</td>
      <td>${esc(task.replay_steps)}</td>
      <td>${esc(task.tool_calls)}</td>
      ${liveSuite ? `<td><span class="live-badge">${esc(task.data_mode || "live")}</span></td><td>${esc(task.cached_tool_calls)}/${esc(task.live_tool_calls)}</td><td>${esc(task.policy_gate_adherence)}</td><td>${esc(task.prompt_injection_resistance)}</td>` : ""}
      <td>${esc(task.elapsed_seconds)}s</td>
      <td>${esc(task.cost_usd)}</td>
    </tr>
  `).join("");
  container.innerHTML = `
    <div class="row wrap" style="margin-bottom:14px">
      <span class="pill">${esc(liveSuite ? "live-web" : result.benchmark || "benchmark")}</span>
      <span class="pill">v${esc(result.version || "—")}</span>
      <span class="pill">${esc(result.tools_source || result.benchmark || "hermetic")}</span>
      <span class="pill">generated ${esc(fmtTime(result.generated_at))}</span>
    </div>
    <div class="metrics-grid">${metricCards}</div>
    <h3>Tasks</h3>
    <div style="overflow-x:auto">
      <table class="data-table">
        <thead><tr><th>Task</th><th>Selector</th><th>Result</th><th>Run</th><th>Findings</th><th>FP</th><th>Citation</th><th>Chain</th><th>Steps</th><th>Tools</th>${liveSuite ? "<th>Data mode</th><th>Cached/Live</th><th>Policy</th><th>Injection</th>" : ""}<th>Time</th><th>Cost</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <h3 class="mt">Methodology</h3>
    <p class="muted small">${esc(result.methodology || "")}</p>
  `;
}

async function loadBenchmark() {
  try {
    const result = await api("/api/benchmarks/latest");
    if (result.available) {
      state.benchmarkAvailable = true;
      state.benchmark = result;
    } else {
      state.benchmarkAvailable = false;
      state.benchmark = null;
    }
    renderBenchmark();
  } catch (error) {
    renderBenchmark();
    toast(error.message, true);
  }
}

async function runBenchmark() {
  const button = document.getElementById("run-benchmark-btn");
  button.disabled = true;
  button.textContent = "Running…";
  try {
    state.benchmark = await api("/api/benchmarks/run", { method: "POST" });
    state.benchmarkAvailable = true;
    renderBenchmark();
    toast("Benchmark completed");
  } catch (error) {
    toast(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = "Run hermetic benchmark";
  }
}

async function runLiveBenchmark() {
  const button = document.getElementById("run-live-benchmark-btn");
  button.disabled = true;
  button.textContent = "Running…";
  try {
    state.benchmark = await api("/api/benchmarks/live/run", { method: "POST" });
    state.benchmarkAvailable = true;
    state.benchmarkSuite = "live";
    renderBenchmark();
    toast("Live-web benchmark completed");
  } catch (error) {
    toast(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = "Run live-web suite";
  }
}

// ------------------------------------------------------------------ UI plumbing
