import { api, esc, fmtTime, isRenderUnchanged, state, toast } from "./core.js";

function bindBenchmarkRetry(container) {
  const retry = container.querySelector("#retry-benchmark-btn");
  if (!retry) return;
  retry.addEventListener("click", () => {
    if (state.benchmarkErrorKind === "live") void runLiveBenchmark();
    else if (state.benchmarkErrorKind === "run") void runBenchmark();
    else void loadBenchmark();
  });
}

function renderBenchmark() {
  const container = document.getElementById("benchmark-body");
  if (!container) return;
  container.removeAttribute("aria-busy");
  const errorKind = state.benchmarkErrorKind || "";
  if (isRenderUnchanged("benchmark", JSON.stringify([state.benchmarkAvailable, state.benchmark, state.benchmarkError || "", errorKind]))) return;
  const errorTitle = errorKind === "run"
    ? "Could not run benchmark"
    : errorKind === "live"
      ? "Could not run live benchmark"
      : "Could not load benchmark";
  const errorBlock = state.benchmarkError
    ? `<div class="empty-note" role="alert">${esc(errorTitle)}: ${esc(state.benchmarkError)}<br><button type="button" class="btn btn-ghost btn-sm" id="retry-benchmark-btn">Retry</button></div>`
    : "";
  const hasResult = Boolean(state.benchmarkAvailable && state.benchmark);
  if (!hasResult) {
    container.innerHTML = errorBlock || `<div class="empty-note">No benchmark results yet.</div>`;
    bindBenchmarkRetry(container);
    return;
  }
  const staleBlock = state.benchmarkError
    ? `<div class="empty-note" role="status">Stale result: showing the previous benchmark because the latest request failed.</div>`
    : "";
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
    adversarial_check_pass_rate: "Adversarial check rate",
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
  const rows = (result.tasks || []).filter(Boolean).map((task) => {
    const elapsed = task.elapsed_seconds ?? "—";
    const cost = task.cost_usd ?? "—";
    return `
    <tr>
      <td class="mono">${esc(task.id)}<br><span class="muted">${esc(task.playbook || "")}</span></td>
      <td>${esc(task.selector)}${task.negative ? ` <span class="muted small">negative</span>` : ""}</td>
      <td class="${task.passed ? "pass" : "fail"}">${task.passed ? "Pass" : "Fail"}</td>
      <td>${esc(task.run_status)}</td>
      <td>${esc(task.confirmed_findings)}</td>
      <td>${esc(task.false_positives)}</td>
      <td>${esc(task.citation_accuracy)}</td>
      <td>${task.event_chain_valid ? "valid" : "invalid"}</td>
      <td>${esc(task.replay_steps)}</td>
      <td>${esc(task.tool_calls)}</td>
      ${liveSuite ? `<td><span class="live-badge">${esc(task.data_mode || "live")}</span></td><td>${esc(task.cached_tool_calls)}/${esc(task.live_tool_calls)}</td><td>${esc(task.policy_gate_adherence)}</td><td>${esc(task.prompt_injection_resistance)}</td>` : ""}
      <td>${esc(elapsed)}${task.elapsed_seconds === null || task.elapsed_seconds === undefined ? "" : "s"}</td>
      <td>${esc(cost)}</td>
    </tr>
  `;
  }).join("");
  container.innerHTML = `
    ${errorBlock}
    ${staleBlock}
    <div class="row wrap gap-sm" style="margin-bottom:14px">
      <span class="muted small">${esc(liveSuite ? "live-web" : result.benchmark || "benchmark")}</span>
      <span class="muted small">v${esc(result.version || "—")}</span>
      <span class="muted small">${esc(result.tools_source || result.benchmark || "hermetic")}</span>
      <span class="muted small">generated ${esc(fmtTime(result.generated_at))}</span>
    </div>
    <div class="metrics-grid">${metricCards}</div>
    <h3>Tasks</h3>
    <div class="data-table-wrap">
      <table class="data-table">
        <caption class="sr-only">Benchmark task results</caption>
        <thead><tr><th scope="col">Task</th><th scope="col">Selector</th><th scope="col">Result</th><th scope="col">Run</th><th scope="col">Findings</th><th scope="col">FP</th><th scope="col">Citation</th><th scope="col">Chain</th><th scope="col">Steps</th><th scope="col">Tools</th>${liveSuite ? `<th scope="col">Data mode</th><th scope="col">Cached/Live</th><th scope="col">Policy</th><th scope="col">Injection</th>` : ""}<th scope="col">Time</th><th scope="col">Cost</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <h3 class="mt">Methodology</h3>
    <p class="muted small">${esc(result.methodology || "")}</p>
  `;
  bindBenchmarkRetry(container);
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
    state.benchmarkError = "";
    state.benchmarkErrorKind = "";
    renderBenchmark();
  } catch (error) {
    state.benchmarkError = (error && error.message) ? String(error.message) : "Could not load benchmark";
    state.benchmarkErrorKind = "load";
    renderBenchmark();
    toast(error.message, true);
  }
}

async function runBenchmark() {
  const button = document.getElementById("run-benchmark-btn");
  const body = document.getElementById("benchmark-body");
  if (button) {
    button.disabled = true;
    button.textContent = "Running…";
  }
  body?.setAttribute("aria-busy", "true");
  try {
    state.benchmark = await api("/api/benchmarks/run", { method: "POST" });
    state.benchmarkAvailable = true;
    state.benchmarkError = "";
    state.benchmarkErrorKind = "";
    renderBenchmark();
    toast("Benchmark completed");
  } catch (error) {
    body?.removeAttribute("aria-busy");
    state.benchmarkError = (error && error.message) ? String(error.message) : "Benchmark failed";
    state.benchmarkErrorKind = "run";
    renderBenchmark();
    toast(error.message, true);
  } finally {
    if (button) {
      button.disabled = false;
      button.textContent = "Run benchmark";
    }
  }
}

async function runLiveBenchmark() {
  const button = document.getElementById("run-live-benchmark-btn");
  const body = document.getElementById("benchmark-body");
  if (button) {
    button.disabled = true;
    button.textContent = "Running…";
  }
  body?.setAttribute("aria-busy", "true");
  try {
    state.benchmark = await api("/api/benchmarks/live/run", { method: "POST" });
    state.benchmarkAvailable = true;
    state.benchmarkSuite = "live";
    state.benchmarkError = "";
    state.benchmarkErrorKind = "";
    renderBenchmark();
    toast("Live-web benchmark completed");
  } catch (error) {
    body?.removeAttribute("aria-busy");
    state.benchmarkError = (error && error.message) ? String(error.message) : "Live benchmark failed";
    state.benchmarkErrorKind = "live";
    renderBenchmark();
    toast(error.message, true);
  } finally {
    if (button) {
      button.disabled = false;
      button.textContent = "Run live benchmark";
    }
  }
}

// ------------------------------------------------------------------ UI plumbing

export { renderBenchmark, loadBenchmark, runBenchmark, runLiveBenchmark };
