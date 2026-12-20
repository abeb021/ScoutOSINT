function renderRuns() {
  const list = document.getElementById("run-list");
  if (!state.runs.length) {
    list.innerHTML = `<div class="empty-note">No runs yet. Start a run from the case header.</div>`;
  } else {
    list.innerHTML = state.runs.map((run) => {
      const canPause = ["running", "awaiting_approval"].includes(run.status);
      const canResume = ["paused", "awaiting_approval"].includes(run.status);
      const canCancel = !["completed", "failed", "cancelled"].includes(run.status);
      const buttons = [];
      if (canResume) buttons.push(`<button class="btn btn-green btn-sm" data-resume="${esc(run.id)}">Resume</button>`);
      if (canPause) buttons.push(`<button class="btn btn-amber btn-sm" data-pause="${esc(run.id)}">Pause</button>`);
      if (canCancel) buttons.push(`<button class="btn btn-danger btn-sm" data-cancel="${esc(run.id)}">Cancel</button>`);
      buttons.push(`<button class="btn btn-ghost btn-sm" data-replay="${esc(run.id)}">Inspect / replay</button>`);
      buttons.push(`<button class="btn btn-ghost btn-sm" data-fork="${esc(run.id)}">Fork branch</button>`);
      if (run.branch_id) buttons.push(`<button class="btn btn-ghost btn-sm" data-merge="${esc(run.id)}">Merge branch</button>`);
      return `
        <div class="run-item">
          <div class="run-item-head">
            <div>
              <div class="run-id">${esc(run.id)}</div>
              <div class="item-card-meta">
                <span class="pill status-${esc(run.status)}">${esc(run.status)}</span>
                mode ${esc(run.mode)} · playbook ${esc(run.playbook)} · max ${run.max_steps} steps
                · provider ${esc(typeof providerLabelForRun === "function" ? (providerLabelForRun(run) || "—") : `${run.provider_name || "—"}/${run.model_name || "—"}`)}
                ${run.branch_id ? ` · branch <span class="mono">${esc(run.branch_id)}</span>` : ""}
                ${run.parent_run_id ? ` · parent <span class="mono">${esc(run.parent_run_id)}</span>` : ""}
              </div>
              <div class="item-card-meta">created ${esc(fmtTime(run.created_at))}${run.ended_at ? ` · ended ${esc(fmtTime(run.ended_at))}` : ""}</div>
              ${run.error ? `<div class="fail" style="margin-top:5px">${esc(run.error)}</div>` : ""}
            </div>
            <div class="row wrap gap-sm">${buttons.join("")}</div>
          </div>
        </div>
      `;
    }).join("");
    list.querySelectorAll("[data-pause]").forEach((btn) => btn.addEventListener("click", () => runAction(btn.dataset.pause, "pause")));
    list.querySelectorAll("[data-resume]").forEach((btn) => btn.addEventListener("click", () => runAction(btn.dataset.resume, "resume")));
    list.querySelectorAll("[data-cancel]").forEach((btn) => btn.addEventListener("click", () => runAction(btn.dataset.cancel, "cancel")));
    list.querySelectorAll("[data-replay]").forEach((btn) => btn.addEventListener("click", () => inspectRun(btn.dataset.replay)));
    list.querySelectorAll("[data-fork]").forEach((btn) => btn.addEventListener("click", () => forkRun(btn.dataset.fork)));
    list.querySelectorAll("[data-merge]").forEach((btn) => btn.addEventListener("click", () => mergeRun(btn.dataset.merge)));
  }
  renderReplay();
}

function renderReplay() {
  const panel = document.getElementById("replay-panel");
  if (!state.replay) {
    panel.classList.add("hidden");
    return;
  }
  panel.classList.remove("hidden");
  const replay = state.replay;
  document.getElementById("replay-title").textContent = `Run ${replay.run_id}`;
  document.getElementById("replay-summary").innerHTML = `
    <span class="pill ${replay.chain_valid ? "pass" : "fail"}">chain ${replay.chain_valid ? "valid" : "INVALID"}</span>
    <span class="pill">${replay.event_count} events</span>
    ${replay.run ? `<span class="pill status-${esc(replay.run.status)}">${esc(replay.run.status)}</span>` : ""}
    ${replay.run ? `<span class="pill">mode ${esc(replay.run.mode)}</span>` : ""}
  `;
  document.getElementById("replay-steps").innerHTML = replay.steps.map((step) => `
    <div class="timeline-item">
      <div class="timeline-seq">#${step.seq}</div>
      <div class="timeline-type">${esc(step.type)}<br><span class="muted">${esc(step.actor)}</span></div>
      <div class="timeline-body">${esc(fmtTime(step.timestamp))}
${esc(JSON.stringify(step.payload, null, 2))}</div>
    </div>
  `).join("");
}

async function startRun() {
  if (!state.activeCaseId) return;
  const button = document.getElementById("start-run-btn");
  if (button) button.disabled = true;
  try {
    const run = await api(`/api/cases/${state.activeCaseId}/runs`, {
      method: "POST",
      body: readRunOptions(),
    });
    toast(`Run started: ${run.id}`);
    await refreshCaseData(false);
    if (hasActiveRun()) schedulePoll();
  } catch (error) {
    toast(error.message, true);
  } finally {
    if (button) button.disabled = false;
    updateComposerState();
  }
}

async function runAction(runId, action) {
  try {
    await api(`/api/cases/${state.activeCaseId}/runs/${runId}/${action}`, { method: "POST" });
    toast(`Run ${action} requested`);
    await refreshCaseData(false);
    if (action === "resume") schedulePoll();
  } catch (error) {
    toast(error.message, true);
  }
}

async function forkRun(runId) {
  try {
    const run = await api(`/api/cases/${state.activeCaseId}/runs/${runId}/fork`, {
      method: "POST",
      body: {},
    });
    toast(`Branch forked: ${run.branch_id}. Click Resume to run it in parallel.`);
    await refreshCaseData(false);
  } catch (error) {
    toast(error.message, true);
  }
}

async function mergeRun(runId) {
  try {
    const result = await api(`/api/cases/${state.activeCaseId}/runs/${runId}/merge`, {
      method: "POST",
    });
    toast(
      `Branch merged: +${result.added_nodes} nodes, ~${result.updated_nodes} updated, +${result.added_edges} edges`
    );
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
  } catch (error) {
    toast(error.message, true);
  }
}

async function inspectRun(runId) {
  try {
    state.selectedRunId = runId;
    state.replay = await api(`/api/cases/${state.activeCaseId}/runs/${runId}/replay`, { method: "POST" });
    renderReplay();
    document.getElementById("replay-panel").scrollIntoView({
      behavior: prefersReducedMotion() ? "auto" : "smooth",
      block: "start",
    });
  } catch (error) {
    toast(error.message, true);
  }
}
