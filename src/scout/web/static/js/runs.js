import { loadReport } from "./actions.js";
import { readRunOptions, updateComposerState } from "./chat.js";
import { api, canWrite, esc, fmtTime, isRenderUnchanged, prefersReducedMotion, requireWrite, signatureHash, state, statusMarkup, syncRoute, toast } from "./core.js";
import { providerLabelForRun } from "./providers.js";
import { hasActiveRun, refreshCaseData, schedulePoll } from "./shell.js";

function runStatusMarkup(status) {
  const value = String(status || "").trim();
  if (!value) return "";
  return statusMarkup(value, {
    exception: (key) => ["failed", "awaiting_approval"].includes(key),
    normalClass: (key) => `status-${key}`,
    pillClass: (key) => `status-${key}`,
  });
}

function runsListRenderSignature() {
  const runs = (Array.isArray(state.runs) ? state.runs : []).map((run) => [
    run?.id || "",
    run?.status || "",
    run?.mode || "",
    run?.playbook || "",
    run?.max_steps ?? "",
    run?.provider_name || "",
    run?.model_name || "",
    run?.provider_profile || "",
    run?.branch_id || "",
    run?.parent_run_id || "",
    run?.created_at || "",
    run?.ended_at || "",
    run?.error || "",
    typeof providerLabelForRun === "function" ? providerLabelForRun(run) : "",
  ]);
  const profiles = Array.isArray(state.providers?.profiles) ? state.providers.profiles : [];
  const profileFingerprint = profiles.map((profile) => [
    profile?.id || "",
    profile?.label || "",
    profile?.kind || "",
    profile?.model || "",
    profile?.provider_label || "",
    profile?.base_url || "",
    profile?.available === false ? 0 : 1,
  ]);
  const modelFingerprint = Object.entries(state.providerModels && typeof state.providerModels === "object" ? state.providerModels : {})
    .sort(([a], [b]) => String(a).localeCompare(String(b)))
    .map(([id, entry]) => [
      id,
      entry?.status || "",
      entry?.fingerprint || "",
      Array.isArray(entry?.models)
        ? entry.models.map((model) => {
            if (typeof model === "string") return model;
            return [model?.id || model?.model || "", model?.name || model?.display_name || ""];
          })
        : [],
    ]);
  return JSON.stringify([
    runs,
    state.config?.provider?.name || "",
    state.config?.provider?.model || "",
    state.providersDefault || "",
    state.providersActive || "",
    profileFingerprint,
    modelFingerprint,
  ]);
}

function replayRenderSignature(replay) {
  if (!replay || typeof replay !== "object") return "";
  const steps = (Array.isArray(replay.steps) ? replay.steps : []).map((step) => [
    step?.seq ?? "",
    step?.type || "",
    step?.actor || "",
    step?.timestamp || "",
    step?.payload ? signatureHash(JSON.stringify(step.payload)) : "",
  ]);
  return JSON.stringify([
    replay.run_id || "",
    Boolean(replay.chain_valid),
    Number(replay.event_count) || 0,
    replay.run ? [replay.run.id || "", replay.run.status || "", replay.run.mode || ""] : null,
    steps,
  ]);
}

function branchDiffRenderSignature(bd) {
  if (!bd) return "none";
  const selectedNodes = bd.selectedNodeIds instanceof Set ? [...bd.selectedNodeIds].sort() : [];
  const selectedEdges = bd.selectedEdgeIds instanceof Set ? [...bd.selectedEdgeIds].sort() : [];
  return JSON.stringify([
    bd.runId || "",
    bd.parentRunId || "",
    Boolean(bd.loading),
    Boolean(bd.fallback),
    bd.error || "",
    Boolean(bd.merging),
    bd.mergeError || "",
    state.branchConflictPolicy || "",
    selectedNodes,
    selectedEdges,
    (Array.isArray(bd.nodeChanges) ? bd.nodeChanges : []).map((change) => [
      change.id,
      change.action,
      change.changedFields || [],
    ]),
    (Array.isArray(bd.edgeChanges) ? bd.edgeChanges : []).map((change) => [
      change.id,
      change.action,
      change.changedFields || [],
    ]),
    bd.mapDiff ? signatureHash(JSON.stringify(bd.mapDiff)) : "",
    (Array.isArray(bd.mergeConflicts) ? bd.mergeConflicts : []).map((conflict) => [
      conflict?.kind || "",
      conflict?.id || "",
      Array.isArray(conflict?.changed_fields) ? conflict.changed_fields.join(",") : "",
    ]),
    bd.result ? [
      bd.result.added_nodes ?? 0,
      bd.result.updated_nodes ?? 0,
      bd.result.added_edges ?? 0,
      bd.result.updated_edges ?? 0,
      bd.result.conflict_count ?? 0,
      bd.result.conflict_policy || "",
      Array.isArray(bd.result.conflicts) ? bd.result.conflicts.length : 0,
      Array.isArray(bd.result.skipped_node_ids) ? bd.result.skipped_node_ids.length : 0,
      Array.isArray(bd.result.skipped_edge_ids) ? bd.result.skipped_edge_ids.length : 0,
    ] : null,
  ]);
}

function renderRuns() {
  const list = document.getElementById("run-list");
  const listSignature = runsListRenderSignature();
  if (isRenderUnchanged("runs-list", listSignature)) {
    renderReplay();
    renderBranchMergePanel();
    return;
  }
  if (!state.runs.length) {
    list.innerHTML = `<div class="empty-note">No runs yet. Start a run from the composer.</div>`;
  } else {
    const writable = canWrite();
    list.innerHTML = state.runs.map((run) => {
      const canPause = ["running", "awaiting_approval"].includes(run.status);
      const canResume = ["paused", "awaiting_approval"].includes(run.status);
      const canCancel = !["completed", "failed", "cancelled"].includes(run.status);
      const buttons = [];
      if (writable) {
        if (canResume) buttons.push(`<button class="btn btn-green btn-sm" data-resume="${esc(run.id)}">Resume</button>`);
        if (canPause) buttons.push(`<button class="btn btn-amber btn-sm" data-pause="${esc(run.id)}">Pause</button>`);
        if (canCancel) buttons.push(`<button class="btn btn-danger btn-sm" data-cancel="${esc(run.id)}">Cancel</button>`);
      }
      buttons.push(`<button class="btn btn-ghost btn-sm" data-replay="${esc(run.id)}">Inspect run</button>`);
      if (writable) {
        buttons.push(`<button class="btn btn-ghost btn-sm" data-fork="${esc(run.id)}">Fork branch</button>`);
        if (run.branch_id) buttons.push(`<button class="btn btn-ghost btn-sm" data-merge="${esc(run.id)}" title="Inspect branch diff and merge changes">Review branch changes</button>`);
      }
      return `
        <div class="run-item">
          <div class="run-item-head">
            <div>
              <div class="run-id">${esc(run.id)}</div>
              <div class="item-card-meta">
                ${runStatusMarkup(run.status)}
                mode ${esc(run.mode)}, playbook ${esc(run.playbook)}, max ${run.max_steps} steps, provider ${esc(typeof providerLabelForRun === "function" ? (providerLabelForRun(run) || "—") : `${run.provider_name || "—"}/${run.model_name || "—"}`)}${run.branch_id ? `, branch <span class="mono">${esc(run.branch_id)}</span>` : ""}${run.parent_run_id ? `, parent <span class="mono">${esc(run.parent_run_id)}</span>` : ""}
              </div>
              <div class="item-card-meta">created ${esc(fmtTime(run.created_at))}${run.ended_at ? `, ended ${esc(fmtTime(run.ended_at))}` : ""}</div>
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
    list.querySelectorAll("[data-merge]").forEach((btn) => btn.addEventListener("click", () => openBranchMergePanel(btn.dataset.merge)));
  }
  renderReplay();
  renderBranchMergePanel();
}

function renderReplay() {
  const panel = document.getElementById("replay-panel");
  if (isRenderUnchanged("runs-replay", replayRenderSignature(state.replay))) return;
  if (!state.replay) {
    panel.classList.add("hidden");
    return;
  }
  panel.classList.remove("hidden");
  const replay = state.replay;
  document.getElementById("replay-title").textContent = `Run ${replay.run_id}`;
  document.getElementById("replay-summary").innerHTML = `
    <span class="${replay.chain_valid ? "muted small" : "pill fail"}">chain ${replay.chain_valid ? "valid" : "invalid"}</span>
    <span class="muted small">${replay.event_count} events</span>
    ${replay.run ? runStatusMarkup(replay.run.status) : ""}
    ${replay.run ? `<span class="muted small">mode ${esc(replay.run.mode)}</span>` : ""}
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

// ------------------------------------------------------------------ branch diff / merge

function branchConflictSummary(change) {
  const bits = [];
  if (change.action === "add") {
    bits.push("added on branch");
    return bits.join(", ");
  }
  bits.push("conflict with main");
  const changed = Array.isArray(change.changedFields) ? change.changedFields : [];
  if (changed.length) bits.push(`fields: ${changed.join(", ")}`);
  const statusChanges = change.conflict && change.conflict.status_changes && typeof change.conflict.status_changes === "object"
    ? change.conflict.status_changes
    : {};
  Object.entries(statusChanges).forEach(([field, pair]) => {
    if (pair && typeof pair === "object") {
      bits.push(`${field} changed from ${String(pair.main ?? "—")} to ${String(pair.branch ?? "—")}`);
    }
  });
  return bits.join(", ");
}

function buildBranchChanges(mapDiff) {
  const nodeAdds = Array.isArray(mapDiff?.node_ids_only_in_run_b) ? mapDiff.node_ids_only_in_run_b : [];
  const edgeAdds = Array.isArray(mapDiff?.edge_ids_only_in_run_b) ? mapDiff.edge_ids_only_in_run_b : [];
  const changedNodes = Array.isArray(mapDiff?.changed_nodes) ? mapDiff.changed_nodes : [];
  const changedEdges = Array.isArray(mapDiff?.changed_edges) ? mapDiff.changed_edges : [];
  const nodeChanges = [
    ...nodeAdds.map((id) => ({ id: String(id), action: "add", changedFields: [], conflict: null })),
    ...changedNodes.map((conflict) => ({
      id: String(conflict?.id ?? ""),
      action: "update",
      changedFields: Array.isArray(conflict?.changed_fields) ? conflict.changed_fields : [],
      conflict,
    })),
  ].filter((item) => item.id);
  const edgeChanges = [
    ...edgeAdds.map((id) => ({ id: String(id), action: "add", changedFields: [], conflict: null })),
    ...changedEdges.map((conflict) => ({
      id: String(conflict?.id ?? ""),
      action: "update",
      changedFields: Array.isArray(conflict?.changed_fields) ? conflict.changed_fields : [],
      conflict,
    })),
  ].filter((item) => item.id);
  const seenNodes = new Set();
  const uniqueNodes = nodeChanges.filter((item) => {
    if (seenNodes.has(item.id)) return false;
    seenNodes.add(item.id);
    return true;
  });
  const seenEdges = new Set();
  const uniqueEdges = edgeChanges.filter((item) => {
    if (seenEdges.has(item.id)) return false;
    seenEdges.add(item.id);
    return true;
  });
  return { nodeChanges: uniqueNodes, edgeChanges: uniqueEdges };
}

async function openBranchMergePanel(runId) {
  if (!requireWrite()) return;
  const caseId = state.activeCaseId;
  if (!caseId || !runId) return;
  const run = state.runs.find((item) => item.id === runId);
  if (!run) {
    toast("Branch run not found", true);
    return;
  }
  const parentRunId = run.parent_run_id || (state.runs.find((item) => item.id !== runId && !item.branch_id) || {}).id || null;
  state.branchDiff = {
    runId,
    parentRunId,
    loading: true,
    merging: false,
    error: "",
    fallback: false,
    eventCounts: {},
    mapDiff: null,
    nodeChanges: [],
    edgeChanges: [],
    selectedNodeIds: new Set(),
    selectedEdgeIds: new Set(),
    result: null,
    mergeError: "",
    mergeConflicts: [],
  };
  renderBranchMergePanel();
  if (!parentRunId) {
    state.branchDiff.loading = false;
    state.branchDiff.fallback = true;
    state.branchDiff.error = "Parent run is unavailable for comparison; simple merge is still available.";
    renderBranchMergePanel();
    return;
  }
  try {
    const diff = await api(`/api/cases/${encodeURIComponent(caseId)}/runs/${encodeURIComponent(parentRunId)}/diff/${encodeURIComponent(runId)}`);
    if (!state.branchDiff || state.branchDiff.runId !== runId) return;
    const mapDiff = diff && diff.map_diff && typeof diff.map_diff === "object" ? diff.map_diff : null;
    state.branchDiff.loading = false;
    state.branchDiff.eventCounts = diff && diff.event_counts && typeof diff.event_counts === "object" ? diff.event_counts : {};
    if (!mapDiff) {
      state.branchDiff.fallback = true;
      state.branchDiff.error = "Detailed map diff is unavailable on this server; simple merge is still available.";
      renderBranchMergePanel();
      return;
    }
    const { nodeChanges, edgeChanges } = buildBranchChanges(mapDiff);
    state.branchDiff.mapDiff = mapDiff;
    state.branchDiff.nodeChanges = nodeChanges;
    state.branchDiff.edgeChanges = edgeChanges;
    state.branchDiff.selectedNodeIds = new Set(nodeChanges.map((item) => item.id));
    state.branchDiff.selectedEdgeIds = new Set(edgeChanges.map((item) => item.id));
    renderBranchMergePanel();
  } catch (error) {
    if (!state.branchDiff || state.branchDiff.runId !== runId) return;
    state.branchDiff.loading = false;
    state.branchDiff.fallback = true;
    state.branchDiff.error = `Branch diff could not be loaded (${error.message}). Simple merge is still available.`;
    renderBranchMergePanel();
  }
}

function branchChangeItemMarkup(change, group, selectedSet) {
  const checked = selectedSet.has(change.id);
  const conflict = change.action === "update";
  return `
    <label class="branch-diff-item ${conflict ? "is-conflict" : ""}">
      <input type="checkbox" data-branch-${group}-select="${esc(change.id)}" ${checked ? "checked" : ""} aria-label="Select ${group === "node" ? "node" : "edge"} ${esc(change.id)} for merge">
      <span class="branch-diff-item-main">
        <span class="branch-diff-item-id">${esc(change.id)}</span>
        <span class="branch-diff-item-meta">${esc(branchConflictSummary(change))}</span>
      </span>
    </label>
  `;
}

function captureBranchFocusToken(panel) {
  const active = document.activeElement;
  if (!panel || !active || !panel.contains(active)) return null;
  if (active.id) return { id: active.id };
  for (const attr of ["data-branch-node-select", "data-branch-edge-select", "data-branch-select-all"]) {
    if (active.hasAttribute(attr)) return { attr, value: active.getAttribute(attr) };
  }
  return null;
}

function restoreBranchFocusToken(panel, token) {
  if (!panel || !token) return;
  let target = null;
  if (token.id) {
    target = document.getElementById(token.id);
  } else if (token.attr) {
    const nodes = panel.querySelectorAll(`[${token.attr}]`);
    target = [...nodes].find((node) => node.getAttribute(token.attr) === token.value) || null;
  }
  if (target && typeof target.focus === "function") target.focus({ preventScroll: true });
}

function closeBranchMergePanel() {
  const runId = state.branchDiff && state.branchDiff.runId;
  state.branchDiff = null;
  renderBranchMergePanel();
  if (!runId) return;
  const trigger = [...document.querySelectorAll("[data-merge]")]
    .find((button) => button.dataset.merge === runId);
  if (trigger && typeof trigger.focus === "function") trigger.focus({ preventScroll: true });
}

function renderBranchMergePanel() {
  const panel = document.getElementById("branch-merge-panel");
  if (!panel) return;
  const bd = state.branchDiff;
  if (isRenderUnchanged("branch-merge", branchDiffRenderSignature(bd))) return;
  if (!bd) {
    if (panel.classList.contains("hidden") && !panel.innerHTML) return;
    panel.classList.add("hidden");
    panel.innerHTML = "";
    return;
  }
  panel.classList.remove("hidden");
  const focusToken = captureBranchFocusToken(panel);
  const head = `
    <div class="branch-panel-head">
      <div>
        <h3>Run ${esc(bd.runId)}${bd.parentRunId ? ` <span class="muted small">vs ${esc(bd.parentRunId)}</span>` : ""}</h3>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" id="branch-panel-close-btn">Close</button>
    </div>
  `;
  if (bd.loading) {
    panel.innerHTML = `${head}<div class="empty-note" role="status">Comparing branch map with main…</div>`;
    const closeBtn = document.getElementById("branch-panel-close-btn");
    if (closeBtn) closeBtn.addEventListener("click", closeBranchMergePanel);
    restoreBranchFocusToken(panel, focusToken);
    return;
  }
  const policyOptions = [
    ["prefer_branch", "Use branch versions on conflict"],
    ["prefer_main", "Keep main versions on conflict"],
    ["fail", "Fail merge on any conflict"],
  ].map(([value, label]) => `<option value="${value}" ${state.branchConflictPolicy === value ? "selected" : ""}>${esc(label)}</option>`).join("");
  const policyRow = `
    <div class="branch-policy-row">
      <label for="branch-conflict-policy">Conflict policy</label>
      <select id="branch-conflict-policy" aria-label="Branch merge conflict policy">${policyOptions}</select>
    </div>
  `;
  if (bd.fallback || !bd.mapDiff) {
    panel.innerHTML = `
      ${head}
      <div class="branch-result">${esc(bd.error || "Detailed branch diff is unavailable; simple merge applies all branch changes.")}</div>
      ${policyRow}
      <div class="branch-actions">
        <button type="button" class="btn btn-primary btn-sm" id="branch-simple-merge-btn" ${bd.merging ? "disabled" : ""}>${bd.merging ? "Merging…" : "Merge branch"}</button>
      </div>
      <div id="branch-merge-result">${branchMergeResultMarkup(bd)}</div>
    `;
    const closeBtn = document.getElementById("branch-panel-close-btn");
    if (closeBtn) closeBtn.addEventListener("click", closeBranchMergePanel);
    const policy = document.getElementById("branch-conflict-policy");
    if (policy) policy.addEventListener("change", () => { state.branchConflictPolicy = policy.value; });
    const simpleBtn = document.getElementById("branch-simple-merge-btn");
    if (simpleBtn) {
      simpleBtn.addEventListener("click", async () => {
        if (simpleBtn.disabled) return;
        simpleBtn.disabled = true;
        await submitBranchMerge(bd, { conflict_policy: state.branchConflictPolicy || "prefer_branch" });
      });
    }
    restoreBranchFocusToken(panel, focusToken);
    return;
  }
  const conflictCount = Number(bd.mapDiff.conflict_count ?? (Array.isArray(bd.mapDiff.conflicts) ? bd.mapDiff.conflicts.length : 0)) || [...bd.nodeChanges, ...bd.edgeChanges].filter((change) => change.action === "update").length;
  const addedNodes = bd.nodeChanges.filter((item) => item.action === "add").length;
  const updatedNodes = bd.nodeChanges.filter((item) => item.action === "update").length;
  const addedEdges = bd.edgeChanges.filter((item) => item.action === "add").length;
  const updatedEdges = bd.edgeChanges.filter((item) => item.action === "update").length;
  const selectedNodes = bd.nodeChanges.filter((item) => bd.selectedNodeIds.has(item.id)).length;
  const selectedEdges = bd.edgeChanges.filter((item) => bd.selectedEdgeIds.has(item.id)).length;
  const allNodesSelected = selectedNodes === bd.nodeChanges.length;
  const allEdgesSelected = selectedEdges === bd.edgeChanges.length;
  const nodeList = bd.nodeChanges.length
    ? bd.nodeChanges.map((change) => branchChangeItemMarkup(change, "node", bd.selectedNodeIds)).join("")
    : `<div class="empty-note">No node changes on this branch.</div>`;
  const edgeList = bd.edgeChanges.length
    ? bd.edgeChanges.map((change) => branchChangeItemMarkup(change, "edge", bd.selectedEdgeIds)).join("")
    : `<div class="empty-note">No edge changes on this branch.</div>`;
  panel.innerHTML = `
    ${head}
    <div class="branch-summary-grid">
      <div class="stat"><div class="stat-value">+${addedNodes}</div><div class="stat-label">added nodes</div></div>
      <div class="stat"><div class="stat-value">~${updatedNodes}</div><div class="stat-label">updated nodes</div></div>
      <div class="stat"><div class="stat-value">+${addedEdges}</div><div class="stat-label">added edges</div></div>
      <div class="stat"><div class="stat-value">~${updatedEdges}</div><div class="stat-label">updated edges</div></div>
      <div class="stat"><div class="stat-value">${esc(conflictCount)}</div><div class="stat-label">conflicts</div></div>
    </div>
    ${policyRow}
    <div class="branch-diff-columns">
      <div class="branch-diff-group">
        <h4>Nodes, ${selectedNodes} of ${bd.nodeChanges.length} selected</h4>
        <label class="review-select-line">
          <input type="checkbox" id="branch-select-all-nodes" data-branch-select-all="node" ${allNodesSelected ? "checked" : ""} ${bd.nodeChanges.length ? "" : "disabled"}>
          <span>Select all node changes</span>
        </label>
        <div class="branch-diff-list">${nodeList}</div>
      </div>
      <div class="branch-diff-group">
        <h4>Edges, ${selectedEdges} of ${bd.edgeChanges.length} selected</h4>
        <label class="review-select-line">
          <input type="checkbox" id="branch-select-all-edges" data-branch-select-all="edge" ${allEdgesSelected ? "checked" : ""} ${bd.edgeChanges.length ? "" : "disabled"}>
          <span>Select all edge changes</span>
        </label>
        <div class="branch-diff-list">${edgeList}</div>
      </div>
    </div>
    <div class="branch-actions">
      <button type="button" class="btn btn-primary btn-sm" id="branch-merge-apply-btn" ${bd.merging || selectedNodes + selectedEdges === 0 ? "disabled" : ""}>${bd.merging ? "Merging…" : "Merge selected changes"}</button>
      <span class="muted small">${selectedNodes + selectedEdges === 0 ? "Select at least one change to merge." : `${esc(selectedNodes + selectedEdges)} change(s) selected`}</span>
    </div>
    <div id="branch-merge-result">${branchMergeResultMarkup(bd)}</div>
  `;
  const closeBtn = document.getElementById("branch-panel-close-btn");
  if (closeBtn) closeBtn.addEventListener("click", closeBranchMergePanel);
  const policy = document.getElementById("branch-conflict-policy");
  if (policy) policy.addEventListener("change", () => { state.branchConflictPolicy = policy.value; });
  panel.querySelectorAll("[data-branch-node-select]").forEach((checkbox) => {
    checkbox.addEventListener("change", () => {
      if (!state.branchDiff) return;
      if (checkbox.checked) state.branchDiff.selectedNodeIds.add(checkbox.dataset.branchNodeSelect);
      else state.branchDiff.selectedNodeIds.delete(checkbox.dataset.branchNodeSelect);
      renderBranchMergePanel();
    });
  });
  panel.querySelectorAll("[data-branch-edge-select]").forEach((checkbox) => {
    checkbox.addEventListener("change", () => {
      if (!state.branchDiff) return;
      if (checkbox.checked) state.branchDiff.selectedEdgeIds.add(checkbox.dataset.branchEdgeSelect);
      else state.branchDiff.selectedEdgeIds.delete(checkbox.dataset.branchEdgeSelect);
      renderBranchMergePanel();
    });
  });
  panel.querySelectorAll("[data-branch-select-all]").forEach((checkbox) => {
    checkbox.addEventListener("change", () => {
      if (!state.branchDiff) return;
      const group = checkbox.dataset.branchSelectAll;
      if (group === "node") {
        const ids = state.branchDiff.nodeChanges.map((item) => item.id);
        state.branchDiff.selectedNodeIds = checkbox.checked ? new Set(ids) : new Set();
      } else {
        const ids = state.branchDiff.edgeChanges.map((item) => item.id);
        state.branchDiff.selectedEdgeIds = checkbox.checked ? new Set(ids) : new Set();
      }
      renderBranchMergePanel();
    });
  });
  const applyBtn = document.getElementById("branch-merge-apply-btn");
  if (applyBtn) applyBtn.addEventListener("click", mergeBranchSelection);
  void allEdgesSelected;
  restoreBranchFocusToken(panel, focusToken);
}

function branchMergeResultMarkup(bd) {
  const parts = [];
  if (bd.mergeError) {
    const conflicts = Array.isArray(bd.mergeConflicts) ? bd.mergeConflicts : [];
    parts.push(`
      <div class="branch-result is-error" role="alert">
        <div>${esc(bd.mergeError)}</div>
        ${conflicts.length ? `<div>Conflicting items:</div><ul>${conflicts.map((conflict) => `<li>${esc(conflict.kind || "item")} ${esc(conflict.id || "")}${Array.isArray(conflict.changed_fields) && conflict.changed_fields.length ? `, ${esc(conflict.changed_fields.join(", "))}` : ""}</li>`).join("")}</ul>` : ""}
      </div>
    `);
  }
  if (bd.result) {
    const result = bd.result;
    const skippedNodes = Array.isArray(result.skipped_node_ids) ? result.skipped_node_ids.length : 0;
    const skippedEdges = Array.isArray(result.skipped_edge_ids) ? result.skipped_edge_ids.length : 0;
    const conflicts = Array.isArray(result.conflicts) ? result.conflicts : [];
    parts.push(`
      <div class="branch-result" role="status">
        <div>Merged: +${esc(result.added_nodes ?? 0)} nodes, ~${esc(result.updated_nodes ?? 0)} updated, +${esc(result.added_edges ?? 0)} edges, ~${esc(result.updated_edges ?? 0)} updated edges${skippedNodes || skippedEdges ? `, skipped ${skippedNodes} node(s), ${skippedEdges} edge(s)` : ""}${result.conflict_policy ? `, policy ${esc(result.conflict_policy)}` : ""}.</div>
        ${conflicts.length ? `<div>${conflicts.length} conflict(s) handled${result.conflict_policy ? ` with ${esc(result.conflict_policy)}` : ""}.</div>` : ""}
      </div>
    `);
  }
  return parts.join("");
}

async function submitBranchMerge(bd, body) {
  if (!bd || bd.merging || !state.activeCaseId) return;
  if (!requireWrite()) return;
  const caseId = state.activeCaseId;
  bd.merging = true;
  bd.mergeError = "";
  bd.mergeConflicts = [];
  renderBranchMergePanel();
  try {
    const result = await api(`/api/cases/${encodeURIComponent(caseId)}/runs/${encodeURIComponent(bd.runId)}/merge`, {
      method: "POST",
      body,
    });
    if (!state.branchDiff || state.branchDiff.runId !== bd.runId || state.activeCaseId !== caseId) return;
    state.branchDiff.merging = false;
    state.branchDiff.result = result;
    state.branchDiff.mergeError = "";
    state.branchDiff.mergeConflicts = [];
    const skippedNodes = Array.isArray(result.skipped_node_ids) ? result.skipped_node_ids.length : 0;
    const skippedEdges = Array.isArray(result.skipped_edge_ids) ? result.skipped_edge_ids.length : 0;
    const conflicts = Number(result.conflict_count || (Array.isArray(result.conflicts) ? result.conflicts.length : 0)) || 0;
    toast(`Branch merged: +${result.added_nodes ?? 0} nodes, ~${result.updated_nodes ?? 0} updated, +${result.added_edges ?? 0} edges${skippedNodes || skippedEdges ? `, skipped ${skippedNodes + skippedEdges}` : ""}${conflicts ? `, ${conflicts} conflict(s)` : ""}`);
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
    renderBranchMergePanel();
  } catch (error) {
    if (!state.branchDiff || state.branchDiff.runId !== bd.runId) return;
    state.branchDiff.merging = false;
    state.branchDiff.mergeError = (error && error.message) || "Branch merge failed";
    const conflictList = error && error.data && Array.isArray(error.data.conflicts) ? error.data.conflicts : [];
    state.branchDiff.mergeConflicts = conflictList;
    toast(state.branchDiff.mergeError, true);
    renderBranchMergePanel();
  }
}

async function mergeBranchSelection() {
  const bd = state.branchDiff;
  if (!bd || bd.merging || !state.activeCaseId) return;
  if (!requireWrite()) return;
  if (!bd.mapDiff) {
    await submitBranchMerge(bd, { conflict_policy: state.branchConflictPolicy || "prefer_branch" });
    return;
  }
  const allNodes = bd.nodeChanges.map((item) => item.id);
  const allEdges = bd.edgeChanges.map((item) => item.id);
  const selectedNodes = allNodes.filter((id) => bd.selectedNodeIds.has(id));
  const selectedEdges = allEdges.filter((id) => bd.selectedEdgeIds.has(id));
  if (selectedNodes.length + selectedEdges.length === 0) {
    toast("Select at least one change to merge", true);
    return;
  }
  const selective = selectedNodes.length !== allNodes.length || selectedEdges.length !== allEdges.length;
  const body = { conflict_policy: state.branchConflictPolicy || "prefer_branch" };
  if (selective) {
    body.node_ids = selectedNodes;
    body.edge_ids = selectedEdges;
  }
  await submitBranchMerge(bd, body);
}

async function startRun() {
  if (!state.activeCaseId || !requireWrite()) return;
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
  if (!requireWrite()) return;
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
  if (!requireWrite()) return;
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

async function mergeRun(runId, options = null) {
  if (!requireWrite()) return null;
  try {
    const request = { method: "POST" };
    if (options && options.body) request.body = options.body;
    const result = await api(`/api/cases/${state.activeCaseId}/runs/${runId}/merge`, request);
    const skippedNodes = Array.isArray(result.skipped_node_ids) ? result.skipped_node_ids.length : 0;
    const skippedEdges = Array.isArray(result.skipped_edge_ids) ? result.skipped_edge_ids.length : 0;
    const conflicts = Number(result.conflict_count || (Array.isArray(result.conflicts) ? result.conflicts.length : 0)) || 0;
    toast(
      `Branch merged: +${result.added_nodes ?? 0} nodes, ~${result.updated_nodes ?? 0} updated, +${result.added_edges ?? 0} edges${skippedNodes || skippedEdges ? `, skipped ${skippedNodes + skippedEdges}` : ""}${conflicts ? `, ${conflicts} conflict(s)` : ""}`
    );
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
    return result;
  } catch (error) {
    toast(error.message, true);
    return null;
  }
}

function selectedRunReplaySignature(caseId = state.activeCaseId, runId = state.selectedRunId) {
  if (!caseId || !runId) return "";
  const run = (Array.isArray(state.runs) ? state.runs : []).find((item) => item && item.id === runId) || null;
  let eventCount = 0;
  let lastSeq = 0;
  (Array.isArray(state.chatEvents) ? state.chatEvents : []).forEach((event) => {
    if (!event || String(event.run_id || "") !== String(runId)) return;
    eventCount += 1;
    const seq = Number(event.seq);
    if (Number.isFinite(seq) && seq > lastSeq) lastSeq = seq;
  });
  return JSON.stringify([
    caseId,
    runId,
    run?.status || "",
    run?.ended_at || "",
    run?.summary || "",
    eventCount,
    lastSeq,
  ]);
}

async function refreshSelectedReplayIfNeeded(options = {}) {
  const caseId = state.activeCaseId;
  const runId = state.selectedRunId;
  if (!caseId || !runId) return false;
  if (!state.replay || state.replay.run_id !== runId) return false;
  if (state._replayLoadingRunId === runId) return false;
  const signature = selectedRunReplaySignature(caseId, runId);
  if (!options.force && signature === state._replayObservedSignature) return false;
  await inspectRun(runId, {
    skipRouteSync: true,
    scroll: false,
    silent: true,
    keepExisting: true,
  });
  return true;
}

async function inspectRun(runId, options = {}) {
  const caseId = state.activeCaseId;
  if (!caseId || !runId) return;
  const requestId = (Number(state._replayRequestSeq) || 0) + 1;
  state._replayRequestSeq = requestId;
  state.selectedRunId = runId;
  state._replayLoadingRunId = runId;
  const isStale = () => state.activeCaseId !== caseId || state._replayRequestSeq !== requestId;
  try {
    const replay = await api(`/api/cases/${caseId}/runs/${runId}/replay`, { method: "POST" });
    if (isStale()) return;
    if (state.selectedRunId !== runId) {
      if (state._replayLoadingRunId === runId) state._replayLoadingRunId = null;
      return;
    }
    state.replay = replay;
    if (state._replayLoadingRunId === runId) state._replayLoadingRunId = null;
    state._replayObservedSignature = selectedRunReplaySignature(caseId, runId);
    renderReplay();
    if (!options.skipRouteSync) syncRoute();
    if (options.scroll !== false) {
      document.getElementById("replay-panel")?.scrollIntoView({
        behavior: prefersReducedMotion() ? "auto" : "smooth",
        block: "start",
      });
    }
  } catch (error) {
    if (isStale()) return;
    if (state._replayLoadingRunId === runId) state._replayLoadingRunId = null;
    if (state.selectedRunId !== runId) return;
    if (options.keepExisting && state.replay && state.replay.run_id === runId) {
      if (!options.silent) toast(error.message, true);
      return;
    }
    state.replay = null;
    state.selectedRunId = null;
    state._replayObservedSignature = "";
    renderReplay();
    if (!options.silent) toast(error.message, true);
  }
}

export { runStatusMarkup, runsListRenderSignature, replayRenderSignature, branchDiffRenderSignature, renderRuns, renderReplay, branchConflictSummary, buildBranchChanges, openBranchMergePanel, branchChangeItemMarkup, captureBranchFocusToken, restoreBranchFocusToken, closeBranchMergePanel, renderBranchMergePanel, branchMergeResultMarkup, submitBranchMerge, mergeBranchSelection, startRun, runAction, forkRun, mergeRun, selectedRunReplaySignature, refreshSelectedReplayIfNeeded, inspectRun };
