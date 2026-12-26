import { decideFinding, loadReport, resolveApproval } from "./actions.js";
import { api, canWrite, esc, fmtTime, humanizeStatusLabel, isRenderUnchanged, readOnlyMessage, signatureHash, state, toast } from "./core.js";
import { refreshCaseData, schedulePoll } from "./shell.js";

function reviewRenderSignature() {
  const approvals = (Array.isArray(state.approvals) ? state.approvals : []).map((item) => [
    item?.id || "",
    item?.status || "",
    item?.tool_id || "",
    item?.tool_name || "",
    item?.run_id || "",
    item?.created_at || "",
    item?.rationale || "",
    item?.arguments ? signatureHash(JSON.stringify(item.arguments)) : "",
    item?.resolved_at || "",
    item?.resolved_by || "",
    item?.resolution_note || "",
  ]);
  const mapNodes = Array.isArray(state.map?.nodes) ? state.map.nodes : [];
  const mapEdges = Array.isArray(state.map?.edges) ? state.map.edges : [];
  const entities = mapNodes
    .filter((node) => node && node.kind === "entity")
    .map((node) => [
      node.id,
      node.name || "",
      node.entity_type || "",
      Array.isArray(node.identifiers) ? node.identifiers.join(",") : "",
    ]);
  const findings = mapNodes
    .filter((node) => node && node.kind === "finding")
    .map((node) => [
      node.id,
      node.status || "",
      node.confidence || "",
      node.claim || "",
      Array.isArray(node.evidence_ids) ? node.evidence_ids.join(",") : "",
      node.analyst_note || "",
    ]);
  const edges = mapEdges
    .filter((edge) => edge && edge.kind === "same_as")
    .map((edge) => [
      edge.id,
      edge.source_id,
      edge.target_id,
      edge.same_as_status || "",
      edge.note || "",
    ]);
  const candidates = (Array.isArray(state.identityCandidates) ? state.identityCandidates : []).map((candidate) => [
    candidate?.source_id || "",
    candidate?.target_id || "",
    candidate?.score ?? "",
    candidate?.confidence || "",
    candidate?.matcher_name || "",
    Array.isArray(candidate?.reasons) ? candidate.reasons.join("|") : "",
    Array.isArray(candidate?.signals)
      ? candidate.signals.map((signal) => [
          signal?.id ?? "",
          signal?.category ?? "",
          signal?.effective ?? "",
          signal?.negative ? 1 : 0,
          signal?.explanation ?? "",
        ]).join("|")
      : "",
  ]);
  return JSON.stringify([
    approvals,
    entities,
    findings,
    edges,
    candidates,
    Boolean(state.bulkReviewRunning),
    Boolean(canWrite()),
    state.identityError || "",
  ]);
}

function renderReview(options = {}) {
  const signature = reviewRenderSignature();
  if (!options.force && isRenderUnchanged("review", signature)) {
    updateBulkReviewBar();
    return;
  }
  if (state.reviewSelectionCaseId !== state.activeCaseId) {
    state.reviewSelectionCaseId = state.activeCaseId;
    state.reviewSelectedApprovals = [];
    state.reviewSelectedFindings = [];
  }
  const writable = canWrite();
  const pending = state.approvals.filter((item) => item.status === "pending");
  const pendingApprovalIds = new Set(pending.map((item) => item.id));
  state.reviewSelectedApprovals = state.reviewSelectedApprovals.filter((id) => pendingApprovalIds.has(id));
  const resolved = state.approvals.filter((item) => item.status !== "pending");
  const approvalsBox = document.getElementById("approval-list");
  if (!pending.length) {
    approvalsBox.innerHTML = `<div class="empty-note">No pending approvals.</div>`;
  } else {
    approvalsBox.innerHTML = pending.map((item) => {
      const checked = state.reviewSelectedApprovals.includes(item.id);
      const controls = writable
        ? `<div class="review-select-line">
          <input type="checkbox" id="bulk-approval-select-${esc(item.id)}" data-review-approval-select="${esc(item.id)}" ${checked ? "checked" : ""} aria-label="Select approval ${esc(item.id)} for bulk decision">
          <label for="bulk-approval-select-${esc(item.id)}">Select for bulk decision</label>
        </div>`
        : "";
      const actions = writable
        ? `<div class="item-card-actions">
          <input id="approval-note-${esc(item.id)}" placeholder="Optional decision note…" aria-label="Decision note for ${esc(item.tool_id)}">
          <button class="btn btn-green btn-sm" data-approve="${esc(item.id)}">Approve</button>
          <button class="btn btn-danger btn-sm" data-deny="${esc(item.id)}">Deny</button>
        </div>`
        : "";
      return `
      <div class="item-card">
        ${controls}
        <div class="item-card-title">${esc(item.tool_id)}</div>
        <div class="item-card-meta">approval ${esc(item.id)}, run ${esc(item.run_id)}, ${esc(fmtTime(item.created_at))}</div>
        <p class="muted small" style="margin-top:6px">${esc(item.rationale || "Analyst approval required")}</p>
        <pre class="raw" style="margin-top:8px;max-height:120px">${esc(JSON.stringify(item.arguments, null, 2))}</pre>
        ${actions}
      </div>
    `;
    }).join("");
    approvalsBox.querySelectorAll("[data-approve]").forEach((btn) => btn.addEventListener("click", () => resolveApproval(btn.dataset.approve, true)));
    approvalsBox.querySelectorAll("[data-deny]").forEach((btn) => btn.addEventListener("click", () => resolveApproval(btn.dataset.deny, false)));
    approvalsBox.querySelectorAll("[data-review-approval-select]").forEach((checkbox) => {
      checkbox.addEventListener("change", () => {
        const id = checkbox.dataset.reviewApprovalSelect;
        toggleReviewSelection("approvals", id, checkbox.checked);
      });
    });
  }
  const historyBox = document.getElementById("approval-history");
  historyBox.innerHTML = resolved.length
    ? resolved.map((item) => `
        <div class="item-card">
          <div class="row wrap">
            ${item.status === "approved"
              ? `<span class="muted small">${esc(humanizeStatusLabel(item.status))}</span>`
              : `<span class="pill fail">${esc(humanizeStatusLabel(item.status))}</span>`}
            <span class="item-card-title">${esc(item.tool_id)}</span>
          </div>
          <div class="item-card-meta">${esc(item.id)}, resolved ${esc(fmtTime(item.resolved_at))} by ${esc(item.resolved_by || "analyst")}</div>
          ${item.resolution_note ? `<div class="muted small" style="margin-top:5px">${esc(item.resolution_note)}</div>` : ""}
        </div>
      `).join("")
    : `<div class="empty-note">No resolved approvals.</div>`;

  const findings = (state.map?.nodes || []).filter((node) => node.kind === "finding");
  const reviewFindings = findings.filter((node) => node.status !== "confirmed" && node.status !== "rejected");
  const pendingFindingIds = new Set(reviewFindings.map((node) => node.id));
  state.reviewSelectedFindings = state.reviewSelectedFindings.filter((id) => pendingFindingIds.has(id));
  state.reviewSelectedApprovals = state.reviewSelectedApprovals.filter((id) => pendingApprovalIds.has(id));
  const reviewBox = document.getElementById("review-findings");
  if (!reviewFindings.length) {
    reviewBox.innerHTML = `<div class="empty-note">No findings awaiting review.</div>`;
  } else {
    reviewBox.innerHTML = reviewFindings.map((node) => findingCard(node, true)).join("");
    bindFindingButtons(reviewBox);
    reviewBox.querySelectorAll("[data-review-finding-select]").forEach((checkbox) => {
      checkbox.addEventListener("change", () => {
        toggleReviewSelection("findings", checkbox.dataset.reviewFindingSelect, checkbox.checked);
      });
    });
  }
  const allBox = document.getElementById("all-findings");
  allBox.innerHTML = findings.length
    ? findings.map((node) => findingCard(node, false)).join("")
    : `<div class="empty-note">No findings yet.</div>`;
  bindFindingButtons(allBox);

  const suggestionsBox = document.getElementById("identity-suggestions");
  const suggestions = state.identityCandidates || [];
  const identityErrorMarkup = state.identityError
    ? `<div class="empty-note" role="alert">Could not load identity suggestions: ${esc(state.identityError)}<br><button type="button" class="btn btn-ghost btn-sm" id="retry-identity-btn">Retry</button></div>`
    : "";
  const bindIdentityRetry = () => {
    const retry = document.getElementById("retry-identity-btn");
    if (retry) retry.addEventListener("click", () => { void refreshCaseData(false); });
  };
  if (!suggestions.length) {
    suggestionsBox.innerHTML = identityErrorMarkup || `<div class="empty-note">No identity suggestions.</div>`;
    bindIdentityRetry();
  } else {
    suggestionsBox.innerHTML = `${identityErrorMarkup}${suggestions.map((candidate) => {
      const left = entityInfo(candidate.source_id);
      const right = entityInfo(candidate.target_id);
      const scorePct = Math.round(Number(candidate.score || 0) * 100);
      const reasons = Array.isArray(candidate.reasons) ? candidate.reasons : [];
      const signals = (Array.isArray(candidate.signals) ? candidate.signals : [])
        .filter((signal) => signal && typeof signal === "object");
      const signalsHtml = signals.length
        ? `<div class="row wrap gap-sm suggestion-signals">${signals.map((signal) => {
            const signalParts = [];
            const idText = signal.id !== undefined && signal.id !== null ? String(signal.id).trim() : "";
            if (idText) signalParts.push(`${signal.negative ? "-" : "+"}${idText}`);
            const category = signal.category !== undefined && signal.category !== null ? String(signal.category).trim() : "";
            if (category) signalParts.push(category);
            const effective = Number(signal.effective);
            if (
              signal.effective !== undefined
              && signal.effective !== null
              && signal.effective !== ""
              && Number.isFinite(effective)
            ) {
              signalParts.push(`${Math.round(effective * 100)}%`);
            }
            if (!signalParts.length) return "";
            const title = [signal.category, signal.explanation].filter(Boolean).join(": ");
            const titleAttr = title ? ` title="${esc(title)}"` : "";
            const signalText = signalParts.join(", ");
            return signal.negative
              ? `<span class="pill fail"${titleAttr}>${esc(signalText)}</span>`
              : `<span class="muted small"${titleAttr}>${esc(signalText)}</span>`;
          }).join("")}</div>`
        : "";
      return `
        <div class="suggestion-box">
          <div class="row wrap gap-sm">
            <span class="suggestion-score">${scorePct}% match, ${esc(candidate.confidence || "low")} confidence, ${esc(candidate.matcher_name || "heuristic")}</span>
          </div>
          <div class="compare-grid">
            <div class="compare-side">
              <div class="name">${esc(left.name)}</div>
              <div class="item-card-meta">${esc(left.meta)}</div>
            </div>
            <div class="compare-side">
              <div class="name">${esc(right.name)}</div>
              <div class="item-card-meta">${esc(right.meta)}</div>
            </div>
          </div>
          ${signalsHtml}
          <div class="suggestion-reasons">${reasons.map(esc).join(", ")}</div>
          ${writable ? `<div class="item-card-actions">
            <button class="btn btn-ghost btn-sm" data-propose-identity="${esc(candidate.source_id)}|${esc(candidate.target_id)}|${esc(candidate.score)}|${esc(reasons.join("; "))}">Create candidate link</button>
          </div>` : ""}
        </div>
      `;
    }).join("")}`;
    bindIdentityRetry();
    suggestionsBox.querySelectorAll("[data-propose-identity]").forEach((button) => {
      button.addEventListener("click", () => {
        const parts = String(button.dataset.proposeIdentity || "").split("|");
        proposeIdentityCandidate(parts[0], parts[1], Number(parts[2] || 0), parts.slice(3).join("|"));
      });
    });
  }

  const edges = (state.map?.edges || []).filter((edge) => edge.kind === "same_as");
  const edgesBox = document.getElementById("identity-edges");
  if (!edges.length) {
    edgesBox.innerHTML = `<div class="empty-note">No identity candidate edges yet.</div>`;
  } else {
    edgesBox.innerHTML = edges.map((edge) => {
      const edgeStatus = String(edge.same_as_status || "candidate");
      const edgeStatusLabel = humanizeStatusLabel(edgeStatus);
      const statusClass = edgeStatus === "rejected" ? "fail" : "status-awaiting_approval";
      const left = entityInfo(edge.source_id);
      const right = entityInfo(edge.target_id);
      return `
        <div class="item-card">
          <div class="row wrap gap-sm">
            ${edgeStatus === "confirmed"
              ? `<span class="muted small">same as ${esc(edgeStatusLabel)}</span>`
              : `<span class="pill ${statusClass}">same as ${esc(edgeStatusLabel)}</span>`}
            <span class="item-card-title">${esc(left.name)} to ${esc(right.name)}</span>
          </div>
          <div class="item-card-meta">${esc(left.name)} (${esc(edge.source_id)}) to ${esc(right.name)} (${esc(edge.target_id)}), ${esc(edge.id)}${edge.note ? `, ${esc(edge.note)}` : ""}</div>
          ${writable ? `<input id="edge-note-${esc(edge.id)}" placeholder="Analyst note…" aria-label="Analyst note for identity edge ${esc(edge.id)}">
          <div class="item-card-actions">
            <button class="btn btn-green btn-sm" data-edge-decision="confirm" data-edge="${esc(edge.id)}">Confirm match</button>
            <button class="btn btn-danger btn-sm" data-edge-decision="reject" data-edge="${esc(edge.id)}">Reject</button>
            <button class="btn btn-ghost btn-sm" data-edge-decision="needs_review" data-edge="${esc(edge.id)}">Needs review</button>
          </div>` : ""}
        </div>
      `;
    }).join("");
    edgesBox.querySelectorAll("[data-edge]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const noteInput = document.getElementById(`edge-note-${btn.dataset.edge}`);
        decideEdge(btn.dataset.edge, btn.dataset.edgeDecision, noteInput ? noteInput.value.trim() : "");
      });
    });
  }
  updateBulkReviewBar();
}

function toggleReviewSelection(group, id, selected) {
  if (!id) return;
  const key = group === "approvals" ? "reviewSelectedApprovals" : "reviewSelectedFindings";
  const existing = new Set(state[key] || []);
  if (selected) existing.add(id);
  else existing.delete(id);
  state[key] = [...existing];
  updateBulkReviewBar();
}

function updateBulkReviewBar() {
  const approvalCount = state.reviewSelectedApprovals.length;
  const findingCount = state.reviewSelectedFindings.length;
  const running = Boolean(state.bulkReviewRunning);
  const writable = canWrite();
  const bar = document.getElementById("bulk-review-bar");
  if (bar) bar.setAttribute("aria-busy", running ? "true" : "false");
  const status = document.getElementById("bulk-review-status");
  if (status) {
    const bits = [];
    if (approvalCount) bits.push(`${approvalCount} approval${approvalCount === 1 ? "" : "s"}`);
    if (findingCount) bits.push(`${findingCount} finding${findingCount === 1 ? "" : "s"}`);
    status.textContent = !writable
      ? "Read-only role: approval decisions require an Analyst role."
      : running
        ? "Applying bulk decisions…"
        : bits.length
          ? `Selected ${bits.join(" and ")} for bulk review.`
          : "Select pending approvals or findings for bulk review.";
  }
  const setDisabled = (id, disabled) => {
    const button = document.getElementById(id);
    if (button) button.disabled = Boolean(disabled);
  };
  setDisabled("bulk-approve-approvals", !writable || running || approvalCount === 0);
  setDisabled("bulk-deny-approvals", !writable || running || approvalCount === 0);
  setDisabled("bulk-confirm-findings", !writable || running || findingCount === 0);
  setDisabled("bulk-reject-findings", !writable || running || findingCount === 0);
  setDisabled("bulk-clear-review", !writable || running || (approvalCount === 0 && findingCount === 0));
}

function clearReviewSelection() {
  state.reviewSelectedApprovals = [];
  state.reviewSelectedFindings = [];
  renderReview({ force: true });
}

function showBulkReviewResult(message, options = {}) {
  const box = document.getElementById("bulk-review-result");
  if (!box) return;
  const details = Array.isArray(options.details) ? options.details : [];
  box.classList.remove("hidden");
  box.classList.toggle("is-error", Boolean(options.error));
  box.setAttribute("role", options.error ? "alert" : "status");
  box.innerHTML = `
    <div>${esc(message)}</div>
    ${details.length ? `<ul>${details.map((line) => `<li>${esc(line)}</li>`).join("")}</ul>` : ""}
  `;
}

async function bulkResolveApprovals(approved) {
  if (state.bulkReviewRunning || !state.activeCaseId) return;
  if (!canWrite()) {
    toast(readOnlyMessage(), true);
    return;
  }
  const caseId = state.activeCaseId;
  const pendingIds = new Set(state.approvals.filter((item) => item.status === "pending").map((item) => item.id));
  const ids = state.reviewSelectedApprovals.filter((id) => pendingIds.has(id));
  if (!ids.length) {
    toast("Select at least one pending approval", true);
    return;
  }
  const label = approved ? "Approve" : "Deny";
  const ok = window.confirm(`${label} ${ids.length} pending approval${ids.length === 1 ? "" : "s"}? Each decision is recorded individually in the audit log.`);
  if (!ok) return;
  state.bulkReviewRunning = true;
  updateBulkReviewBar();
  const succeeded = [];
  const failed = [];
  const note = approved ? "Bulk analyst approval" : "Bulk analyst denial";
  for (const id of ids) {
    try {
      await api(`/api/cases/${caseId}/approvals/${id}`, {
        method: "POST",
        body: { approved, note },
      });
      succeeded.push(id);
    } catch (error) {
      failed.push({ id, error: error.message || "request failed" });
    }
  }
  state.bulkReviewRunning = false;
  updateBulkReviewBar();
  const succeededSet = new Set(succeeded);
  state.reviewSelectedApprovals = state.reviewSelectedApprovals.filter((id) => !succeededSet.has(id));
  const past = approved ? "Approved" : "Denied";
  const details = [
    ...succeeded.map((id) => `${id}: ${approved ? "approved" : "denied"}`),
    ...failed.map((item) => `${item.id}: ${item.error}`),
  ];
  const summary = `${past} ${succeeded.length} of ${ids.length} pending approval${ids.length === 1 ? "" : "s"}.${failed.length ? ` ${failed.length} failed.` : ""}`;
  showBulkReviewResult(summary, { error: failed.length > 0 && succeeded.length === 0, details });
  toast(summary, failed.length > 0);
  try {
    await refreshCaseData(false);
    schedulePoll();
  } catch (_) {
    // refreshCaseData reports its own errors
  }
}

async function bulkDecideFindings(decision) {
  if (state.bulkReviewRunning || !state.activeCaseId) return;
  if (!canWrite()) {
    toast(readOnlyMessage(), true);
    return;
  }
  const caseId = state.activeCaseId;
  const pendingIds = new Set((state.map?.nodes || [])
    .filter((node) => node.kind === "finding" && node.status !== "confirmed" && node.status !== "rejected")
    .map((node) => node.id));
  const ids = state.reviewSelectedFindings.filter((id) => pendingIds.has(id));
  if (!ids.length) {
    toast("Select at least one finding needing review", true);
    return;
  }
  const verb = decision === "confirm" ? "Confirm" : "Reject";
  const ok = window.confirm(`${verb} ${ids.length} finding${ids.length === 1 ? "" : "s"}? Each decision is recorded individually in the audit log.`);
  if (!ok) return;
  state.bulkReviewRunning = true;
  updateBulkReviewBar();
  const succeeded = [];
  const failed = [];
  const note = decision === "confirm" ? "Bulk analyst confirmation" : "Bulk analyst rejection";
  for (const id of ids) {
    try {
      await api(`/api/cases/${caseId}/decisions`, {
        method: "POST",
        body: { finding_id: id, decision, note },
      });
      succeeded.push(id);
    } catch (error) {
      failed.push({ id, error: error.message || "request failed" });
    }
  }
  state.bulkReviewRunning = false;
  updateBulkReviewBar();
  const succeededSet = new Set(succeeded);
  state.reviewSelectedFindings = state.reviewSelectedFindings.filter((id) => !succeededSet.has(id));
  const past = decision === "confirm" ? "Confirmed" : "Rejected";
  const details = [
    ...succeeded.map((id) => `${id}: ${decision === "confirm" ? "confirmed" : "rejected"}`),
    ...failed.map((item) => `${item.id}: ${item.error}`),
  ];
  const summary = `${past} ${succeeded.length} of ${ids.length} finding${ids.length === 1 ? "" : "s"}.${failed.length ? ` ${failed.length} failed.` : ""}`;
  showBulkReviewResult(summary, { error: failed.length > 0 && succeeded.length === 0, details });
  toast(summary, failed.length > 0);
  try {
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
  } catch (_) {
    // refreshCaseData reports its own errors
  }
}

function initBulkReview() {
  const bind = (id, handler) => {
    const button = document.getElementById(id);
    if (button) button.addEventListener("click", handler);
  };
  bind("bulk-approve-approvals", () => bulkResolveApprovals(true));
  bind("bulk-deny-approvals", () => bulkResolveApprovals(false));
  bind("bulk-confirm-findings", () => bulkDecideFindings("confirm"));
  bind("bulk-reject-findings", () => bulkDecideFindings("reject"));
  bind("bulk-clear-review", clearReviewSelection);
  updateBulkReviewBar();
}

function entityInfo(entityId) {
  const node = (state.map?.nodes || []).find((item) => item.id === entityId);
  if (node && node.kind === "entity") {
    const identifiers = (node.identifiers || []).join(", ");
    return {
      name: node.name,
      meta: `${node.entity_type}, ${node.id}${identifiers ? `, ${identifiers}` : ""}`,
    };
  }
  return { name: entityId, meta: entityId };
}

async function proposeIdentityCandidate(sourceId, targetId, score, reasons) {
  if (!canWrite()) {
    toast(readOnlyMessage(), true);
    return;
  }
  try {
    await api(`/api/cases/${state.activeCaseId}/identity/propose`, {
      method: "POST",
      body: {
        source_id: sourceId,
        target_id: targetId,
        rationale: reasons ? `Suggested match: ${reasons}` : "Suggested identity match",
        score: Number.isFinite(score) ? score : null,
      },
    });
    toast("Candidate identity edge created. Review and decide.");
    await refreshCaseData(false);
  } catch (error) {
    toast(error.message, true);
  }
}

async function decideEdge(edgeId, decision, note) {
  if (!canWrite()) {
    toast(readOnlyMessage(), true);
    return;
  }
  try {
    await api(`/api/cases/${state.activeCaseId}/edge-decisions`, {
      method: "POST",
      body: { edge_id: edgeId, decision, note: note || null },
    });
    toast(`Identity edge decision recorded: ${humanizeStatusLabel(decision)}`);
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
  } catch (error) {
    toast(error.message, true);
  }
}

function findingCard(node, withActions) {
  const statusClass = node.status === "rejected" ? "fail" : "status-awaiting_approval";
  const actions = withActions && canWrite() ? `
    <div class="review-select-line">
      <input type="checkbox" id="bulk-finding-select-${esc(node.id)}" data-review-finding-select="${esc(node.id)}" ${state.reviewSelectedFindings.includes(node.id) ? "checked" : ""} aria-label="Select finding ${esc(node.id)} for bulk decision">
      <label for="bulk-finding-select-${esc(node.id)}">Select for bulk decision</label>
    </div>
    <input id="review-note-${esc(node.id)}" placeholder="Analyst note…" aria-label="Analyst note for finding ${esc(node.id)}">
    <div class="item-card-actions">
      <button class="btn btn-green btn-sm" data-decide="confirm" data-finding="${esc(node.id)}">Confirm</button>
      <button class="btn btn-danger btn-sm" data-decide="reject" data-finding="${esc(node.id)}">Reject</button>
      <button class="btn btn-ghost btn-sm" data-decide="needs_review" data-finding="${esc(node.id)}">Needs review</button>
    </div>
  ` : "";
  return `
    <div class="item-card">
      <div class="row wrap">
        ${node.status === "confirmed"
          ? `<span class="muted small">${esc(humanizeStatusLabel(node.status))}</span>`
          : `<span class="pill ${statusClass}">${esc(humanizeStatusLabel(node.status))}</span>`}
        ${node.confidence ? `<span class="muted small">${esc(node.confidence)}</span>` : ""}
        <span class="item-card-title">${esc(node.claim)}</span>
      </div>
      <div class="item-card-meta">${esc(node.id)}, evidence: ${(node.evidence_ids || []).map(esc).join(", ")}</div>
      ${node.analyst_note ? `<div class="muted small" style="margin-top:5px">${esc(node.analyst_note)}</div>` : ""}
      ${actions}
    </div>
  `;
}

function bindFindingButtons(container) {
  container.querySelectorAll("[data-finding]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const noteInput = document.getElementById(`review-note-${btn.dataset.finding}`);
      decideFinding(btn.dataset.finding, btn.dataset.decide, noteInput ? noteInput.value.trim() : "");
    });
  });
}

export { reviewRenderSignature, renderReview, toggleReviewSelection, updateBulkReviewBar, clearReviewSelection, showBulkReviewResult, bulkResolveApprovals, bulkDecideFindings, initBulkReview, entityInfo, proposeIdentityCandidate, decideEdge, findingCard, bindFindingButtons };
