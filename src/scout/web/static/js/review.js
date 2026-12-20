function renderReview() {
  const pending = state.approvals.filter((item) => item.status === "pending");
  const resolved = state.approvals.filter((item) => item.status !== "pending");
  const approvalsBox = document.getElementById("approval-list");
  if (!pending.length) {
    approvalsBox.innerHTML = `<div class="empty-note">No pending approvals. Restricted runs pause here for active/noisy tools.</div>`;
  } else {
    approvalsBox.innerHTML = pending.map((item) => `
      <div class="item-card">
        <div class="item-card-title">${esc(item.tool_id)}</div>
        <div class="item-card-meta">approval ${esc(item.id)} · run ${esc(item.run_id)} · ${esc(fmtTime(item.created_at))}</div>
        <p class="muted small" style="margin-top:6px">${esc(item.rationale || "Analyst approval required")}</p>
        <pre class="raw" style="margin-top:8px;max-height:120px">${esc(JSON.stringify(item.arguments, null, 2))}</pre>
        <div class="item-card-actions">
          <input id="approval-note-${esc(item.id)}" placeholder="Optional decision note…" aria-label="Decision note for ${esc(item.tool_id)}">
          <button class="btn btn-green btn-sm" data-approve="${esc(item.id)}">Approve</button>
          <button class="btn btn-danger btn-sm" data-deny="${esc(item.id)}">Deny</button>
        </div>
      </div>
    `).join("");
    approvalsBox.querySelectorAll("[data-approve]").forEach((btn) => btn.addEventListener("click", () => resolveApproval(btn.dataset.approve, true)));
    approvalsBox.querySelectorAll("[data-deny]").forEach((btn) => btn.addEventListener("click", () => resolveApproval(btn.dataset.deny, false)));
  }
  const historyBox = document.getElementById("approval-history");
  historyBox.innerHTML = resolved.length
    ? resolved.map((item) => `
        <div class="item-card">
          <div class="row wrap">
            <span class="pill ${item.status === "approved" ? "pass" : "fail"}">${esc(item.status)}</span>
            <span class="item-card-title">${esc(item.tool_id)}</span>
          </div>
          <div class="item-card-meta">${esc(item.id)} · resolved ${esc(fmtTime(item.resolved_at))} by ${esc(item.resolved_by || "analyst")}</div>
          ${item.resolution_note ? `<div class="muted small" style="margin-top:5px">${esc(item.resolution_note)}</div>` : ""}
        </div>
      `).join("")
    : `<div class="empty-note">No resolved approvals.</div>`;

  const findings = (state.map?.nodes || []).filter((node) => node.kind === "finding");
  const reviewFindings = findings.filter((node) => node.status !== "confirmed" && node.status !== "rejected");
  const reviewBox = document.getElementById("review-findings");
  if (!reviewFindings.length) {
    reviewBox.innerHTML = `<div class="empty-note">No findings waiting for analyst review.</div>`;
  } else {
    reviewBox.innerHTML = reviewFindings.map((node) => findingCard(node, true)).join("");
    bindFindingButtons(reviewBox);
  }
  const allBox = document.getElementById("all-findings");
  allBox.innerHTML = findings.length
    ? findings.map((node) => findingCard(node, false)).join("")
    : `<div class="empty-note">No findings yet.</div>`;
  bindFindingButtons(allBox);

  const suggestionsBox = document.getElementById("identity-suggestions");
  const suggestions = state.identityCandidates || [];
  if (!suggestions.length) {
    suggestionsBox.innerHTML = `<div class="empty-note">No new identity suggestions. Add entity nodes with names/identifiers to generate candidates.</div>`;
  } else {
    suggestionsBox.innerHTML = suggestions.map((candidate) => {
      const left = entityInfo(candidate.source_id);
      const right = entityInfo(candidate.target_id);
      const scorePct = Math.round(Number(candidate.score || 0) * 100);
      return `
        <div class="suggestion-box">
          <div class="row wrap gap-sm">
            <span class="suggestion-score">${scorePct}% · ${esc(candidate.confidence || "low")} · ${esc(candidate.matcher_name || "heuristic")}</span>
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
          <div class="suggestion-reasons">${(candidate.reasons || []).map(esc).join(" · ")}</div>
          <div class="item-card-actions">
            <button class="btn btn-ghost btn-sm" data-propose-identity="${esc(candidate.source_id)}|${esc(candidate.target_id)}|${esc(candidate.score)}|${esc((candidate.reasons || []).join("; "))}">Create candidate link</button>
          </div>
        </div>
      `;
    }).join("");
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
    edgesBox.innerHTML = `<div class="empty-note">No same_as identity candidate edges yet.</div>`;
  } else {
    edgesBox.innerHTML = edges.map((edge) => {
      const statusClass = edge.same_as_status === "confirmed" ? "pass" : (edge.same_as_status === "rejected" ? "fail" : "status-awaiting_approval");
      const left = entityInfo(edge.source_id);
      const right = entityInfo(edge.target_id);
      return `
        <div class="item-card">
          <div class="row wrap gap-sm">
            <span class="pill ${statusClass}">same_as · ${esc(edge.same_as_status || "candidate")}</span>
            <span class="item-card-title">${esc(left.name)} → ${esc(right.name)}</span>
          </div>
          <div class="item-card-meta">${esc(left.name)} (${esc(edge.source_id)}) ↔ ${esc(right.name)} (${esc(edge.target_id)}) · ${esc(edge.id)}${edge.note ? ` · ${esc(edge.note)}` : ""}</div>
          <input id="edge-note-${esc(edge.id)}" placeholder="Analyst note…" aria-label="Analyst note for identity edge ${esc(edge.id)}">
          <div class="item-card-actions">
            <button class="btn btn-green btn-sm" data-edge-decision="confirm" data-edge="${esc(edge.id)}">Confirm match</button>
            <button class="btn btn-danger btn-sm" data-edge-decision="reject" data-edge="${esc(edge.id)}">Reject</button>
            <button class="btn btn-ghost btn-sm" data-edge-decision="needs_review" data-edge="${esc(edge.id)}">Needs review</button>
          </div>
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
}

function entityInfo(entityId) {
  const node = (state.map?.nodes || []).find((item) => item.id === entityId);
  if (node && node.kind === "entity") {
    const identifiers = (node.identifiers || []).join(", ");
    return {
      name: node.name,
      meta: `${node.entity_type} · ${node.id}${identifiers ? ` · ${identifiers}` : ""}`,
    };
  }
  return { name: entityId, meta: entityId };
}

async function proposeIdentityCandidate(sourceId, targetId, score, reasons) {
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
    toast("Candidate identity edge created — review and decide");
    await refreshCaseData(false);
  } catch (error) {
    toast(error.message, true);
  }
}

async function decideEdge(edgeId, decision, note) {
  try {
    await api(`/api/cases/${state.activeCaseId}/edge-decisions`, {
      method: "POST",
      body: { edge_id: edgeId, decision, note: note || null },
    });
    toast(`Identity edge decision recorded: ${decision}`);
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
  } catch (error) {
    toast(error.message, true);
  }
}

function findingCard(node, withActions) {
  const statusClass = node.status === "confirmed" ? "pass" : (node.status === "rejected" ? "fail" : "status-awaiting_approval");
  const actions = withActions ? `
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
        <span class="pill ${statusClass}">${esc(node.status)}</span>
        ${node.confidence ? `<span class="pill">${esc(node.confidence)}</span>` : ""}
        <span class="item-card-title">${esc(node.claim)}</span>
      </div>
      <div class="item-card-meta">${esc(node.id)} · evidence: ${(node.evidence_ids || []).map(esc).join(", ")}</div>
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
