const TOKEN = document.querySelector('meta[name="scout-token"]').content;

const state = {
  config: null,
  cases: [],
  activeCaseId: null,
  activeCase: null,
  map: null,
  evidence: [],
  approvals: [],
  runs: [],
  report: null,
  selectedEvidenceId: null,
  selectedEvidenceDetail: null,
  selectedRunId: null,
  replay: null,
  benchmark: null,
  benchmarkAvailable: false,
  activeTab: "map",
  pollTimer: null,
  modalMode: null,
};

const NODE_KINDS = [
  "question",
  "hypothesis",
  "lead",
  "entity",
  "evidence",
  "finding",
  "contradiction",
  "gap",
  "report",
];

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch]));
}

function fmtTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
}

function toast(message, isError = false) {
  const node = document.getElementById("toast");
  node.textContent = message;
  node.classList.toggle("error", isError);
  node.classList.remove("hidden");
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => node.classList.add("hidden"), 4200);
}

async function api(path, options = {}) {
  const headers = { "X-Scout-Token": TOKEN, ...(options.headers || {}) };
  let body = options.body;
  if (body !== undefined && typeof body !== "string" && !(body instanceof Blob)) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  const response = await fetch(path, { ...options, headers, body });
  if (!response.ok) {
    let detail = "";
    try {
      const text = await response.text();
      try {
        const parsed = JSON.parse(text);
        detail = parsed.detail ? (typeof parsed.detail === "string" ? parsed.detail : JSON.stringify(parsed.detail)) : text;
      } catch (_) {
        detail = text;
      }
    } catch (_) {
      detail = `HTTP ${response.status}`;
    }
    throw new Error(detail || `HTTP ${response.status}`);
  }
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) return response.json();
  return response.text();
}

// ------------------------------------------------------------------ render core

function renderCaseList() {
  const container = document.getElementById("case-list");
  if (!state.cases.length) {
    container.innerHTML = `<div class="empty-note">No local cases yet.</div>`;
    return;
  }
  container.innerHTML = state.cases
    .map((item) => `
      <button class="case-item ${item.id === state.activeCaseId ? "active" : ""}" data-case-id="${esc(item.id)}">
        <div class="case-item-title">${esc(item.title)}</div>
        <div class="case-item-meta">${esc(item.selector)} · ${esc(item.status)}</div>
      </button>
    `)
    .join("");
  container.querySelectorAll("[data-case-id]").forEach((btn) => {
    btn.addEventListener("click", () => selectCase(btn.dataset.caseId));
  });
}

function renderHeader() {
  const c = state.activeCase;
  if (!c) return;
  document.getElementById("case-id").textContent = `CASE · ${c.id}`;
  document.getElementById("case-title").textContent = c.title;
  document.getElementById("case-meta").innerHTML = `
    <span class="pill">selector ${esc(c.selector)}</span>
    <span class="pill">mode ${esc(c.status)}</span>
    <span class="pill">created ${esc(fmtTime(c.created_at))}</span>
  `;
  const latest = state.runs[0];
  const pill = document.getElementById("active-run-status");
  if (latest) {
    pill.textContent = `latest run · ${latest.status}`;
    pill.className = `run-status-pill status-${latest.status}`;
  } else {
    pill.className = "run-status-pill hidden";
  }
  const scope = document.getElementById("case-scope");
  scope.innerHTML = `
    <div class="scope-row"><div class="lbl">Question</div><div>${esc(c.question)}</div></div>
    <div class="scope-row"><div class="lbl">Selector</div><div>${esc(c.selector)}</div></div>
    <div class="scope-row"><div class="lbl">Scope</div><div>${esc(c.scope)}</div></div>
    <div class="scope-row"><div class="lbl">Authorization</div><div>${esc(c.authorization)}</div></div>
  `;
}

function nodeTitle(node) {
  switch (node.kind) {
    case "question": return node.question;
    case "hypothesis": return node.statement;
    case "lead": return node.description;
    case "entity": return `${node.entity_type}: ${node.name}`;
    case "evidence": return node.summary || node.evidence_id;
    case "finding": return node.claim;
    case "contradiction": return node.description;
    case "gap": return `${node.question} — ${node.reason}`;
    case "report": return node.title;
    default: return node.id;
  }
}

function nodeMeta(node) {
  const bits = [];
  if (node.status) bits.push(node.status);
  if (node.kind === "finding" && node.evidence_ids) bits.push(`${node.evidence_ids.length} evidence`);
  if (node.kind === "entity" && node.identifiers && node.identifiers.length) bits.push(node.identifiers.join(", "));
  return bits.join(" · ");
}

function renderMap() {
  const map = state.map || { nodes: [], edges: [] };
  document.getElementById("map-stats").textContent = `${map.nodes.length} nodes · ${map.edges.length} edges`;
  const board = document.getElementById("map-board");
  board.innerHTML = NODE_KINDS.map((kind) => {
    const nodes = map.nodes.filter((node) => node.kind === kind);
    const cards = nodes.map((node) => `
      <div class="node-card node-${esc(node.kind)}" data-node-id="${esc(node.id)}" data-node-kind="${esc(node.kind)}">
        <span class="node-badge">${esc(node.kind)}</span>
        <div class="node-title">${esc(nodeTitle(node))}</div>
        ${nodeMeta(node) ? `<div class="node-id">${esc(nodeMeta(node))}</div>` : ""}
        <div class="node-id">${esc(node.id)}</div>
      </div>
    `).join("");
    return `
      <div class="lane">
        <div class="lane-head">
          <span class="lane-title">${esc(kind)}</span>
          <span class="lane-count">${nodes.length}</span>
        </div>
        ${cards || `<div class="muted small">—</div>`}
      </div>
    `;
  }).join("");
  board.querySelectorAll("[data-node-id]").forEach((card) => {
    card.addEventListener("click", () => handleNodeClick(card.dataset.nodeId));
  });
  const edges = document.getElementById("edge-list");
  if (!map.edges.length) {
    edges.innerHTML = `<div class="empty-note">No edges yet.</div>`;
  } else {
    edges.innerHTML = map.edges.map((edge) => `
      <div class="edge-item">
        <span class="edge-kind">${esc(edge.kind)}${edge.same_as_status ? ` (${esc(edge.same_as_status)})` : ""}</span>
        <br>${esc(edge.source_id)} → ${esc(edge.target_id)}
      </div>
    `).join("");
  }
}

function handleNodeClick(nodeId) {
  const node = (state.map?.nodes || []).find((item) => item.id === nodeId);
  if (!node) return;
  if (node.kind === "evidence") {
    switchTab("evidence");
    selectEvidence(node.evidence_id);
    return;
  }
  if (node.kind === "finding") {
    switchTab("review");
    return;
  }
  openModal("NODE DETAIL", "Research map node", `
    <pre class="raw">${esc(JSON.stringify(node, null, 2))}</pre>
  `);
}

function renderEvidenceList() {
  const container = document.getElementById("evidence-list");
  if (!state.evidence.length) {
    container.innerHTML = `<div class="empty-note">No evidence retained yet. Start a run with a passive tool.</div>`;
    return;
  }
  container.innerHTML = state.evidence.map((item) => `
    <button class="evidence-item ${item.id === state.selectedEvidenceId ? "active" : ""}" data-evidence-id="${esc(item.id)}">
      <div class="evidence-id">${esc(item.id)}</div>
      <div class="evidence-url">${esc(item.source_url)}</div>
      <div class="evidence-sha">${esc(item.sha256.slice(0, 24))}… · ${item.size_bytes} bytes</div>
    </button>
  `).join("");
  container.querySelectorAll("[data-evidence-id]").forEach((btn) => {
    btn.addEventListener("click", () => selectEvidence(btn.dataset.evidenceId));
  });
}

async function selectEvidence(evidenceId) {
  state.selectedEvidenceId = evidenceId;
  renderEvidenceList();
  const detailBox = document.getElementById("evidence-detail");
  try {
    const detail = await api(`/api/cases/${state.activeCaseId}/evidence/${evidenceId}`);
    state.selectedEvidenceDetail = detail;
    renderEvidenceDetail();
  } catch (error) {
    detailBox.innerHTML = `<div class="muted">${esc(error.message)}</div>`;
    toast(error.message, true);
  }
}

function renderEvidenceDetail() {
  const box = document.getElementById("evidence-detail");
  const detail = state.selectedEvidenceDetail;
  if (!detail) {
    box.innerHTML = `<div class="muted">Select an evidence item to inspect raw snapshot and provenance.</div>`;
    return;
  }
  box.innerHTML = `
    <h3>Provenance metadata</h3>
    <table class="kv-table">
      <tr><td>Evidence ID</td><td class="mono">${esc(detail.id)}</td></tr>
      <tr><td>Source URL</td><td class="mono">${esc(detail.source_url)}</td></tr>
      <tr><td>Retrieved</td><td>${esc(fmtTime(detail.retrieved_at))}</td></tr>
      <tr><td>Content type</td><td class="mono">${esc(detail.content_type)}</td></tr>
      <tr><td>SHA-256</td><td class="mono">${esc(detail.sha256)}</td></tr>
      <tr><td>Size</td><td>${detail.size_bytes} bytes</td></tr>
      <tr><td>Blob ref</td><td class="mono">${esc(detail.blob_ref)}</td></tr>
      <tr><td>Blob present</td><td>${detail.blob_exists ? "yes" : "NO"}</td></tr>
      <tr><td>Tool call</td><td class="mono">${esc(detail.tool_call_id)}</td></tr>
      <tr><td>Tool inputs</td><td class="mono">${esc(JSON.stringify(detail.tool_inputs))}</td></tr>
      <tr><td>Parser</td><td class="mono">${esc(detail.parser_version)}</td></tr>
      <tr><td>Run / branch</td><td class="mono">${esc(detail.run_id || "—")} / ${esc(detail.branch_id || "—")}</td></tr>
      <tr><td>Retention</td><td>${esc(detail.retention_policy || "—")}</td></tr>
      <tr><td>Redactions</td><td>${(detail.redactions || []).map(esc).join(", ") || "—"}</td></tr>
    </table>
    <h3>Raw snapshot ${detail.truncated ? "(truncated for display)" : ""}</h3>
    <pre class="raw">${esc(detail.raw_text)}</pre>
  `;
}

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
          <input id="approval-note-${esc(item.id)}" placeholder="Optional decision note…">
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
}

function findingCard(node, withActions) {
  const statusClass = node.status === "confirmed" ? "pass" : (node.status === "rejected" ? "fail" : "status-awaiting_approval");
  const actions = withActions ? `
    <input id="review-note-${esc(node.id)}" placeholder="Analyst note…">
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
      return `
        <div class="run-item">
          <div class="run-item-head">
            <div>
              <div class="run-id">${esc(run.id)}</div>
              <div class="item-card-meta">
                <span class="pill status-${esc(run.status)}">${esc(run.status)}</span>
                mode ${esc(run.mode)} · playbook ${esc(run.playbook)} · max ${run.max_steps} steps
                · provider ${esc(run.provider_name || "—")}/${esc(run.model_name || "—")}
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

function renderReport() {
  const container = document.getElementById("report-body");
  const report = state.report;
  if (!report) {
    container.innerHTML = `<div class="empty-note">Loading report…</div>`;
    return;
  }
  const summary = report.summary;
  const stat = (label, value, cls = "") => `
    <div class="stat"><div class="stat-value ${cls}">${esc(value)}</div><div class="stat-label">${esc(label)}</div></div>
  `;
  const confirmed = report.confirmed_findings.length
    ? report.confirmed_findings.map((finding) => `
        <div class="finding-box">
          <div class="finding-claim">${esc(finding.claim)}</div>
          <div class="item-card-meta">${esc(finding.id)} · ${esc(finding.status)}</div>
          ${finding.evidence.map((ev) => `
            <span class="citation">↳ <a href="#" data-open-evidence="${esc(ev.id)}">${esc(ev.id)}</a> — ${esc(ev.source_url)} — sha256 ${esc(ev.sha256)} — tool call ${esc(ev.tool_call_id)} — ${esc(fmtTime(ev.retrieved_at))}</span>
          `).join("")}
        </div>
      `).join("")
    : `<div class="empty-note">No confirmed findings yet. Confirm a reviewed finding or run unrestricted.</div>`;
  const review = report.findings_needing_review.length
    ? report.findings_needing_review.map((finding) => `
        <div class="item-card">
          <div class="row wrap"><span class="pill status-awaiting_approval">${esc(finding.status)}</span><span class="item-card-title">${esc(finding.claim)}</span></div>
          <div class="item-card-meta">${esc(finding.id)} · evidence ${(finding.evidence || []).map((ev) => esc(ev.id)).join(", ")}</div>
        </div>
      `).join("")
    : `<div class="empty-note">No findings awaiting review.</div>`;
  const gaps = report.gaps.length
    ? report.gaps.map((gap) => `<div class="item-card"><span class="pill status-awaiting_approval">gap · ${esc(gap.status)}</span><div class="item-card-title" style="margin-top:5px">${esc(gap.question)}</div><div class="muted small">${esc(gap.reason)}</div></div>`).join("")
    : `<div class="empty-note">No gaps recorded.</div>`;
  const hypotheses = report.hypotheses.length
    ? report.hypotheses.map((item) => `<div class="item-card"><span class="pill">hypothesis · ${esc(item.status)}</span><div class="item-card-title" style="margin-top:5px">${esc(item.statement)}</div></div>`).join("")
    : `<div class="empty-note">No hypotheses.</div>`;
  const contradictions = report.contradictions.length
    ? report.contradictions.map((item) => `<div class="item-card"><span class="pill fail">contradiction</span><div class="item-card-title" style="margin-top:5px">${esc(item.description)}</div></div>`).join("")
    : `<div class="empty-note">No contradictions.</div>`;
  const sources = report.source_appendix.length
    ? report.source_appendix.map((source) => `
        <div class="source-item">
          <a href="#" data-open-evidence="${esc(source.id)}">${esc(source.id)}</a> — ${esc(source.source_url)}<br>
          sha256 ${esc(source.sha256)} · blob ${esc(source.blob_ref)}<br>
          tool call ${esc(source.tool_call_id)} · parser ${esc(source.parser_version)} · retrieved ${esc(fmtTime(source.retrieved_at))}
        </div>
      `).join("")
    : `<div class="empty-note">No retained sources.</div>`;
  const runs = report.runs.length
    ? report.runs.map((run) => `<div class="item-card"><div class="mono">${esc(run.id)}</div><div class="item-card-meta">${esc(run.status)} · mode ${esc(run.mode)} · playbook ${esc(run.playbook)} · created ${esc(fmtTime(run.created_at))}</div></div>`).join("")
    : `<div class="empty-note">No runs.</div>`;
  container.innerHTML = `
    <div class="row wrap" style="margin-bottom:14px">
      <span class="pill ${report.event_chain_valid ? "pass" : "fail"}">${report.event_chain_valid ? "event chain valid" : "EVENT CHAIN INVALID"}</span>
      <span class="pill">generated ${esc(fmtTime(report.generated_at))}</span>
      <span class="pill">report ${esc(report.id)}</span>
    </div>
    <div class="report-summary-grid">
      ${stat("confirmed", summary.confirmed_findings)}
      ${stat("review", summary.findings_needing_review)}
      ${stat("rejected", summary.rejected_findings)}
      ${stat("gaps", summary.gaps)}
      ${stat("evidence", summary.evidence_items)}
      ${stat("runs", summary.runs)}
    </div>
    <div class="report-section">
      <h3>Confirmed findings</h3>
      <div class="stack">${confirmed}</div>
    </div>
    <div class="report-section">
      <h3>Findings needing analyst review</h3>
      <div class="stack">${review}</div>
    </div>
    <div class="split-grid">
      <div class="report-section"><h3>Gaps</h3><div class="stack">${gaps}</div></div>
      <div class="report-section"><h3>Hypotheses</h3><div class="stack">${hypotheses}</div></div>
    </div>
    <div class="report-section"><h3>Contradictions</h3><div class="stack">${contradictions}</div></div>
    <div class="report-section"><h3>Source appendix</h3><div class="stack">${sources}</div></div>
    <div class="report-section"><h3>Run log</h3><div class="stack">${runs}</div>
      <details style="margin-top:10px"><summary class="muted small">Event log (${report.event_log.length} events)</summary>
        <div class="timeline" style="margin-top:8px">${report.event_log.map((event) => `
          <div class="timeline-item"><div class="timeline-seq">#${event.seq}</div><div class="timeline-type">${esc(event.type)}</div><div class="timeline-body">${esc(event.actor)} · ${esc(fmtTime(event.timestamp))}${event.run_id ? ` · ${esc(event.run_id)}` : ""}</div></div>
        `).join("")}</div>
      </details>
    </div>
    ${report.excluded_findings && report.excluded_findings.length ? `<div class="report-section"><h3>Excluded unsupported findings</h3><div class="stack">${report.excluded_findings.map((item) => `<div class="item-card"><div class="mono">${esc(item.finding_id)}</div><div class="muted small">${esc(item.reason)}</div></div>`).join("")}</div></div>` : ""}
  `;
  container.querySelectorAll("[data-open-evidence]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      switchTab("evidence");
      selectEvidence(link.dataset.openEvidence);
    });
  });
}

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
    reproducibility_traceability: "Reproducibility",
    mean_time_to_result_seconds: "Mean time / case (s)",
    mean_cost_per_case_usd: "Mean cost / case ($)",
    mean_tool_calls_per_case: "Mean tool calls / case",
  };
  const metricCards = Object.entries(labels).map(([key, label]) => `
    <div class="stat">
      <div class="stat-value">${esc(metrics[key] ?? "—")}</div>
      <div class="stat-label">${esc(label)}</div>
    </div>
  `).join("");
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
      <td>${esc(task.elapsed_seconds)}s</td>
      <td>${esc(task.cost_usd)}</td>
    </tr>
  `).join("");
  container.innerHTML = `
    <div class="row wrap" style="margin-bottom:14px">
      <span class="pill">${esc(result.benchmark || "benchmark")}</span>
      <span class="pill">v${esc(result.version || "—")}</span>
      <span class="pill">generated ${esc(fmtTime(result.generated_at))}</span>
    </div>
    <div class="metrics-grid">${metricCards}</div>
    <h3>Tasks</h3>
    <div style="overflow-x:auto">
      <table class="data-table">
        <thead><tr><th>Task</th><th>Selector</th><th>Result</th><th>Run</th><th>Findings</th><th>FP</th><th>Citation</th><th>Chain</th><th>Steps</th><th>Tools</th><th>Time</th><th>Cost</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <h3 class="mt">Methodology</h3>
    <p class="muted small">${esc(result.methodology || "")}</p>
  `;
}

function renderCaseData() {
  renderHeader();
  renderMap();
  renderEvidenceList();
  if (state.selectedEvidenceDetail && state.selectedEvidenceId) renderEvidenceDetail();
  renderReview();
  renderRuns();
  if (state.activeTab === "report") renderReport();
  updateCounts();
}

function updateCounts() {
  const map = state.map || { nodes: [] };
  document.getElementById("tab-count-map").textContent = map.nodes.length;
  document.getElementById("tab-count-evidence").textContent = state.evidence.length;
  const pendingApprovals = state.approvals.filter((a) => a.status === "pending").length;
  const reviewFindings = map.nodes.filter((n) => n.kind === "finding" && !["confirmed", "rejected"].includes(n.status)).length;
  document.getElementById("tab-count-review").textContent = pendingApprovals + reviewFindings;
  document.getElementById("tab-count-runs").textContent = state.runs.length;
}

// ------------------------------------------------------------------ data actions

async function loadConfig() {
  try {
    state.config = await api("/api/config");
    const provider = state.config.provider;
    document.getElementById("provider-badge").textContent = `provider: ${provider.name} · ${provider.mode}`;
    const playbookSelect = document.getElementById("run-playbook");
    playbookSelect.innerHTML = (state.config.playbooks || [])
      .map((playbook) => `<option value="${esc(playbook.name)}">${esc(playbook.name)} v${esc(playbook.version)}</option>`)
      .join("");
    if ((state.config.playbooks || []).some((playbook) => playbook.name === "person_username")) {
      playbookSelect.value = "person_username";
    }
  } catch (error) {
    document.getElementById("provider-badge").textContent = "provider: error";
    toast(error.message, true);
  }
}

async function loadCases() {
  state.cases = await api("/api/cases");
  renderCaseList();
}

async function selectCase(caseId) {
  state.activeCaseId = caseId;
  state.selectedEvidenceId = null;
  state.selectedEvidenceDetail = null;
  state.selectedRunId = null;
  state.replay = null;
  state.report = null;
  state.activeTab = "map";
  renderCaseList();
  document.getElementById("empty-state").classList.add("hidden");
  document.getElementById("case-view").classList.remove("hidden");
  switchTab("map");
  try {
    state.activeCase = await api(`/api/cases/${caseId}`);
    await refreshCaseData(false);
    if (hasActiveRun()) schedulePoll();
  } catch (error) {
    toast(error.message, true);
  }
}

function hasActiveRun() {
  return state.runs.some((run) => ["running", "awaiting_approval"].includes(run.status));
}

function isEditing() {
  const active = document.activeElement;
  return active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName);
}

async function refreshCaseData(silent = false) {
  const caseId = state.activeCaseId;
  if (!caseId) return;
  try {
    const [activeCase, map, evidence, approvals, runs] = await Promise.all([
      api(`/api/cases/${caseId}`),
      api(`/api/cases/${caseId}/map`),
      api(`/api/cases/${caseId}/evidence`),
      api(`/api/cases/${caseId}/approvals`),
      api(`/api/cases/${caseId}/runs`),
    ]);
    if (state.activeCaseId !== caseId) return;
    const wasActive = hasActiveRun();
    state.activeCase = activeCase;
    state.map = map;
    state.evidence = evidence;
    state.approvals = approvals;
    state.runs = runs;
    if (state.selectedEvidenceId && !evidence.some((item) => item.id === state.selectedEvidenceId)) {
      state.selectedEvidenceId = null;
      state.selectedEvidenceDetail = null;
    }
    if (!silent || !isEditing()) renderCaseData();
    const nowActive = hasActiveRun();
    if (wasActive && !nowActive) {
      await loadCases();
      if (state.activeTab === "report") await loadReport(true);
      if (state.activeTab === "review") renderReview();
    }
  } catch (error) {
    if (!silent) toast(error.message, true);
  }
}

function schedulePoll() {
  if (state.pollTimer) return;
  state.pollTimer = setInterval(async () => {
    if (!state.activeCaseId) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
      return;
    }
    await refreshCaseData(true);
    if (!hasActiveRun()) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
      await refreshCaseData(false);
      await loadCases();
      if (state.activeTab === "report") await loadReport(true);
    }
  }, 1200);
}

async function startRun() {
  if (!state.activeCaseId) return;
  const button = document.getElementById("start-run-btn");
  button.disabled = true;
  try {
    const mode = document.getElementById("run-mode").value;
    const playbook = document.getElementById("run-playbook").value || "person_username";
    const maxSteps = Number(document.getElementById("run-max-steps").value) || 12;
    const run = await api(`/api/cases/${state.activeCaseId}/runs`, {
      method: "POST",
      body: { mode, playbook, max_steps: maxSteps },
    });
    toast(`Run started: ${run.id}`);
    switchTab("runs");
    await refreshCaseData(false);
    schedulePoll();
  } catch (error) {
    toast(error.message, true);
  } finally {
    button.disabled = false;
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

async function inspectRun(runId) {
  try {
    state.selectedRunId = runId;
    state.replay = await api(`/api/cases/${state.activeCaseId}/runs/${runId}/replay`, { method: "POST" });
    renderReplay();
    document.getElementById("replay-panel").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) {
    toast(error.message, true);
  }
}

async function resolveApproval(approvalId, approved) {
  const noteInput = document.getElementById(`approval-note-${approvalId}`);
  const note = noteInput ? noteInput.value.trim() : "";
  try {
    await api(`/api/cases/${state.activeCaseId}/approvals/${approvalId}`, {
      method: "POST",
      body: { approved, note: note || null },
    });
    toast(approved ? "Approval granted" : "Approval denied");
    await refreshCaseData(false);
    schedulePoll();
  } catch (error) {
    toast(error.message, true);
  }
}

async function decideFinding(findingId, decision, note) {
  try {
    await api(`/api/cases/${state.activeCaseId}/decisions`, {
      method: "POST",
      body: { finding_id: findingId, decision, note: note || null },
    });
    toast(`Finding decision recorded: ${decision}`);
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
  } catch (error) {
    toast(error.message, true);
  }
}

async function loadReport(silent = false) {
  if (!state.activeCaseId) return;
  try {
    state.report = await api(`/api/cases/${state.activeCaseId}/report?format=json`);
    renderReport();
  } catch (error) {
    if (!silent) toast(error.message, true);
  }
}

async function generateReport() {
  try {
    await api(`/api/cases/${state.activeCaseId}/report/generate`, { method: "POST" });
    toast("Report generation event recorded");
    await loadReport(true);
    await refreshCaseData(true);
  } catch (error) {
    toast(error.message, true);
  }
}

async function downloadReport(format) {
  try {
    const response = await fetch(`/api/cases/${state.activeCaseId}/report?format=${format}`, {
      headers: { "X-Scout-Token": TOKEN },
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const blob = await response.blob();
    const ext = format === "markdown" ? "md" : format;
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${state.activeCaseId}-scout-report.${ext}`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  } catch (error) {
    toast(error.message, true);
  }
}

async function exportCase() {
  if (!state.activeCaseId) return;
  try {
    const response = await fetch(`/api/cases/${state.activeCaseId}/export`, {
      headers: { "X-Scout-Token": TOKEN },
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${state.activeCaseId}-scout-bundle.zip`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
    toast("Case bundle exported");
  } catch (error) {
    toast(error.message, true);
  }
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
    button.textContent = "Run benchmark";
  }
}

// ------------------------------------------------------------------ UI plumbing

function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tab);
  });
  ["map", "evidence", "review", "runs", "report", "benchmark"].forEach((name) => {
    document.getElementById(`tab-${name}`).classList.toggle("hidden", name !== tab);
  });
  if (tab === "report") loadReport(false);
  if (tab === "benchmark") loadBenchmark();
  if (tab === "evidence" && state.selectedEvidenceId && !state.selectedEvidenceDetail) {
    selectEvidence(state.selectedEvidenceId);
  }
}

function openModal(eyebrow, title, html) {
  document.getElementById("modal-eyebrow").textContent = eyebrow;
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-content").innerHTML = html;
  document.getElementById("modal-overlay").classList.remove("hidden");
}

function closeModal() {
  document.getElementById("modal-overlay").classList.add("hidden");
  document.getElementById("modal-content").innerHTML = "";
  state.modalMode = null;
}

function openNewCaseModal() {
  state.modalMode = "new-case";
  openModal("NEW CASE", "Create investigation case", `
    <form id="new-case-form" class="form-grid">
      <div class="field">
        <label for="case-title-input">Title</label>
        <input id="case-title-input" required placeholder="e.g. Synthetic @demo investigation">
      </div>
      <div class="field">
        <label for="case-question-input">Question</label>
        <input id="case-question-input" required value="Which profiles belong to @demo?">
      </div>
      <div class="field-row">
        <div class="field">
          <label for="case-selector-input">Selector</label>
          <input id="case-selector-input" required value="@demo">
        </div>
        <div class="field">
          <label for="case-scope-input">Scope</label>
          <input id="case-scope-input" required value="Synthetic fixture only; offline">
        </div>
      </div>
      <div class="field">
        <label for="case-auth-input">Authorization / legal basis</label>
        <input id="case-auth-input" required value="Synthetic fixture data; authorized test case">
      </div>
      <p class="hint">All case state, evidence snapshots, and runs stay in your local Scout data directory.</p>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="cancel-case-btn">Cancel</button>
        <button type="submit" class="btn btn-primary">Create case</button>
      </div>
    </form>
  `);
  document.getElementById("cancel-case-btn").addEventListener("click", closeModal);
  document.getElementById("new-case-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.submitter;
    if (button) button.disabled = true;
    try {
      const payload = {
        title: document.getElementById("case-title-input").value.trim(),
        question: document.getElementById("case-question-input").value.trim(),
        selector: document.getElementById("case-selector-input").value.trim(),
        scope: document.getElementById("case-scope-input").value.trim(),
        authorization: document.getElementById("case-auth-input").value.trim(),
      };
      const created = await api("/api/cases", { method: "POST", body: payload });
      closeModal();
      await loadCases();
      await selectCase(created.id);
      toast(`Case created: ${created.id}`);
    } catch (error) {
      toast(error.message, true);
      if (button) button.disabled = false;
    }
  });
}

function openConfigModal() {
  const config = state.config;
  if (!config) {
    openModal("SYSTEM", "Local configuration", `<div class="muted">Loading config failed.</div>`);
    return;
  }
  openModal("SYSTEM", "Local configuration", `
    <div class="kv-table-wrapper">
      <table class="kv-table">
        <tr><td>Provider</td><td class="mono">${esc(config.provider.name)} · ${esc(config.provider.model)} (${esc(config.provider.mode)})</td></tr>
        <tr><td>Capabilities</td><td class="mono">${esc(JSON.stringify(config.provider.capabilities))}</td></tr>
        <tr><td>Data dir</td><td class="mono">${esc(config.data_dir)}</td></tr>
        <tr><td>Local-first</td><td>${config.local_first ? "yes" : "no"} · telemetry: ${config.telemetry ? "yes" : "no"}</td></tr>
        <tr><td>Playbooks</td><td class="mono">${esc((config.playbooks || []).map((p) => `${p.name}@${p.version}`).join(", "))}</td></tr>
      </table>
    </div>
    <h3>MCP tools (${(config.tools || []).length})</h3>
    ${config.tool_error ? `<div class="fail">${esc(config.tool_error)}</div>` : ""}
    <div class="stack">
      ${(config.tools || []).map((tool) => `
        <div class="item-card">
          <div class="mono" style="color:var(--accent)">${esc(tool.id)}</div>
          <div class="item-card-meta">${esc(tool.tool_class)} · noise ${esc(tool.noise_level)} · parser ${esc(tool.parser_version || "—")}</div>
          <div class="muted small" style="margin-top:4px">${esc(tool.description)}</div>
        </div>
      `).join("") || `<div class="empty-note">No MCP tools connected.</div>`}
    </div>
    <h3 class="mt">Raw config</h3>
    <pre class="raw">${esc(JSON.stringify(config, null, 2))}</pre>
  `);
}

async function init() {
  document.getElementById("new-case-btn").addEventListener("click", openNewCaseModal);
  document.getElementById("empty-new-case-btn").addEventListener("click", openNewCaseModal);
  document.getElementById("close-modal-btn").addEventListener("click", closeModal);
  document.getElementById("modal-overlay").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeModal();
  });
  document.getElementById("open-config-btn").addEventListener("click", openConfigModal);
  document.getElementById("refresh-btn").addEventListener("click", async () => {
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(false);
    toast("Refreshed");
  });
  document.getElementById("export-btn").addEventListener("click", exportCase);
  document.getElementById("start-run-btn").addEventListener("click", startRun);
  document.getElementById("close-replay-btn").addEventListener("click", () => {
    state.replay = null;
    renderReplay();
  });
  document.getElementById("refresh-report-btn").addEventListener("click", () => loadReport(false));
  document.getElementById("generate-report-btn").addEventListener("click", generateReport);
  document.querySelectorAll("[data-download-report]").forEach((btn) => {
    btn.addEventListener("click", () => downloadReport(btn.dataset.downloadReport));
  });
  document.getElementById("run-benchmark-btn").addEventListener("click", runBenchmark);
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  await loadConfig();
  await loadCases();
  await loadBenchmark();
  if (!state.cases.length) {
    document.getElementById("empty-state").classList.remove("hidden");
    document.getElementById("case-view").classList.add("hidden");
  } else {
    document.getElementById("empty-state").classList.add("hidden");
    document.getElementById("case-view").classList.remove("hidden");
    await selectCase(state.cases[0].id);
  }
}

init().catch((error) => toast(error.message, true));
