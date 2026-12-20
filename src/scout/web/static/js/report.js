import { esc, fmtTime, isRenderUnchanged, state } from "./core.js";
import { selectEvidence } from "./evidence.js";
import { switchTab } from "./shell.js";

function renderReport() {
  const container = document.getElementById("report-body");
  const report = state.report;
  if (isRenderUnchanged("report", report ? JSON.stringify(report) : "empty")) return;
  if (!report) {
    container.innerHTML = `<div class="empty-note" role="status">Loading report…</div>`;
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
          <div class="item-card-meta">${esc(finding.id)} · ${esc(finding.status)}${finding.confidence ? ` · confidence ${esc(finding.confidence)}` : ""}</div>
          ${finding.evidence.map((ev) => `
            <span class="citation">↳ <a href="#" data-open-evidence="${esc(ev.id)}">${esc(ev.id)}</a> — ${esc(ev.source_url)} — sha256 ${esc(ev.sha256)} — tool call ${esc(ev.tool_call_id)} — ${esc(fmtTime(ev.retrieved_at))}</span>
          `).join("")}
        </div>
      `).join("")
    : `<div class="empty-note">No confirmed findings yet. Confirm a reviewed finding or run unrestricted.</div>`;
  const review = report.findings_needing_review.length
    ? report.findings_needing_review.map((finding) => `
        <div class="item-card">
          <div class="row wrap"><span class="pill status-awaiting_approval">${esc(finding.status)}</span>${finding.confidence ? `<span class="pill">${esc(finding.confidence)}</span>` : ""}<span class="item-card-title">${esc(finding.claim)}</span></div>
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

export { renderReport };
