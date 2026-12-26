import { esc, fmtTime, humanizeStatusLabel, isRenderUnchanged, renderSignature, signatureHash, state, statusMarkup } from "./core.js";
import { selectEvidence } from "./evidence.js";
import { switchTab } from "./shell.js";

function reportObjectList(value) {
  return Array.isArray(value) ? value.filter((item) => item && typeof item === "object") : [];
}

function reportRenderSignature(report) {
  if (!report || typeof report !== "object") return "empty";
  const summary = report.summary && typeof report.summary === "object" ? report.summary : {};
  const confirmed = reportObjectList(report.confirmed_findings).map((finding) => [
    finding.id ?? "",
    finding.claim ?? "",
    finding.status ?? "",
    finding.confidence ?? "",
    reportObjectList(finding.evidence).map((evidence) => [
      evidence.id ?? "",
      evidence.source_url ?? "",
      evidence.sha256 ?? "",
      evidence.tool_call_id ?? "",
      evidence.retrieved_at ?? "",
    ]),
  ]);
  const review = reportObjectList(report.findings_needing_review).map((finding) => [
    finding.id ?? "",
    finding.claim ?? "",
    finding.status ?? "",
    finding.confidence ?? "",
    reportObjectList(finding.evidence).map((evidence) => evidence.id ?? ""),
  ]);
  const gaps = reportObjectList(report.gaps).map((gap) => [gap.status ?? "", gap.question ?? "", gap.reason ?? ""]);
  const hypotheses = reportObjectList(report.hypotheses).map((item) => [item.status ?? "", item.statement ?? ""]);
  const contradictions = reportObjectList(report.contradictions).map((item) => item.description ?? "");
  const sources = reportObjectList(report.source_appendix).map((source) => [
    source.id ?? "",
    source.source_url ?? "",
    source.sha256 ?? "",
    source.blob_ref ?? "",
    source.tool_call_id ?? "",
    source.parser_version ?? "",
    source.retrieved_at ?? "",
  ]);
  const runs = reportObjectList(report.runs).map((run) => [
    run.id ?? "",
    run.status ?? "",
    run.mode ?? "",
    run.playbook ?? "",
    run.created_at ?? "",
  ]);
  const events = reportObjectList(report.event_log).map((event) => [
    event.seq ?? "",
    event.type ?? "",
    event.actor ?? "",
    event.timestamp ?? "",
    event.run_id ?? "",
  ]);
  const excluded = reportObjectList(report.excluded_findings).map((item) => [item.finding_id ?? "", item.reason ?? ""]);
  const compact = renderSignature([
    report.id ?? "",
    Boolean(report.event_chain_valid),
    report.generated_at ?? "",
    [
      summary.confirmed_findings ?? 0,
      summary.findings_needing_review ?? 0,
      summary.rejected_findings ?? 0,
      summary.gaps ?? 0,
      summary.evidence_items ?? 0,
      summary.runs ?? 0,
    ],
    confirmed,
    review,
    gaps,
    hypotheses,
    contradictions,
    sources,
    runs,
    events,
    excluded,
  ]);
  return signatureHash(compact);
}

function renderReport() {
  const container = document.getElementById("report-body");
  const report = state.report;
  if (isRenderUnchanged("report", reportRenderSignature(report))) return;
  if (!report) {
    container.innerHTML = `<div class="empty-note" role="status">Loading report…</div>`;
    return;
  }
  const list = (v) => (Array.isArray(v) ? v : []);
  const summary = report.summary && typeof report.summary === "object" ? report.summary : {};
  const stat = (label, value, cls = "") => `
    <div class="stat"><div class="stat-value ${cls}">${esc(value ?? 0)}</div><div class="stat-label">${esc(label)}</div></div>
  `;
  const confirmedFindings = list(report.confirmed_findings)
    .filter((finding) => finding && typeof finding === "object");
  const confirmed = confirmedFindings.length
    ? confirmedFindings.map((finding) => {
        const evidence = list(finding.evidence).filter((ev) => ev && typeof ev === "object");
        return `
        <div class="finding-box">
          <div class="finding-claim">${esc(finding.claim)}</div>
          <div class="item-card-meta">${esc(finding.id)}, ${esc(humanizeStatusLabel(finding.status))}${finding.confidence ? `, confidence ${esc(finding.confidence)}` : ""}</div>
          ${evidence.map((ev) => `
            <span class="citation"><a href="#" data-open-evidence="${esc(ev.id)}">${esc(ev.id)}</a>, ${esc(ev.source_url)}, sha256 ${esc(ev.sha256)}, tool call ${esc(ev.tool_call_id)}, ${esc(fmtTime(ev.retrieved_at))}</span>
          `).join("")}
        </div>
      `;
      }).join("")
    : `<div class="empty-note">No confirmed findings yet. Confirm a reviewed finding or run unrestricted.</div>`;
  const reviewFindings = list(report.findings_needing_review)
    .filter((finding) => finding && typeof finding === "object");
  const review = reviewFindings.length
    ? reviewFindings.map((finding) => {
        const evidenceIds = list(finding.evidence)
          .map((ev) => (ev && typeof ev === "object" ? ev.id : ""))
          .filter(Boolean);
        return `
        <div class="item-card">
          <div class="row wrap">${statusMarkup(finding.status)}${finding.confidence ? `<span class="muted small">${esc(finding.confidence)}</span>` : ""}<span class="item-card-title">${esc(finding.claim)}</span></div>
          <div class="item-card-meta">${esc(finding.id)}, evidence ${evidenceIds.length ? evidenceIds.map(esc).join(", ") : "—"}</div>
        </div>
      `;
      }).join("")
    : `<div class="empty-note">No findings awaiting review.</div>`;
  const gapsList = list(report.gaps).filter((gap) => gap && typeof gap === "object");
  const gaps = gapsList.length
    ? gapsList.map((gap) => `<div class="item-card"><div class="muted small">gap ${esc(humanizeStatusLabel(gap.status))}</div><div class="item-card-title" style="margin-top:5px">${esc(gap.question)}</div><div class="muted small">${esc(gap.reason)}</div></div>`).join("")
    : `<div class="empty-note">No gaps recorded.</div>`;
  const hypothesesList = list(report.hypotheses).filter((item) => item && typeof item === "object");
  const hypotheses = hypothesesList.length
    ? hypothesesList.map((item) => `<div class="item-card"><div class="muted small">hypothesis ${esc(humanizeStatusLabel(item.status))}</div><div class="item-card-title" style="margin-top:5px">${esc(item.statement)}</div></div>`).join("")
    : `<div class="empty-note">No hypotheses.</div>`;
  const contradictionsList = list(report.contradictions).filter((item) => item && typeof item === "object");
  const contradictions = contradictionsList.length
    ? contradictionsList.map((item) => `<div class="item-card"><span class="pill fail">contradiction</span><div class="item-card-title" style="margin-top:5px">${esc(item.description)}</div></div>`).join("")
    : `<div class="empty-note">No contradictions.</div>`;
  const sourcesList = list(report.source_appendix).filter((source) => source && typeof source === "object");
  const sources = sourcesList.length
    ? sourcesList.map((source) => `
        <div class="source-item">
          <a href="#" data-open-evidence="${esc(source.id)}">${esc(source.id)}</a>, ${esc(source.source_url)}<br>
          sha256 ${esc(source.sha256)}, blob ${esc(source.blob_ref)}<br>
          tool call ${esc(source.tool_call_id)}, parser ${esc(source.parser_version)}, retrieved ${esc(fmtTime(source.retrieved_at))}
        </div>
      `).join("")
    : `<div class="empty-note">No retained sources.</div>`;
  const runsList = list(report.runs).filter((run) => run && typeof run === "object");
  const runs = runsList.length
    ? runsList.map((run) => `<div class="item-card"><div class="mono">${esc(run.id)}</div><div class="item-card-meta">${esc(humanizeStatusLabel(run.status))}, mode ${esc(run.mode)}, playbook ${esc(run.playbook)}, created ${esc(fmtTime(run.created_at))}</div></div>`).join("")
    : `<div class="empty-note">No runs.</div>`;
  const eventLog = list(report.event_log).filter((event) => event && typeof event === "object");
  const excludedFindings = list(report.excluded_findings).filter((item) => item && typeof item === "object");
  container.innerHTML = `
    <div class="row wrap" style="margin-bottom:14px">
      ${report.event_chain_valid
        ? `<span class="muted small">event chain valid</span>`
        : `<span class="pill fail">event chain invalid</span>`}
      <span class="muted small">generated ${esc(fmtTime(report.generated_at))}</span>
      <span class="muted small">report ${esc(report.id)}</span>
    </div>
    <div class="report-summary-grid">
      ${stat("confirmed", summary.confirmed_findings ?? 0)}
      ${stat("review", summary.findings_needing_review ?? 0)}
      ${stat("rejected", summary.rejected_findings ?? 0)}
      ${stat("gaps", summary.gaps ?? 0)}
      ${stat("evidence", summary.evidence_items ?? 0)}
      ${stat("runs", summary.runs ?? 0)}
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
      <details style="margin-top:10px"><summary class="muted small">Event log (${eventLog.length} events)</summary>
        <div class="timeline" style="margin-top:8px">${eventLog.map((event) => `
          <div class="timeline-item"><div class="timeline-seq">#${event.seq}</div><div class="timeline-type">${esc(event.type)}</div><div class="timeline-body">${esc(event.actor)}, ${esc(fmtTime(event.timestamp))}${event.run_id ? `, ${esc(event.run_id)}` : ""}</div></div>
        `).join("")}</div>
      </details>
    </div>
    ${excludedFindings.length ? `<div class="report-section"><h3>Excluded unsupported findings</h3><div class="stack">${excludedFindings.map((item) => `<div class="item-card"><div class="mono">${esc(item.finding_id)}</div><div class="muted small">${esc(item.reason)}</div></div>`).join("")}</div></div>` : ""}
  `;
  container.querySelectorAll("[data-open-evidence]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      switchTab("evidence");
      selectEvidence(link.dataset.openEvidence);
    });
  });
}

export { reportObjectList, reportRenderSignature, renderReport };
