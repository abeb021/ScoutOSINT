import { TOKEN, api, canWrite, esc, humanizeStatusLabel, isAdmin, readApiError, readOnlyMessage, state, toast } from "./core.js";
import { renderReport } from "./report.js";
import { loadCases, refreshCaseData, schedulePoll, selectCase } from "./shell.js";

async function resolveApproval(approvalId, approved, explicitNote) {
  if (!canWrite()) {
    toast(readOnlyMessage(), true);
    return;
  }
  let note = typeof explicitNote === "string" ? explicitNote.trim() : "";
  if (typeof explicitNote !== "string") {
    const noteInput = document.getElementById(`approval-note-${approvalId}`);
    note = noteInput ? noteInput.value.trim() : "";
  }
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
  if (!canWrite()) {
    toast(readOnlyMessage(), true);
    return;
  }
  try {
    await api(`/api/cases/${state.activeCaseId}/decisions`, {
      method: "POST",
      body: { finding_id: findingId, decision, note: note || null },
    });
    toast(`Finding decision recorded: ${humanizeStatusLabel(decision)}`);
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
  } catch (error) {
    toast(error.message, true);
  }
}

async function loadReport(silent = false) {
  const caseId = state.activeCaseId;
  if (!caseId) return;
  const requestSeq = (Number(state._reportRequestSeq) || 0) + 1;
  state._reportRequestSeq = requestSeq;
  const isCurrent = () => state.activeCaseId === caseId && state._reportRequestSeq === requestSeq;
  try {
    const report = await api(`/api/cases/${caseId}/report?format=json`);
    if (!isCurrent()) return;
    state.report = report;
    renderReport();
  } catch (error) {
    if (!isCurrent()) return;
    const container = document.getElementById("report-body");
    if (container && !state.report) {
      container.innerHTML = `
        <div class="empty-note" role="alert">
          Could not load the report: ${esc(error.message)}
          <br><button type="button" class="btn btn-ghost btn-sm" id="retry-report-btn">Retry</button>
        </div>
      `;
      container.querySelector("#retry-report-btn")?.addEventListener("click", () => {
        if (state.activeCaseId === caseId) loadReport(false);
      });
    }
    if (!silent) toast(error.message, true);
  }
}

async function generateReport() {
  const caseId = state.activeCaseId;
  if (!caseId) return;
  if (!canWrite()) {
    toast(readOnlyMessage(), true);
    return;
  }
  const requestSeq = (Number(state._reportRequestSeq) || 0) + 1;
  state._reportRequestSeq = requestSeq;
  const generateSeq = (Number(state._reportGenerateRequestSeq) || 0) + 1;
  state._reportGenerateRequestSeq = generateSeq;
  const isSameCase = () => state.activeCaseId === caseId;
  const isCurrentGenerate = () => isSameCase() && state._reportGenerateRequestSeq === generateSeq;
  const isCurrentPost = () => isCurrentGenerate() && state._reportRequestSeq === requestSeq;
  let postSettled = false;
  try {
    await api(`/api/cases/${caseId}/report/generate`, { method: "POST" });
    if (!isCurrentPost()) return;
    postSettled = true;
    toast("Report generation event recorded");
    await loadReport(true);
    if (!isCurrentGenerate()) return;
    await refreshCaseData(true);
  } catch (error) {
    if (!postSettled) {
      if (!isCurrentPost()) return;
    } else if (!isCurrentGenerate()) {
      return;
    }
    toast(error.message, true);
  }
}

async function downloadReport(format) {
  try {
    const response = await fetch(`/api/cases/${state.activeCaseId}/report?format=${format}`, {
      headers: { "X-Scout-Token": TOKEN },
    });
    if (!response.ok) throw new Error(await readApiError(response));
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
  if (!canWrite()) {
    toast(readOnlyMessage(), true);
    return;
  }
  try {
    const response = await fetch(`/api/cases/${state.activeCaseId}/export`, {
      headers: { "X-Scout-Token": TOKEN },
    });
    if (!response.ok) throw new Error(await readApiError(response));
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

async function steerActiveRun() {
  if (!canWrite()) {
    toast(readOnlyMessage(), true);
    return;
  }
  const input = document.getElementById("steer-note");
  const note = input ? input.value.trim() : "";
  if (!note) {
    toast("Write a steering note first", true);
    return;
  }
  const activeRun = state.runs.find((run) =>
    ["running", "awaiting_approval", "paused"].includes(run.status)
  );
  if (!activeRun) {
    toast("No active run to steer", true);
    return;
  }
  try {
    await api(`/api/cases/${state.activeCaseId}/runs/${activeRun.id}/steer`, {
      method: "POST",
      body: { note },
    });
    if (input) input.value = "";
    toast(`Steering note sent to ${activeRun.id.slice(0, 14)}…`);
    await refreshCaseData(false);
    if (activeRun.status === "running") schedulePoll();
  } catch (error) {
    toast(error.message, true);
  }
}

async function importCaseBundle(file) {
  if (!isAdmin()) {
    toast("Admin role required to import case bundles.", true);
    return;
  }
  try {
    const buffer = await file.arrayBuffer();
    const response = await fetch("/api/cases/import", {
      method: "POST",
      headers: { "X-Scout-Token": TOKEN },
      body: buffer,
    });
    if (!response.ok) throw new Error(await readApiError(response));
    const imported = await response.json();
    toast(`Case imported: ${imported.id}`);
    await loadCases();
    await selectCase(imported.id);
  } catch (error) {
    toast(error.message, true);
  }
}

export { resolveApproval, decideFinding, loadReport, generateReport, downloadReport, exportCase, steerActiveRun, importCaseBundle };
