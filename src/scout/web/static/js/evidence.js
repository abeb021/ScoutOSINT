import { api, esc, fmtTime, isRenderUnchanged, prefersReducedMotion, signatureHash, state, syncRoute, toast } from "./core.js";

function evidenceShortSha(value, length = 24) {
  const text = String(value ?? "").trim();
  if (!text) return "";
  return `${text.slice(0, Math.max(0, length))}…`;
}

function evidenceSizeLabel(value) {
  if (value === null || value === undefined || value === "") return "—";
  const size = Number(value);
  if (!Number.isFinite(size)) return "—";
  return `${Math.max(0, Math.trunc(size))} bytes`;
}

function evidenceListRenderSignature() {
  const evidence = Array.isArray(state.evidence) ? state.evidence : [];
  return JSON.stringify([
    state.selectedEvidenceId || "",
    state.evidenceCompareIds || [],
    evidence.map((item) => [
      item?.id || "",
      item?.source_url || "",
      item?.sha256 || "",
      item?.size_bytes ?? "",
    ]),
  ]);
}

function evidenceCompareRenderSignature() {
  const data = state.evidenceCompareData && typeof state.evidenceCompareData === "object"
    ? state.evidenceCompareData
    : {};
  const ids = [...(state.evidenceCompareIds || [])];
  const detailKeys = [...new Set([...ids, ...Object.keys(data)])].sort();
  return JSON.stringify([
    Boolean(state.evidenceCompareOpen),
    ids,
    Boolean(state.evidenceCompareLoading),
    state.evidenceCompareError || "",
    detailKeys.map((id) => {
      const detail = data[id];
      if (!detail || typeof detail !== "object") return [id, detail ?? null];
      return [
        id,
        detail.__error || "",
        EVIDENCE_COMPARE_FIELDS.map(([key]) => detail[key] ?? null),
        detail.raw_text ? signatureHash(detail.raw_text) : "",
        Boolean(detail.truncated),
      ];
    }),
  ]);
}

function renderEvidenceList() {
  const container = document.getElementById("evidence-list");
  const knownIds = new Set(state.evidence.map((item) => item.id));
  const previousCount = state.evidenceCompareIds.length;
  state.evidenceCompareIds = state.evidenceCompareIds.filter((id) => knownIds.has(id));
  if (state.evidenceCompareIds.length !== previousCount) {
    Object.keys(state.evidenceCompareData || {}).forEach((id) => {
      if (!knownIds.has(id)) delete state.evidenceCompareData[id];
    });
    if (state.evidenceCompareIds.length < 2) state.evidenceCompareOpen = false;
  }
  if (isRenderUnchanged("evidence-list", evidenceListRenderSignature())) return;
  if (!state.evidence.length) {
    container.innerHTML = `<div class="empty-note">No evidence retained yet. Start a run with a passive tool.</div>`;
    updateEvidenceCompareBar();
    renderEvidenceCompare();
    return;
  }
  container.innerHTML = state.evidence.map((item) => {
    const selectedForCompare = state.evidenceCompareIds.includes(item.id);
    const shaText = evidenceShortSha(item.sha256);
    const sizeText = evidenceSizeLabel(item.size_bytes);
    const metaBits = [];
    if (shaText) metaBits.push(shaText);
    if (sizeText !== "—") metaBits.push(sizeText);
    return `
      <div class="evidence-row">
        <button type="button" class="evidence-item ${item.id === state.selectedEvidenceId ? "active" : ""}" data-evidence-id="${esc(item.id)}" aria-pressed="${item.id === state.selectedEvidenceId ? "true" : "false"}">
          <div class="evidence-id">${esc(item.id)}</div>
          <div class="evidence-url">${esc(item.source_url)}</div>
          <div class="evidence-sha">${esc(metaBits.join(", ") || "—")}</div>
        </button>
        <label class="evidence-compare-toggle ${selectedForCompare ? "is-selected" : ""}" title="Select for side-by-side comparison">
          <input type="checkbox" data-evidence-compare="${esc(item.id)}" ${selectedForCompare ? "checked" : ""} aria-label="Select evidence ${esc(item.id)} for comparison">
          <span>Compare</span>
        </label>
      </div>
    `;
  }).join("");
  container.querySelectorAll("[data-evidence-id]").forEach((btn) => {
    btn.addEventListener("click", () => selectEvidence(btn.dataset.evidenceId));
  });
  container.querySelectorAll("[data-evidence-compare]").forEach((checkbox) => {
    checkbox.addEventListener("change", () => {
      toggleEvidenceCompareSelection(checkbox.dataset.evidenceCompare, checkbox.checked);
    });
  });
  updateEvidenceCompareBar();
  renderEvidenceCompare();
}

function updateEvidenceCompareBar() {
  const count = state.evidenceCompareIds.length;
  const status = document.getElementById("evidence-compare-status");
  const openBtn = document.getElementById("evidence-compare-open-btn");
  const clearBtn = document.getElementById("evidence-compare-clear-btn");
  if (status) {
    status.textContent = count
      ? `${count} evidence item${count === 1 ? "" : "s"} selected${count < 2 ? ", select at least 2 to compare" : ""}`
      : "Select two or more evidence items to compare side by side.";
  }
  if (openBtn) openBtn.disabled = count < 2;
  if (clearBtn) clearBtn.disabled = count === 0;
}

function toggleEvidenceCompareSelection(evidenceId, selected) {
  if (!evidenceId) return;
  const existing = new Set(state.evidenceCompareIds);
  if (selected) existing.add(evidenceId);
  else {
    existing.delete(evidenceId);
    if (state.evidenceCompareData) delete state.evidenceCompareData[evidenceId];
  }
  state.evidenceCompareIds = state.evidence.filter((item) => existing.has(item.id)).map((item) => item.id);
  if (state.evidenceCompareIds.length < 2) {
    state.evidenceCompareOpen = false;
    state.evidenceCompareLoading = false;
    state.evidenceCompareError = "";
  }
  const list = document.getElementById("evidence-list");
  if (list) {
    const checkbox = list.querySelector(`[data-evidence-compare="${typeof CSS !== "undefined" && CSS.escape ? CSS.escape(evidenceId) : evidenceId}"]`);
    const label = checkbox ? checkbox.closest(".evidence-compare-toggle") : null;
    if (label) label.classList.toggle("is-selected", Boolean(selected) && state.evidenceCompareIds.includes(evidenceId));
  }
  updateEvidenceCompareBar();
  if (state.evidenceCompareOpen && state.evidenceCompareIds.length >= 2) {
    loadEvidenceComparison();
  } else {
    renderEvidenceCompare();
  }
}

async function openEvidenceCompare() {
  if (state.evidenceCompareIds.length < 2) {
    toast("Select at least two evidence items to compare", true);
    return;
  }
  state.evidenceCompareOpen = true;
  await loadEvidenceComparison();
}

function clearEvidenceCompare() {
  state.evidenceCompareIds = [];
  state.evidenceCompareData = {};
  state.evidenceCompareOpen = false;
  state.evidenceCompareLoading = false;
  state.evidenceCompareError = "";
  renderEvidenceList();
}

async function loadEvidenceComparison() {
  const caseId = state.activeCaseId;
  const ids = [...state.evidenceCompareIds];
  if (!caseId || ids.length < 2) return;
  state.evidenceCompareOpen = true;
  state.evidenceCompareLoading = true;
  state.evidenceCompareError = "";
  renderEvidenceCompare();
  try {
    const missing = ids.filter((id) => !state.evidenceCompareData[id] || state.evidenceCompareData[id].__error);
    if (missing.length) {
      const loaded = await Promise.all(missing.map(async (id) => {
        try {
          const detail = await api(`/api/cases/${caseId}/evidence/${id}`);
          return [id, detail];
        } catch (error) {
          return [id, { __error: error.message || "Could not load evidence" }];
        }
      }));
      if (state.activeCaseId !== caseId) return;
      loaded.forEach(([id, detail]) => {
        state.evidenceCompareData[id] = detail;
      });
    }
    if (state.activeCaseId !== caseId) return;
    const failed = ids.filter((id) => state.evidenceCompareData[id]?.__error);
    state.evidenceCompareError = failed.length
      ? `Some evidence details could not be loaded (${failed.join(", ")}).`
      : "";
    state.evidenceCompareLoading = false;
    renderEvidenceCompare();
  } catch (error) {
    if (state.activeCaseId !== caseId) return;
    state.evidenceCompareError = error.message || "Could not load evidence comparison";
    state.evidenceCompareLoading = false;
    renderEvidenceCompare();
  }
}

const EVIDENCE_COMPARE_FIELDS = [
  ["source_url", "Source URL"],
  ["retrieved_at", "Retrieved"],
  ["content_type", "Content type"],
  ["sha256", "SHA-256"],
  ["size_bytes", "Size"],
  ["blob_exists", "Blob present"],
  ["tool_call_id", "Tool call"],
  ["parser_version", "Parser"],
  ["run_id", "Run"],
  ["branch_id", "Branch"],
  ["retention_policy", "Retention"],
  ["redactions", "Redactions"],
];

function evidenceCompareFieldValue(detail, key) {
  if (!detail) return "";
  const value = detail[key];
  if (key === "retrieved_at") return fmtTime(value);
  if (key === "size_bytes") return evidenceSizeLabel(value);
  if (key === "blob_exists") return value ? "yes" : "no";
  if (key === "redactions") return Array.isArray(value) ? (value.join(", ") || "—") : "—";
  if (value === null || value === undefined || value === "") return "—";
  return String(value);
}

function renderEvidenceCompare() {
  const panel = document.getElementById("evidence-compare-panel");
  if (!panel) return;
  const ids = state.evidenceCompareIds;
  if (isRenderUnchanged("evidence-compare", evidenceCompareRenderSignature())) return;
  if (!state.evidenceCompareOpen || ids.length < 2) {
    panel.classList.add("hidden");
    panel.innerHTML = "";
    return;
  }
  panel.classList.remove("hidden");
  const details = ids.map((id) => ({ id, detail: state.evidenceCompareData[id] || null }));
  const loadedDetails = details.map((item) => item.detail).filter((detail) => detail && !detail.__error);
  const differing = new Set();
  if (loadedDetails.length >= 2) {
    EVIDENCE_COMPARE_FIELDS.forEach(([key]) => {
      const values = new Set(loadedDetails.map((detail) => evidenceCompareFieldValue(detail, key)));
      if (values.size > 1) differing.add(key);
    });
  }
  const header = `
    <div class="evidence-compare-head">
      <div>
        <h3>Compare ${ids.length} evidence snapshots</h3>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" id="evidence-compare-close-btn">Close comparison</button>
    </div>
  `;
  const status = state.evidenceCompareLoading
    ? `<div class="empty-note" role="status">Loading evidence details…</div>`
    : state.evidenceCompareError
      ? `<div class="empty-note" role="alert">${esc(state.evidenceCompareError)}<br><button type="button" class="btn btn-ghost btn-sm" id="evidence-compare-retry-btn">Retry comparison</button></div>`
      : "";
  const columns = details.map(({ id, detail }) => {
    if (!detail) {
      return `
        <div class="evidence-compare-col">
          <h4>${esc(id)}</h4>
          <div class="empty-note" role="status">Loading…</div>
        </div>
      `;
    }
    if (detail.__error) {
      return `
        <div class="evidence-compare-col">
          <h4>${esc(id)}</h4>
          <div class="empty-note" role="alert">${esc(detail.__error)}</div>
        </div>
      `;
    }
    const rows = EVIDENCE_COMPARE_FIELDS.map(([key, label]) => {
      const value = evidenceCompareFieldValue(detail, key);
      const differs = differing.has(key);
      return `
        <div class="evidence-compare-row${differs ? " is-different" : ""}">
          <span class="lbl">${esc(label)}${differs ? `<span class="diff-flag">differs</span>` : ""}</span>
          <span class="val${["sha256", "source_url", "run_id", "branch_id", "tool_call_id"].includes(key) ? " mono" : ""}">${esc(value)}</span>
        </div>
      `;
    }).join("");
    return `
      <div class="evidence-compare-col" data-compare-evidence="${esc(id)}">
        <h4>${esc(id)}</h4>
        <div class="evidence-compare-rows">${rows}</div>
        <h4>Raw snapshot ${detail.truncated ? "(truncated for display)" : ""}</h4>
        <pre class="raw">${esc(detail.raw_text || "")}</pre>
      </div>
    `;
  }).join("");
  panel.innerHTML = `${header}${status}<div class="evidence-compare-grid">${columns}</div>`;
  const closeBtn = document.getElementById("evidence-compare-close-btn");
  if (closeBtn) {
    closeBtn.addEventListener("click", () => {
      state.evidenceCompareOpen = false;
      renderEvidenceCompare();
      const openBtn = document.getElementById("evidence-compare-open-btn");
      if (openBtn && !openBtn.disabled) openBtn.focus({ preventScroll: true });
      else document.getElementById("evidence-list")?.querySelector(".evidence-item")?.focus({ preventScroll: true });
    });
  }
  const retryBtn = document.getElementById("evidence-compare-retry-btn");
  if (retryBtn) retryBtn.addEventListener("click", () => loadEvidenceComparison());
}

function initEvidenceCompare() {
  const openBtn = document.getElementById("evidence-compare-open-btn");
  if (openBtn) openBtn.addEventListener("click", openEvidenceCompare);
  const clearBtn = document.getElementById("evidence-compare-clear-btn");
  if (clearBtn) clearBtn.addEventListener("click", clearEvidenceCompare);
  updateEvidenceCompareBar();
}

async function selectEvidence(evidenceId, options = {}) {
  state.selectedEvidenceId = evidenceId;
  state.selectedEvidenceDetail = null;
  if (!options.skipRouteSync) syncRoute();
  renderEvidenceList();
  const detailBox = document.getElementById("evidence-detail");
  swapEvidenceDetail(detailBox, `<div class="empty-note" role="status">Loading evidence ${esc(evidenceId)}…</div>`, `loading:${evidenceId}`);
  try {
    const detail = await api(`/api/cases/${state.activeCaseId}/evidence/${evidenceId}`);
    if (state.activeCaseId && state.selectedEvidenceId !== evidenceId) return;
    state.selectedEvidenceDetail = detail;
    renderEvidenceDetail();
  } catch (error) {
    if (state.activeCaseId && state.selectedEvidenceId !== evidenceId) return;
    const errorKey = `error:${evidenceId}:${signatureHash(error && error.message ? String(error.message) : "")}`;
    swapEvidenceDetail(detailBox, `
      <div class="empty-note" role="alert">
        Could not load evidence ${esc(evidenceId)}: ${esc(error.message)}
        <br><button type="button" class="btn btn-ghost btn-sm" id="retry-evidence-detail-btn">Retry</button>
      </div>
    `, errorKey);
    const retry = document.getElementById("retry-evidence-detail-btn");
    if (retry) retry.addEventListener("click", () => selectEvidence(evidenceId, { skipRouteSync: true }));
    toast(error.message, true);
  }
}

function swapEvidenceDetail(box, html, renderKey = "") {
  if (!box) return;
  if (renderKey && box.dataset.evidenceRenderKey === renderKey) return;
  box.dataset.evidenceRenderKey = renderKey;
  box.classList.remove("scout-swap");
  box.innerHTML = html;
  if (typeof prefersReducedMotion === "function" && prefersReducedMotion()) return;
  void box.offsetWidth;
  box.classList.add("scout-swap");
}

function evidenceDetailRenderKey(detail) {
  if (!detail || typeof detail !== "object") return "empty";
  const metadata = signatureHash(JSON.stringify([
    detail.id ?? "",
    detail.source_url ?? "",
    detail.retrieved_at ?? "",
    detail.content_type ?? "",
    detail.sha256 ?? "",
    detail.size_bytes ?? "",
    detail.blob_ref ?? "",
    Boolean(detail.blob_exists),
    detail.tool_call_id ?? "",
    detail.tool_inputs ?? null,
    detail.parser_version ?? "",
    detail.run_id ?? "",
    detail.branch_id ?? "",
    detail.retention_policy ?? "",
    Array.isArray(detail.redactions) ? detail.redactions : [],
    Boolean(detail.truncated),
  ]));
  return `detail:${metadata}:${signatureHash(detail.raw_text || "")}`;
}

function renderEvidenceDetail() {
  const box = document.getElementById("evidence-detail");
  const detail = state.selectedEvidenceDetail;
  if (!detail) {
    swapEvidenceDetail(box, `<div class="muted">Select an evidence item to inspect its raw snapshot and provenance.</div>`, "empty");
    return;
  }
  const renderKey = evidenceDetailRenderKey(detail);
  swapEvidenceDetail(box, `
    <h3>Provenance metadata</h3>
    <table class="kv-table">
      <tr><td>Evidence ID</td><td class="mono">${esc(detail.id)}</td></tr>
      <tr><td>Source URL</td><td class="mono">${esc(detail.source_url)}</td></tr>
      <tr><td>Retrieved</td><td>${esc(fmtTime(detail.retrieved_at))}</td></tr>
      <tr><td>Content type</td><td class="mono">${esc(detail.content_type)}</td></tr>
      <tr><td>SHA-256</td><td class="mono">${esc(detail.sha256 || "—")}</td></tr>
      <tr><td>Size</td><td>${esc(evidenceSizeLabel(detail.size_bytes))}</td></tr>
      <tr><td>Blob ref</td><td class="mono">${esc(detail.blob_ref)}</td></tr>
      <tr><td>Blob present</td><td>${detail.blob_exists ? "yes" : "no"}</td></tr>
      <tr><td>Tool call</td><td class="mono">${esc(detail.tool_call_id)}</td></tr>
      <tr><td>Tool inputs</td><td class="mono">${esc(JSON.stringify(detail.tool_inputs))}</td></tr>
      <tr><td>Parser</td><td class="mono">${esc(detail.parser_version)}</td></tr>
      <tr><td>Run and branch</td><td class="mono">${esc(detail.run_id || "—")}, ${esc(detail.branch_id || "—")}</td></tr>
      <tr><td>Retention</td><td>${esc(detail.retention_policy || "—")}</td></tr>
      <tr><td>Redactions</td><td>${(Array.isArray(detail.redactions) ? detail.redactions : []).map(esc).join(", ") || "—"}</td></tr>
    </table>
    <h3>Raw snapshot ${detail.truncated ? "(truncated for display)" : ""}</h3>
    <pre class="raw">${esc(detail.raw_text)}</pre>
  `, renderKey);
}

export { evidenceListRenderSignature, evidenceCompareRenderSignature, renderEvidenceList, updateEvidenceCompareBar, toggleEvidenceCompareSelection, openEvidenceCompare, clearEvidenceCompare, loadEvidenceComparison, EVIDENCE_COMPARE_FIELDS, evidenceCompareFieldValue, renderEvidenceCompare, initEvidenceCompare, selectEvidence, swapEvidenceDetail, evidenceDetailRenderKey, renderEvidenceDetail };
