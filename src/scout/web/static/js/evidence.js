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
    swapEvidenceDetail(detailBox, `<div class="muted">${esc(error.message)}</div>`);
    toast(error.message, true);
  }
}

function swapEvidenceDetail(box, html, renderKey = "") {
  if (!box) return;
  if (renderKey && box.dataset.evidenceRenderKey === renderKey && box.innerHTML === html) return;
  box.dataset.evidenceRenderKey = renderKey;
  box.classList.remove("scout-swap");
  box.innerHTML = html;
  if (typeof prefersReducedMotion === "function" && prefersReducedMotion()) return;
  void box.offsetWidth;
  box.classList.add("scout-swap");
}

function renderEvidenceDetail() {
  const box = document.getElementById("evidence-detail");
  const detail = state.selectedEvidenceDetail;
  if (!detail) {
    swapEvidenceDetail(box, `<div class="muted">Select an evidence item to inspect raw snapshot and provenance.</div>`, "empty");
    return;
  }
  const renderKey = [
    detail.id,
    detail.source_url,
    detail.retrieved_at,
    detail.sha256,
    detail.size_bytes,
    detail.blob_exists,
    (detail.raw_text || "").length,
  ].join("|");
  swapEvidenceDetail(box, `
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
  `, renderKey);
}
