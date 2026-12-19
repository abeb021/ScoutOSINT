function renderCaseList() {
  const container = document.getElementById("case-list");
  const count = document.getElementById("case-count");
  if (count) count.textContent = state.cases.length;
  const query = (state.caseSearch || "").trim().toLowerCase();
  const items = state.cases.filter((item) => {
    if (!query) return true;
    return `${item.title} ${item.selector} ${item.question || ""}`.toLowerCase().includes(query);
  });
  if (!state.cases.length) {
    container.innerHTML = `<div class="empty-note">No sessions yet. Start a chat to begin.</div>`;
    return;
  }
  if (!items.length) {
    container.innerHTML = `<div class="empty-note">No sessions match “${esc(state.caseSearch)}”.</div>`;
    return;
  }
  container.innerHTML = items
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
  const topbarLabel = document.getElementById("topbar-case-label");
  if (topbarLabel) topbarLabel.textContent = c.title;
  document.getElementById("case-id").textContent = `SESSION · ${c.id}`;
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

// ------------------------------------------------------------------ chat session UI

function renderCaseData() {
  renderHeader();
  renderChat();
  renderMap();
  renderEvidenceList();
  if (state.selectedEvidenceDetail && state.selectedEvidenceId) renderEvidenceDetail();
  renderReview();
  renderRuns();
  renderDossier();
  if (state.activeTab === "report") renderReport();
  updateCounts();
  updateComposerState();
}

function updateCounts() {
  const map = state.map || { nodes: [] };
  document.getElementById("tab-count-map").textContent = map.nodes.length;
  document.getElementById("tab-count-evidence").textContent = state.evidence.length;
  const pendingApprovals = state.approvals.filter((a) => a.status === "pending").length;
  const reviewFindings = map.nodes.filter((n) => n.kind === "finding" && !["confirmed", "rejected"].includes(n.status)).length;
  document.getElementById("tab-count-review").textContent = pendingApprovals + reviewFindings;
  document.getElementById("tab-count-runs").textContent = state.runs.length;
  const dossierCounter = document.getElementById("tab-count-dossier");
  if (dossierCounter) {
    const d = state.dossier;
    if (d && typeof d === "object") {
      const s = d.summary && typeof d.summary === "object" ? d.summary : {};
      const total = Number(s.entities || 0) + Number(s.sources || 0) + Number(s.findings || 0);
      const fallback = (Array.isArray(d.profiles) ? d.profiles.length : 0)
        + (Array.isArray(d.sources) ? d.sources.length : 0);
      dossierCounter.textContent = total || fallback;
    } else {
      dossierCounter.textContent = 0;
    }
  }
}

// ------------------------------------------------------------------ data actions

function isFallbackProvider(provider) {
  if (!provider) return false;
  const name = String(provider.name || "").toLowerCase();
  const mode = String(provider.mode || "").toLowerCase();
  if (mode === "configured") return false;
  if (name && name !== "web-local" && name !== "demo") return false;
  return name === "web-local" || name === "demo" || mode === "demo" || mode === "local-web-planner";
}

function updateProviderIndicators() {
  const provider = state.config?.provider || null;
  const badge = document.getElementById("provider-badge");
  if (badge) {
    if (provider) {
      const model = provider.model ? ` · ${provider.model}` : "";
      badge.textContent = `provider: ${provider.name}${model} · ${provider.mode}`;
      badge.title = "Connect your AI";
      badge.classList.toggle("badge-fallback", isFallbackProvider(provider));
    } else {
      badge.textContent = "provider: …";
      badge.classList.remove("badge-fallback");
    }
  }
  const banner = document.getElementById("ai-fallback-banner");
  if (banner) banner.classList.toggle("hidden", !isFallbackProvider(provider));
}

async function loadConfig() {
  try {
    state.config = await api("/api/config");
    if (state.config.provider) state.providersActive = state.config.provider;
    updateProviderIndicators();
    const playbookSelect = document.getElementById("run-playbook");
    playbookSelect.innerHTML = (state.config.playbooks || [])
      .map((playbook) => `<option value="${esc(playbook.name)}">${esc(playbook.name)} v${esc(playbook.version)}</option>`)
      .join("");
    if ((state.config.playbooks || []).some((playbook) => playbook.name === "person_username")) {
      playbookSelect.value = "person_username";
    }
    const providerSelect = document.getElementById("run-provider");
    if (providerSelect) {
      const profiles = Array.isArray(state.config.provider_profiles) ? state.config.provider_profiles : [];
      const defaultId = state.config.default_provider_profile || "default";
      providerSelect.innerHTML = profiles.map((profile) => {
        const id = profile.id;
        const label = profile.label || id;
        const kind = profile.kind ? ` · ${profile.kind}` : "";
        const prefix = id === defaultId ? "Default · " : "";
        const suffix = profile.available === false ? " (not configured)" : "";
        return `<option value="${esc(id)}">${esc(`${prefix}${label}${kind}${suffix}`)}</option>`;
      }).join("");
      if (profiles.some((profile) => profile.id === defaultId)) {
        providerSelect.value = defaultId;
      } else if (profiles.length) {
        providerSelect.value = profiles[0].id;
      }
    }
  } catch (error) {
    document.getElementById("provider-badge").textContent = "provider: error";
    document.getElementById("ai-fallback-banner")?.classList.add("hidden");
    toast(error.message, true);
  }
}

async function loadCases() {
  state.cases = await api("/api/cases");
  renderCaseList();
}

async function selectCase(caseId) {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
  state.activeCaseId = caseId;
  state.selectedEvidenceId = null;
  state.selectedEvidenceDetail = null;
  state.selectedRunId = null;
  state.replay = null;
  state.report = null;
  state.dossier = null;
  state.dossierLoading = false;
  state.chatEvents = [];
  state.chatSignature = "";
  state.activeTab = "dossier";
  renderCaseList();
  document.getElementById("empty-state").classList.add("hidden");
  document.getElementById("case-view").classList.remove("hidden");
  switchTab("dossier");
  try {
    state.activeCase = await api(`/api/cases/${caseId}`);
    await refreshCaseData(false);
    if (hasActiveRun()) schedulePoll();
  } catch (error) {
    toast(error.message, true);
  }
}

async function loadDossier(silent = true) {
  const caseId = state.activeCaseId;
  if (!caseId) return;
  state.dossierLoading = true;
  try {
    const dossier = await api(`/api/cases/${caseId}/dossier`);
    if (state.activeCaseId !== caseId) return;
    state.dossier = dossier && typeof dossier === "object" ? dossier : null;
    if (state.activeTab === "dossier") renderDossier();
    updateCounts();
  } catch (_) {
    if (state.activeCaseId === caseId && state.activeTab === "dossier") {
      renderDossier();
      updateCounts();
    }
  } finally {
    state.dossierLoading = false;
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
    const [activeCase, map, evidence, approvals, runs, identityResult, dossier, events] = await Promise.all([
      api(`/api/cases/${caseId}`),
      api(`/api/cases/${caseId}/map`),
      api(`/api/cases/${caseId}/evidence`),
      api(`/api/cases/${caseId}/approvals`),
      api(`/api/cases/${caseId}/runs`),
      api(`/api/cases/${caseId}/identity/candidates`).catch(() => ({ candidates: [] })),
      api(`/api/cases/${caseId}/dossier`).catch(() => null),
      api(`/api/cases/${caseId}/events`).catch(() => []),
    ]);
    if (state.activeCaseId !== caseId) return;
    const wasActive = hasActiveRun();
    state.activeCase = activeCase;
    state.map = map;
    state.evidence = evidence;
    state.approvals = approvals;
    state.runs = runs;
    state.identityCandidates = (identityResult && identityResult.candidates) || [];
    state.dossier = dossier && typeof dossier === "object" ? dossier : null;
    state.chatEvents = Array.isArray(events) ? events : (events && Array.isArray(events.events) ? events.events : []);
    if (state.selectedEvidenceId && !evidence.some((item) => item.id === state.selectedEvidenceId)) {
      state.selectedEvidenceId = null;
      state.selectedEvidenceDetail = null;
    }
    if (!silent || !isEditing()) {
      renderCaseData();
    } else {
      renderChat();
      updateComposerState();
    }
    const nowActive = hasActiveRun();
    if (wasActive && !nowActive) {
      await loadCases();
      if (state.activeTab === "report") await loadReport(true);
      if (state.activeTab === "review") renderReview();
      if (state.activeTab === "dossier") renderDossier();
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
      if (state.activeTab === "dossier") renderDossier();
    }
  }, 1200);
}

function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tab);
  });
  ["dossier", "map", "evidence", "review", "runs", "report", "benchmark", "team"].forEach((name) => {
    const panel = document.getElementById(`tab-${name}`);
    if (panel) panel.classList.toggle("hidden", name !== tab);
  });
  if (tab === "dossier") {
    renderDossier();
    if (state.activeCaseId && !state.dossier && !state.dossierLoading) loadDossier(true);
  }
  if (tab === "report") loadReport(false);
  if (tab === "benchmark") loadBenchmark();
  if (tab === "team") loadTeam();
  if (tab === "evidence" && state.selectedEvidenceId && !state.selectedEvidenceDetail) {
    selectEvidence(state.selectedEvidenceId);
  }
}

function openModal(eyebrow, title, html) {
  document.getElementById("modal").classList.remove("modal-wide");
  document.getElementById("modal-eyebrow").textContent = eyebrow;
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-content").innerHTML = html;
  document.getElementById("modal-overlay").classList.remove("hidden");
}

function closeModal() {
  document.getElementById("modal-overlay").classList.add("hidden");
  document.getElementById("modal-content").innerHTML = "";
  const modal = document.getElementById("modal");
  if (modal) modal.classList.remove("modal-wide");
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
      <div class="field-row">
        <div class="field">
          <label for="case-auth-input">Authorization / legal basis</label>
          <input id="case-auth-input" required value="Synthetic fixture data; authorized test case">
        </div>
        <div class="field">
          <label for="case-retention-input">Retention TTL days (optional)</label>
          <input id="case-retention-input" type="number" min="0" placeholder="no expiry">
        </div>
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
      const retentionRaw = document.getElementById("case-retention-input").value.trim();
      const payload = {
        title: document.getElementById("case-title-input").value.trim(),
        question: document.getElementById("case-question-input").value.trim(),
        selector: document.getElementById("case-selector-input").value.trim(),
        scope: document.getElementById("case-scope-input").value.trim(),
        authorization: document.getElementById("case-auth-input").value.trim(),
      };
      if (retentionRaw !== "") payload.retention_ttl_days = Number(retentionRaw);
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
