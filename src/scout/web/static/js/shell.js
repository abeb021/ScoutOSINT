import { loadReport } from "./actions.js";
import { loadBenchmark } from "./benchmark.js";
import { closeDeliveryMenu, processQueuedMessages, renderChat, resetToNewChat, updateComposerState } from "./chat.js";
import { SINGLE_FLIGHT_NO_MERGE, actorRole, api, canWrite, createSingleFlight, esc, eventDataDirtyFlags, fmtTime, humanizeStatusLabel, isAdmin, isAnalyst, isViewer, mergeEventLists, parseAppRoute, prefersReducedMotion, readOnlyMessage, requireWrite, resetRenderCache, routeEncodeSegment, state, syncRoute, toast } from "./core.js";
import { renderDiagram } from "./diagram.js";
import { renderDossier } from "./dossier.js";
import { renderEvidenceCompare, renderEvidenceDetail, renderEvidenceList, selectEvidence } from "./evidence.js";
import { renderMap } from "./map.js";
import { renderComposerModelSelectors } from "./providers.js";
import { renderReport } from "./report.js";
import { renderReview } from "./review.js";
import { inspectRun, refreshSelectedReplayIfNeeded, renderRuns } from "./runs.js";
import { closeSearchOverlay, openSearchOverlay } from "./search.js";
import { ensureLiveStream, stopLiveUpdates } from "./stream.js";
import { loadTeam } from "./team.js";
import { leaveWatchlistsView, openWatchlistsView, updateWatchlistsNavState } from "./watchlists.js";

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
    const emptyCopy = canWrite()
      ? "No cases yet. Start a chat to begin."
      : "No cases yet. Ask an Analyst or Admin to create one.";
    container.innerHTML = `<div class="empty-note">${emptyCopy}</div>`;
    return;
  }
  if (!items.length) {
    container.innerHTML = `<div class="empty-note">No cases match "${esc(state.caseSearch)}".<br><button type="button" class="btn btn-ghost btn-sm" data-clear-case-search>Clear search</button></div>`;
    const clearBtn = container.querySelector("[data-clear-case-search]");
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        state.caseSearch = "";
        const search = document.getElementById("case-search");
        if (search) {
          search.value = "";
          search.focus();
        }
        renderCaseList();
      });
    }
    return;
  }
  container.innerHTML = items
    .map((item) => {
      const active = item.id === state.activeCaseId;
      const title = String(item.title || "Untitled case");
      return `
      <button type="button" class="case-item ${active ? "active" : ""}" data-case-id="${esc(item.id)}" data-initial="${esc(title.trim().charAt(0).toUpperCase() || "S")}" title="${esc(title)}" aria-current="${active ? "true" : "false"}">
        <span class="case-item-title">${esc(title)}</span>
      </button>
    `;
    })
    .join("");
  container.querySelectorAll("[data-case-id]").forEach((btn) => {
    btn.addEventListener("click", () => selectCase(btn.dataset.caseId));
  });
}

function caseContextSourceEntries(dossier) {
  const sources = dossier && Array.isArray(dossier.sources) ? dossier.sources : [];
  return sources.slice(0, 4).map((item) => {
    if (typeof item === "string") return { name: item, meta: "" };
    if (!item || typeof item !== "object") return null;
    const name = item.name || item.title || item.domain || item.url || item.source || "Source";
    const meta = item.domain || item.kind || item.type || "";
    return { name: String(name), meta: String(meta) };
  }).filter(Boolean);
}

function renderCaseContextCard() {
  const card = document.getElementById("case-context-card");
  if (!card) return;
  const c = state.activeCase;
  if (!c) {
    card.classList.add("hidden");
    card.innerHTML = "";
    return;
  }
  const dossier = state.dossier && typeof state.dossier === "object" ? state.dossier : {};
  const summary = dossier.summary && typeof dossier.summary === "object" ? dossier.summary : {};
  const map = state.map && typeof state.map === "object" ? state.map : {};
  const nodes = Array.isArray(map.nodes) ? map.nodes : [];
  const edges = Array.isArray(map.edges) ? map.edges : [];
  const evidence = Array.isArray(state.evidence) ? state.evidence : [];
  const countValue = (...values) => {
    for (const value of values) {
      const numeric = Number(value);
      if (Number.isFinite(numeric) && numeric > 0) return Math.round(numeric);
    }
    return 0;
  };
  const entities = countValue(
    summary.entities,
    summary.identities,
    nodes.filter((node) => node && node.kind === "entity").length
  );
  const sources = countValue(
    summary.sources,
    Array.isArray(dossier.sources) ? dossier.sources.length : 0
  );
  const evidenceCount = countValue(summary.evidence, evidence.length);
  const links = countValue(edges.length, summary.relationships);
  const title = String(c.title || "Untitled case");
  const initial = title.trim().charAt(0).toUpperCase() || "S";
  const status = c.status ? humanizeStatusLabel(c.status) : "";
  const sourceEntries = caseContextSourceEntries(dossier);
  const stats = [
    ["Identities", entities],
    ["Sources", sources],
    ["Evidence", evidenceCount],
    ["Links", links],
  ];
  card.innerHTML = `
    <div class="case-context-main">
      <div class="case-context-avatar" aria-hidden="true">${esc(initial)}</div>
      <div class="case-context-heading">
        <div class="case-context-title-row">
          <span class="case-context-title" title="${esc(title)}">${esc(title)}</span>
          ${status ? `<span class="case-context-status">${esc(status)}</span>` : ""}
        </div>
        <span class="case-context-sub">${esc(c.selector || "No selector")}</span>
      </div>
    </div>
    ${c.question ? `<p class="case-context-question">${esc(c.question)}</p>` : ""}
    <div class="case-context-stats" role="list" aria-label="Case totals">
      ${stats.map(([label, value]) => `
        <div class="case-context-stat" role="listitem">
          <span class="case-context-stat-value">${value}</span>
          <span class="case-context-stat-label">${esc(label)}</span>
        </div>
      `).join("")}
    </div>
    ${sourceEntries.length ? `
      <div class="case-context-sources">
        <span class="case-context-section-label">Sources</span>
        ${sourceEntries.map((source) => `
          <div class="case-context-source">
            <span class="case-context-source-name" title="${esc(source.name)}">${esc(source.name)}</span>
            ${source.meta ? `<span class="case-context-source-meta">${esc(source.meta)}</span>` : ""}
          </div>
        `).join("")}
      </div>
    ` : ""}
  `;
  card.classList.remove("hidden");
}

function renderHeader() {
  const c = state.activeCase;
  if (!c) return;
  const topbarLabel = document.getElementById("topbar-case-label");
  if (topbarLabel) {
    topbarLabel.textContent = c.title;
    topbarLabel.title = c.title;
  }
  document.getElementById("case-id").textContent = `Case ${c.id}`;
  document.getElementById("case-title").textContent = c.title;
  document.getElementById("case-meta").innerHTML = `
    <span class="muted small">selector ${esc(c.selector)}</span>
    ${c.status ? `<span class="muted small">status ${esc(humanizeStatusLabel(c.status))}</span>` : ""}
    <span class="muted small">created ${esc(fmtTime(c.created_at))}</span>
  `;
  const latest = state.runs[0];
  const pill = document.getElementById("active-run-status");
  if (latest) {
    pill.textContent = `Latest run: ${humanizeStatusLabel(latest.status)}`;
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

const PRIMARY_ARTIFACT_TABS = ["dossier", "map", "diagram", "evidence", "review", "runs", "report"];
const SECONDARY_ARTIFACT_TABS = ["benchmark", "team"];
const ALL_ARTIFACT_TABS = [...PRIMARY_ARTIFACT_TABS, ...SECONDARY_ARTIFACT_TABS];

function artifactTabAllowed(name) {
  return name !== "team" || isAdmin();
}

function visibleSecondaryTabs() {
  return SECONDARY_ARTIFACT_TABS.filter(artifactTabAllowed);
}

function dossierHasContent(dossier) {
  if (!dossier || typeof dossier !== "object") return false;
  const summary = dossier.summary && typeof dossier.summary === "object" ? dossier.summary : {};
  const summaryKeys = [
    "entities",
    "sources",
    "findings",
    "confirmed_findings",
    "needs_review_findings",
    "evidence",
    "domains",
    "queries",
    "gaps",
    "identities",
  ];
  if (summaryKeys.some((key) => Number(summary[key] || 0) > 0)) return true;
  const arrayKeys = [
    "profiles",
    "sources",
    "accounts",
    "gaps",
    "timeline",
    "identities",
    "identity",
    "identity_candidates",
    "entities",
    "queries",
    "evidence",
  ];
  for (const key of arrayKeys) {
    const value = dossier[key];
    if (Array.isArray(value) && value.length > 0) return true;
    if (key === "accounts" && value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length > 0) {
      return true;
    }
  }
  const findings = dossier.findings;
  if (Array.isArray(findings) && findings.length > 0) return true;
  if (findings && typeof findings === "object") {
    for (const value of Object.values(findings)) {
      if (Array.isArray(value) && value.length > 0) return true;
    }
  }
  const navigation = dossier.navigation && typeof dossier.navigation === "object" ? dossier.navigation : {};
  for (const key of ["open_questions", "hypotheses", "contradictions"]) {
    if (Array.isArray(navigation[key]) && navigation[key].length > 0) return true;
  }
  return false;
}

function artifactAvailability() {
  const map = state.map && typeof state.map === "object" ? state.map : null;
  const nodes = map && Array.isArray(map.nodes) ? map.nodes : [];
  const edges = map && Array.isArray(map.edges) ? map.edges : [];
  const evidence = Array.isArray(state.evidence) ? state.evidence : [];
  const approvals = Array.isArray(state.approvals) ? state.approvals : [];
  const runs = Array.isArray(state.runs) ? state.runs : [];
  const candidates = Array.isArray(state.identityCandidates) ? state.identityCandidates : [];
  const hasFindingNode = nodes.some((node) => node && node.kind === "finding");
  const hasSameAsEdge = edges.some((edge) => edge && edge.kind === "same_as");
  const hasSettledRun = runs.some((run) => run && ["completed", "failed", "cancelled"].includes(String(run.status || "")));
  const report = state.report && typeof state.report === "object" ? state.report : null;
  const reportHasContent = Boolean(report && (
    (report.summary && typeof report.summary === "object")
    || (Array.isArray(report.findings) && report.findings.length > 0)
    || (Array.isArray(report.confirmed_findings) && report.confirmed_findings.length > 0)
  ));
  return {
    dossier: dossierHasContent(state.dossier) || evidence.length > 0,
    map: Boolean(map) && (nodes.length > 1 || edges.length > 0),
    diagram: Boolean(map) && (nodes.length > 1 || edges.length > 0),
    evidence: evidence.length > 0,
    review: approvals.length > 0 || hasFindingNode || candidates.length > 0 || hasSameAsEdge,
    runs: runs.length > 0,
    report: hasSettledRun || reportHasContent,
    benchmark: false,
    team: false,
  };
}

function resetArtifactVisibility() {
  state.artifactsOpen = false;
  const pane = document.getElementById("artifacts-pane");
  const workspace = document.querySelector(".session-workspace");
  if (pane) pane.classList.add("hidden");
  if (workspace) workspace.classList.remove("artifacts-visible");
  const menu = document.getElementById("artifact-more-menu");
  if (menu) menu.classList.add("hidden");
  const moreBtn = document.getElementById("artifact-more-btn");
  if (moreBtn) moreBtn.setAttribute("aria-expanded", "false");
  const toggle = document.getElementById("artifacts-toggle-btn");
  if (toggle) {
    toggle.disabled = true;
    toggle.classList.remove("is-open");
    toggle.setAttribute("aria-expanded", "false");
  }
  const badge = document.getElementById("artifact-count-badge");
  if (badge) {
    badge.textContent = "0";
    badge.classList.add("hidden");
  }
  const menuSummary = document.querySelector("#topbar-menu > summary");
  if (menuSummary) menuSummary.classList.remove("has-artifacts");
  document.querySelectorAll(".tab[data-tab]").forEach((btn) => {
    if (PRIMARY_ARTIFACT_TABS.includes(btn.dataset.tab)) {
      btn.classList.add("hidden");
      btn.classList.remove("active");
    }
  });
  if (!artifactTabAllowed("team")) {
    document.querySelectorAll('.tab[data-tab="team"]').forEach((btn) => {
      btn.classList.add("hidden");
      btn.classList.remove("active");
    });
    document.getElementById("tab-team")?.classList.add("hidden");
  }
  syncArtifactTabAria();
}

function syncArtifactTabAria() {
  const primaryTabs = [...document.querySelectorAll('.tab[role="tab"][data-tab]')];
  let hasSelected = false;
  primaryTabs.forEach((btn) => {
    const selected = btn.classList.contains("active") && !btn.classList.contains("hidden");
    if (selected) hasSelected = true;
    btn.setAttribute("aria-selected", selected ? "true" : "false");
    btn.tabIndex = selected ? 0 : -1;
  });
  if (!hasSelected) {
    const firstVisible = primaryTabs.find((btn) => !btn.classList.contains("hidden"));
    if (firstVisible) firstVisible.tabIndex = 0;
  }
  document.querySelectorAll('.artifact-more-menu .tab[data-tab]').forEach((btn) => {
    if (btn.classList.contains("active")) btn.setAttribute("aria-current", "true");
    else btn.removeAttribute("aria-current");
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.setAttribute("aria-hidden", panel.classList.contains("hidden") ? "true" : "false");
  });
  document.querySelectorAll("[data-rail-tab]").forEach((btn) => {
    const tab = btn.dataset.railTab;
    const active = Boolean(state.activeCaseId && state.artifactsOpen && state.activeTab === tab);
    btn.disabled = !state.activeCaseId;
    if (active) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  });
}

function autoRevealArtifacts() {
  if (!state.activeCaseId || state.artifactsOpen || state.forcedArtifactsTab) return;
  const avail = artifactAvailability();
  const preferred = ["diagram", "map", "dossier"].find((name) => (
    (PRIMARY_ARTIFACT_TABS.includes(name) || SECONDARY_ARTIFACT_TABS.includes(name))
    && artifactTabAllowed(name)
    && Boolean(avail[name])
  ));
  if (!preferred) return;
  state.artifactsOpen = true;
  state.activeTab = preferred;
  updateArtifactVisibility();
  switchTab(preferred);
}

function updateArtifactVisibility() {
  const avail = artifactAvailability();
  const primaryTabs = PRIMARY_ARTIFACT_TABS;
  const secondaryTabs = visibleSecondaryTabs();
  const availableTabs = primaryTabs.filter((name) => Boolean(avail[name]));
  const teamAllowed = artifactTabAllowed("team");
  document.querySelectorAll('.tab[data-tab="team"]').forEach((btn) => {
    btn.classList.toggle("hidden", !teamAllowed);
    if (!teamAllowed) btn.classList.remove("active");
  });
  if (!teamAllowed) document.getElementById("tab-team")?.classList.add("hidden");
  const forcedTabCandidate = state.forcedArtifactsTab && ALL_ARTIFACT_TABS.includes(state.forcedArtifactsTab)
    ? state.forcedArtifactsTab
    : null;
  const forcedTab = forcedTabCandidate && artifactTabAllowed(forcedTabCandidate) ? forcedTabCandidate : null;
  const hasAny = availableTabs.length > 0 || Boolean(forcedTab);
  const pane = document.getElementById("artifacts-pane");
  const workspace = document.querySelector(".session-workspace");
  const toggle = document.getElementById("artifacts-toggle-btn");
  const badge = document.getElementById("artifact-count-badge");
  const menuSummary = document.querySelector("#topbar-menu > summary");
  if (menuSummary) menuSummary.classList.toggle("has-artifacts", hasAny);

  if (!hasAny) state.artifactsOpen = false;
  primaryTabs.forEach((name) => {
    const ready = Boolean(avail[name]) || name === forcedTab;
    document.querySelectorAll(`.tab[data-tab="${name}"]`).forEach((btn) => {
      btn.classList.toggle("hidden", !ready);
      if (!ready) btn.classList.remove("active");
    });
  });
  if (toggle) {
    toggle.disabled = !hasAny;
    toggle.classList.toggle("is-open", Boolean(state.artifactsOpen && hasAny));
    toggle.setAttribute("aria-expanded", String(Boolean(state.artifactsOpen && hasAny)));
    toggle.title = hasAny
      ? (state.artifactsOpen ? "Hide artifacts" : "Show artifacts")
      : "Artifacts appear as Scout works";
  }
  if (badge) {
    const badgeCount = availableTabs.length + (forcedTab && !availableTabs.includes(forcedTab) ? 1 : 0);
    badge.textContent = String(badgeCount);
    badge.classList.toggle("hidden", !hasAny);
  }
  const showPane = Boolean(hasAny && state.artifactsOpen);
  if (pane) pane.classList.toggle("hidden", !showPane);
  if (workspace) workspace.classList.toggle("artifacts-visible", showPane);

  const activeIsSecondary = secondaryTabs.includes(state.activeTab);
  const activeValid = activeIsSecondary
    || (primaryTabs.includes(state.activeTab) && (Boolean(avail[state.activeTab]) || state.activeTab === forcedTab));
  if (!showPane) {
    if (!activeValid) state.activeTab = availableTabs[0] || "dossier";
    syncArtifactTabAria();
    return;
  }
  const targetTab = activeValid ? state.activeTab : (forcedTab || availableTabs[0]);
  ALL_ARTIFACT_TABS.forEach((name) => {
    const panel = document.getElementById(`tab-${name}`);
    if (panel) panel.classList.toggle("hidden", name !== targetTab);
  });
  document.querySelectorAll(".tab[data-tab]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === targetTab);
  });
  syncArtifactTabAria();
  if (!activeValid) switchTab(targetTab);
}

function toggleArtifactsPane() {
  const avail = artifactAvailability();
  const secondaryTabs = visibleSecondaryTabs();
  const forcedCandidate = state.forcedArtifactsTab && ALL_ARTIFACT_TABS.includes(state.forcedArtifactsTab)
    ? state.forcedArtifactsTab
    : null;
  const forcedTab = forcedCandidate && artifactTabAllowed(forcedCandidate) ? forcedCandidate : null;
  const hasAny = PRIMARY_ARTIFACT_TABS.some((name) => Boolean(avail[name])) || Boolean(forcedTab);
  state.artifactsOpen = hasAny ? !state.artifactsOpen : false;
  if (state.artifactsOpen) {
    const current = state.activeTab;
    const activeOk = secondaryTabs.includes(current)
      || (PRIMARY_ARTIFACT_TABS.includes(current) && (Boolean(avail[current]) || current === forcedTab));
    if (!activeOk) {
      switchTab(PRIMARY_ARTIFACT_TABS.find((name) => Boolean(avail[name])) || forcedTab || "dossier");
    }
  }
  updateArtifactVisibility();
  if (state.artifactsOpen && state.activeCaseId) {
    const tabDirty = hasDirtyForTab(state.activeTab);
    renderArtifactTab(state.activeTab);
    if (tabDirty && !state._refreshAbort) void refreshCaseData(true, { eventDirty: true });
  }
  syncRoute();
}

const ARTIFACT_RENDER_KEYS = {
  dossier: ["dossier"],
  map: ["map"],
  diagram: ["diagram"],
  evidence: ["evidence-list", "evidence-compare"],
  review: ["review"],
  runs: ["runs-list", "runs-replay", "branch-merge"],
  report: ["report"],
};

function renderArtifactTab(tab) {
  if (tab === "dossier") {
    renderDossier();
  } else if (tab === "map") {
    renderMap();
  } else if (tab === "diagram") {
    if (typeof renderDiagram === "function") renderDiagram();
  } else if (tab === "evidence") {
    renderEvidenceList();
    if (typeof renderEvidenceCompare === "function") renderEvidenceCompare();
    if (typeof renderEvidenceDetail === "function") renderEvidenceDetail();
  } else if (tab === "review") {
    renderReview();
  } else if (tab === "runs") {
    renderRuns();
  } else if (tab === "report") {
    renderReport();
  }
}

function invalidateArtifactRenderKeys(exceptTab = "") {
  Object.entries(ARTIFACT_RENDER_KEYS).forEach(([tab, keys]) => {
    if (tab === exceptTab) return;
    keys.forEach((key) => resetRenderCache(key));
  });
}

function renderCaseData() {
  renderHeader();
  renderChat();
  const visibleTab = state.artifactsOpen ? state.activeTab : "";
  if (visibleTab && ARTIFACT_RENDER_KEYS[visibleTab]) {
    renderArtifactTab(visibleTab);
  }
  invalidateArtifactRenderKeys(visibleTab);
  updateCounts();
  updateArtifactVisibility();
  updateComposerState();
}

function updateCounts() {
  const map = state.map || { nodes: [] };
  document.getElementById("tab-count-map").textContent = map.nodes.length;
  const diagramCount = document.getElementById("tab-count-diagram");
  if (diagramCount) {
    const summary = state.diagram && typeof state.diagram.summary === "object" ? state.diagram.summary : {};
    diagramCount.textContent = summary.entities || 0;
  }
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
  renderCaseContextCard();
}

// ------------------------------------------------------------------ data actions

function isFallbackProvider(provider) {
  if (!provider) return false;
  const mode = String(provider.mode || "").toLowerCase();
  return mode !== "configured";
}

function updateProviderIndicators() {
  const provider = state.config?.provider || null;
  const fallback = isFallbackProvider(provider);
  const connectButton = document.getElementById("open-providers-btn");
  if (connectButton) connectButton.classList.toggle("is-fallback", fallback);
}

function setRoleDisabled(id, disabled, reason = "") {
  const element = document.getElementById(id);
  if (!element) return;
  const next = Boolean(disabled);
  element.disabled = next;
  if (next) {
    if (element.dataset.roleTitle === undefined) {
      element.dataset.roleTitle = element.getAttribute("title") || "";
    }
    if (reason) element.title = reason;
    element.setAttribute("aria-disabled", "true");
  } else {
    element.removeAttribute("aria-disabled");
    if (element.dataset.roleTitle !== undefined) {
      const original = element.dataset.roleTitle;
      if (original) element.title = original;
      else element.removeAttribute("title");
      delete element.dataset.roleTitle;
    }
  }
}

function applyRoleUi() {
  if (typeof document === "undefined") return;
  const writable = canWrite();
  const admin = isAdmin();
  const roleReason = readOnlyMessage();
  const notice = document.getElementById("role-readonly-notice");
  if (notice) {
    if (!writable) {
      notice.textContent = state.actor
        ? `Read-only access: ${roleReason} You can view cases, evidence, and reports.`
        : "Role unavailable: editing is disabled until your role loads.";
    }
    notice.classList.toggle("hidden", writable);
  }
  [
    "new-case-btn",
    "empty-new-case-btn",
    "chat-new-input",
    "new-run-mode",
    "new-run-model-select",
    "chat-new-send-btn",
    "chat-message-input",
    "run-mode",
    "run-model-select",
    "chat-message-send-btn",
    "composer-delivery-btn",
    "steer-note",
    "steer-btn",
    "generate-report-btn",
    "run-benchmark-btn",
    "run-live-benchmark-btn",
    "diagram-add-entity-btn",
    "diagram-add-relationship-btn",
    "run-provider",
    "run-playbook",
    "run-max-steps",
    "run-budget-tool-calls",
    "run-budget-tokens",
    "run-budget-cost",
    "run-budget-seconds",
    "start-run-btn",
    "new-watchlist-btn",
  ].forEach((id) => setRoleDisabled(id, !writable, roleReason));

  const exportBtn = document.getElementById("export-btn");
  if (exportBtn) {
    exportBtn.disabled = !writable;
    exportBtn.classList.toggle("hidden", !writable);
    if (!writable) {
      exportBtn.title = roleReason;
      exportBtn.setAttribute("aria-disabled", "true");
    } else {
      exportBtn.removeAttribute("aria-disabled");
      exportBtn.removeAttribute("title");
    }
  }
  const importBtn = document.getElementById("import-menu-btn");
  if (importBtn) {
    importBtn.disabled = !admin;
    importBtn.classList.toggle("hidden", !admin);
    if (!admin) {
      importBtn.title = "Admin role required to import case bundles.";
      importBtn.setAttribute("aria-disabled", "true");
    } else {
      importBtn.removeAttribute("aria-disabled");
      importBtn.removeAttribute("title");
    }
  }
  const importFile = document.getElementById("import-file");
  if (importFile) importFile.disabled = !admin;
  const configBtn = document.getElementById("open-config-btn");
  if (configBtn) {
    configBtn.disabled = !admin;
    if (!admin) {
      configBtn.title = "Admin role required to view local settings and diagnostics.";
      configBtn.setAttribute("aria-disabled", "true");
    } else {
      configBtn.removeAttribute("aria-disabled");
      configBtn.removeAttribute("title");
    }
  }
  const mcpBtn = document.getElementById("open-mcp-btn");
  if (mcpBtn) {
    mcpBtn.disabled = !admin;
    if (!admin) {
      mcpBtn.title = "Admin role required to view MCP tools.";
      mcpBtn.setAttribute("aria-disabled", "true");
    } else {
      mcpBtn.removeAttribute("aria-disabled");
      mcpBtn.removeAttribute("title");
    }
  }
  updateArtifactVisibility();
  updateComposerState();
}

async function loadConfig(options = {}) {
  if (!isAdmin()) return { ok: false, forbidden: true, error: "Admin role required to view local configuration" };
  const isCurrent = typeof options?.isCurrent === "function" ? options.isCurrent : null;
  try {
    const config = await api("/api/config");
    if (isCurrent && !isCurrent()) return { ok: false, stale: true };
    state.config = config;
    if (state.config.provider) state.providersActive = state.config.provider;
    updateProviderIndicators();
    if (typeof renderComposerModelSelectors === "function") renderComposerModelSelectors();
    return { ok: true };
  } catch (error) {
    if (isCurrent && !isCurrent()) return { ok: false, stale: true };
    toast(error.message, true);
    return { ok: false, error: (error && error.message) ? String(error.message) : "Could not load configuration" };
  }
}

async function loadCases() {
  state.cases = await api("/api/cases");
  renderCaseList();
}

async function selectCase(caseId, options = {}) {
  const encodedCaseId = routeEncodeSegment(caseId);
  if (!encodedCaseId) {
    toast("Invalid case link", true);
    return false;
  }
  cancelCaseRefresh();
  if (state.watchlistsOpen && typeof leaveWatchlistsView === "function") {
    leaveWatchlistsView({ skipRouteSync: true });
  }
  if (typeof updateWatchlistsNavState === "function") updateWatchlistsNavState(false);
  if (typeof stopLiveUpdates === "function") stopLiveUpdates();
  else if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
  const caseChanged = state.activeCaseId !== caseId;
  state.activeCaseId = caseId;
  resetDataDirty(caseId);
  state._eventsSyncCaseId = null;
  state._eventsAfterSeq = 0;
  state._dossierRequestSeq = (Number(state._dossierRequestSeq) || 0) + 1;
  state._replayRequestSeq = (Number(state._replayRequestSeq) || 0) + 1;
  state._replayLoadingRunId = null;
  state._replayObservedSignature = "";
  state.forcedArtifactsTab = null;
  resetRenderCache();
  state._chatRenderedNodes = null;
  state._chatOpenActivity = new Set();
  if (caseChanged) {
    state.mapTimelineFilters = { query: "", type: "all", from: "", to: "" };
    state.activeCase = null;
  }
  const bulkResultBox = document.getElementById("bulk-review-result");
  if (caseChanged && bulkResultBox) {
    bulkResultBox.classList.add("hidden");
    bulkResultBox.innerHTML = "";
  }
  state.selectedEvidenceId = null;
  state.selectedEvidenceDetail = null;
  state.selectedRunId = null;
  state.replay = null;
  state.map = null;
  state.evidence = [];
  state.approvals = [];
  state.runs = [];
  state.identityCandidates = [];
  state.report = null;
  state.dossier = null;
  state.diagram = null;
  state.dossierLoading = true;
  state.dossierError = "";
  state.identityError = "";
  state.diagramError = "";
  state.chatEvents = [];
  state.chatSignature = "";
  state._chatSeenKeys = null;
  state._chatSeenCaseId = null;
  state._announcedBusy = false;
  state.evidenceCompareIds = [];
  state.evidenceCompareData = {};
  state.evidenceCompareOpen = false;
  state.evidenceCompareLoading = false;
  state.evidenceCompareError = "";
  state.branchDiff = null;
  if (caseChanged || state.reviewSelectionCaseId !== caseId) {
    state.reviewSelectedApprovals = [];
    state.reviewSelectedFindings = [];
    state.reviewSelectionCaseId = caseId;
  }
  const announcer = document.getElementById("chat-announcer");
  if (announcer) announcer.textContent = "";
  if (typeof closeDeliveryMenu === "function") closeDeliveryMenu(false);
  state.activeTab = "dossier";
  resetArtifactVisibility();
  renderCaseContextCard();
  renderCaseList();
  document.getElementById("empty-state").classList.add("hidden");
  document.getElementById("case-view").classList.remove("hidden");
  if (typeof renderChat === "function") renderChat({ force: true });
  const topbarLabel = document.getElementById("topbar-case-label");
  if (topbarLabel) {
    const known = state.cases.find((item) => item.id === caseId);
    const label = known && known.title ? known.title : "Loading session…";
    topbarLabel.textContent = label;
    topbarLabel.title = label;
  }
  switchTab("dossier", { reveal: false });
  if (!options.skipRouteSync) syncRoute();
  if (typeof updateComposerState === "function") updateComposerState();
  try {
    state.activeCase = await api(`/api/cases/${caseId}`);
    if (state.activeCaseId !== caseId) return false;
    await refreshCaseData(false, {
      dirtyKeys: DATA_DIRTY_KEYS.filter((key) => key !== "case"),
      skipCase: true,
    });
    if (state.activeCaseId !== caseId) return false;
    state.dossierLoading = false;
    if (hasActiveRun()) schedulePoll();
    if (options.autoReveal !== false) autoRevealArtifacts();
    if (!options.skipRouteSync) syncRoute();
    return true;
  } catch (error) {
    if (state.activeCaseId !== caseId) return false;
    state.dossierLoading = false;
    toast(error.message, true);
    return false;
  }
}

async function loadDossier(silent = true) {
  const caseId = state.activeCaseId;
  if (!caseId) return;
  const requestSeq = (Number(state._dossierRequestSeq) || 0) + 1;
  state._dossierRequestSeq = requestSeq;
  const isCurrent = () => state.activeCaseId === caseId && state._dossierRequestSeq === requestSeq;
  state.dossierLoading = true;
  state.dossierError = "";
  try {
    const result = await runSliceOnce(caseId, "dossier", () => sliceRequest(`/api/cases/${caseId}/dossier`));
    if (!isCurrent()) return;
    if (!result || !result.ok) {
      const error = result && result.error;
      if (isAbortError(error)) {
        state.dossierLoading = false;
        return;
      }
      state.dossierError = sliceErrorMessage(error, "Could not load dossier");
      state.dossierLoading = false;
      if (state.activeTab === "dossier" && state.artifactsOpen) renderDossier();
      else if (state.activeTab === "dossier") resetRenderCache("dossier");
      updateCounts();
      updateArtifactVisibility();
      if (!silent) toast(`Could not load dossier: ${state.dossierError}`, true);
      return;
    }
    const dossier = result.value;
    state.dossier = dossier && typeof dossier === "object" ? dossier : null;
    state.dossierError = "";
    state.dossierLoading = false;
    if (state.activeTab === "dossier" && state.artifactsOpen) renderDossier();
    else if (state.activeTab === "dossier") resetRenderCache("dossier");
    updateCounts();
    updateArtifactVisibility();
  } finally {
    if (isCurrent()) state.dossierLoading = false;
  }
}

function hasActiveRun() {
  return state.runs.some((run) => ["running", "awaiting_approval"].includes(run.status));
}

function isEditing() {
  const active = document.activeElement;
  return active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName);
}

const DATA_DIRTY_KEYS = ["case", "map", "evidence", "approvals", "runs", "identity", "dossier", "diagram"];
const HIDDEN_SLICE_TABS = {
  dossier: "dossier",
  diagram: "diagram",
  identity: "review",
};
const sliceInflight = new Map();

function runSliceOnce(caseId, slice, requestFactory) {
  const key = `${caseId}\u0000${slice}`;
  const existing = sliceInflight.get(key);
  if (existing) return existing;
  const promise = Promise.resolve().then(requestFactory).finally(() => {
    if (sliceInflight.get(key) === promise) sliceInflight.delete(key);
  });
  sliceInflight.set(key, promise);
  return promise;
}

function sliceVisibleForRefresh(slice) {
  const requiredTab = HIDDEN_SLICE_TABS[slice];
  if (!requiredTab) return true;
  return Boolean(state.artifactsOpen && state.activeTab === requiredTab);
}

function resetDataDirty(caseId = state.activeCaseId) {
  const counters = {};
  DATA_DIRTY_KEYS.forEach((key) => { counters[key] = 1; });
  state._dataDirty = { caseId, counters };
}

function markCaseDataDirty(flags, caseId = state.activeCaseId) {
  if (!caseId || !Array.isArray(flags) || !flags.length) return;
  if (!state._dataDirty || state._dataDirty.caseId !== caseId) resetDataDirty(caseId);
  const counters = state._dataDirty.counters;
  flags.forEach((flag) => {
    if (!(flag in counters)) return;
    counters[flag] = (Number(counters[flag]) || 0) + 1;
  });
}

function markCaseDataDirtyFromEvent(eventOrType, caseId = state.activeCaseId) {
  const type = typeof eventOrType === "string" ? eventOrType : String(eventOrType?.type || "");
  markCaseDataDirty(eventDataDirtyFlags(type), caseId);
}

function dirtyFlagSnapshot(caseId) {
  if (!state._dataDirty || state._dataDirty.caseId !== caseId) resetDataDirty(caseId);
  const counters = state._dataDirty.counters;
  const snapshot = {};
  DATA_DIRTY_KEYS.forEach((key) => { snapshot[key] = Number(counters[key]) || 0; });
  return snapshot;
}

function hasDirtyForTab(tab) {
  if (!state._dataDirty || state._dataDirty.caseId !== state.activeCaseId) return false;
  const tabFlags = {
    dossier: ["dossier"],
    map: ["map"],
    diagram: ["diagram"],
    evidence: ["evidence"],
    review: ["approvals", "map", "identity", "runs"],
    runs: ["runs"],
  }[tab] || [];
  const counters = state._dataDirty.counters || {};
  return tabFlags.some((flag) => (Number(counters[flag]) || 0) > 0);
}

function cancelCaseRefresh() {
  state._refreshEpoch = (Number(state._refreshEpoch) || 0) + 1;
  sliceInflight.clear();
  if (state._refreshAbort) {
    try {
      state._refreshAbort.abort();
    } catch (_) {
      // abort is best-effort
    }
    state._refreshAbort = null;
  }
}

function contiguousEventCursor(startSeq, events) {
  let cursor = Number(startSeq) || 0;
  const seqs = (Array.isArray(events) ? events : [])
    .map((event) => Number(event && event.seq))
    .filter(Number.isFinite)
    .sort((a, b) => a - b);
  for (const seq of seqs) {
    if (seq <= cursor) continue;
    if (seq === cursor + 1) cursor = seq;
    else break;
  }
  return cursor;
}

async function fetchCaseEventsIncremental(caseId, signal) {
  const sameCase = state._eventsSyncCaseId === caseId;
  let afterSeq = sameCase ? (Number(state._eventsAfterSeq) || 0) : 0;
  const collected = [];
  let hasMore = true;
  let pageCount = 0;
  while (hasMore && pageCount < 50) {
    const query = `after_seq=${encodeURIComponent(String(afterSeq))}&limit=200`;
    const payload = await api(`/api/cases/${caseId}/events?${query}`, { signal });
    if (Array.isArray(payload)) {
      const filtered = payload.filter((event) => (
        Number.isFinite(Number(event?.seq)) ? Number(event.seq) > afterSeq : true
      ));
      if (filtered.length) collected.push(...filtered);
      afterSeq = contiguousEventCursor(afterSeq, filtered);
      hasMore = false;
      pageCount += 1;
      continue;
    }
    if (!payload || typeof payload !== "object") {
      hasMore = false;
      pageCount += 1;
      continue;
    }
    const rawItems = Array.isArray(payload.items)
      ? payload.items
      : (Array.isArray(payload.events) ? payload.events : []);
    const filtered = rawItems.filter((event) => (
      Number.isFinite(Number(event?.seq)) ? Number(event.seq) > afterSeq : true
    ));
    if (filtered.length) collected.push(...filtered);
    const nextAfter = Number(payload.next_after_seq);
    const next = Number.isFinite(nextAfter)
      ? Math.max(afterSeq, nextAfter)
      : contiguousEventCursor(afterSeq, filtered);
    hasMore = Boolean(payload.has_more) && next > afterSeq;
    afterSeq = next;
    pageCount += 1;
  }
  if (sameCase) {
    state._eventsAfterSeq = Math.max(afterSeq, Number(state._eventsAfterSeq) || 0);
    state.chatEvents = mergeEventLists(state.chatEvents, collected);
  } else {
    state._eventsSyncCaseId = caseId;
    state._eventsAfterSeq = afterSeq;
    state.chatEvents = mergeEventLists([], collected);
  }
  return collected;
}

function isAbortError(error) {
  return Boolean(error && (error.name === "AbortError" || error.code === 20));
}

function sliceErrorMessage(error, fallback) {
  return error && error.message ? String(error.message) : fallback;
}

function sliceRequest(path, signal) {
  return api(path, { signal }).then((value) => ({ ok: true, value })).catch((error) => ({ ok: false, error }));
}

const refreshCoalescer = createSingleFlight(async ({ caseId, silent, skipCase = false }) => {
  if (!caseId || state.activeCaseId !== caseId) return;
  const epoch = Number(state._refreshEpoch) || 0;
  const controller = new AbortController();
  state._refreshAbort = controller;
  try {
    let eventsCollected = [];
    try {
      eventsCollected = await fetchCaseEventsIncremental(caseId, controller.signal);
    } catch (error) {
      if (
        isAbortError(error)
        || controller.signal.aborted
        || state.activeCaseId !== caseId
        || (Number(state._refreshEpoch) || 0) !== epoch
      ) {
        return;
      }
      eventsCollected = [];
    }
    if (controller.signal.aborted || state.activeCaseId !== caseId || (Number(state._refreshEpoch) || 0) !== epoch) return;
    if (eventsCollected.length) {
      const flags = new Set();
      eventsCollected.forEach((event) => {
        eventDataDirtyFlags(event?.type).forEach((flag) => flags.add(flag));
      });
      if (flags.size) markCaseDataDirty([...flags], caseId);
    }
    const snapshot = dirtyFlagSnapshot(caseId);
    const flags = {};
    DATA_DIRTY_KEYS.forEach((key) => { flags[key] = snapshot[key] > 0; });
    const deferredDirtyKeys = new Set();
    Object.keys(HIDDEN_SLICE_TABS).forEach((key) => {
      if (flags[key] && !sliceVisibleForRefresh(key)) deferredDirtyKeys.add(key);
    });
    const signal = controller.signal;
    const requests = [];
    if (flags.case && !skipCase) {
      requests.push(["activeCase", runSliceOnce(caseId, "case", () => api(`/api/cases/${caseId}`, { signal }))]);
    }
    if (flags.map) {
      requests.push(["map", runSliceOnce(caseId, "map", () => api(`/api/cases/${caseId}/map`, { signal }))]);
    }
    if (flags.evidence) {
      requests.push(["evidence", runSliceOnce(caseId, "evidence", () => api(`/api/cases/${caseId}/evidence`, { signal }))]);
    }
    if (flags.approvals) {
      requests.push(["approvals", runSliceOnce(caseId, "approvals", () => api(`/api/cases/${caseId}/approvals`, { signal }))]);
    }
    if (flags.runs) {
      requests.push(["runs", runSliceOnce(caseId, "runs", () => api(`/api/cases/${caseId}/runs?include_checkpoint=false`, { signal }))]);
    }
    if (flags.identity && !deferredDirtyKeys.has("identity")) {
      requests.push(["identityResult", runSliceOnce(caseId, "identity", () => sliceRequest(`/api/cases/${caseId}/identity/candidates`, signal))]);
    }
    if (flags.dossier && !deferredDirtyKeys.has("dossier")) {
      requests.push(["dossier", runSliceOnce(caseId, "dossier", () => sliceRequest(`/api/cases/${caseId}/dossier`, signal))]);
    }
    if (flags.diagram && !deferredDirtyKeys.has("diagram")) {
      requests.push(["diagram", runSliceOnce(caseId, "diagram", () => sliceRequest(`/api/cases/${caseId}/diagram`, signal))]);
    }
    const resolved = requests.length
      ? await Promise.all(requests.map(([key, promise]) => promise.then((value) => ({ key, value }))))
      : [];
    if (controller.signal.aborted || state.activeCaseId !== caseId || (Number(state._refreshEpoch) || 0) !== epoch) return;
    const wasActive = hasActiveRun();
    const failedDirtyKeys = new Set();
    resolved.forEach(({ key, value }) => {
      if (key === "activeCase") state.activeCase = value;
      else if (key === "map") state.map = value;
      else if (key === "evidence") state.evidence = value;
      else if (key === "approvals") state.approvals = value;
      else if (key === "runs") state.runs = value;
      else if (key === "identityResult") {
        if (value && value.ok) {
          state.identityCandidates = (value.value && value.value.candidates) || [];
          state.identityError = "";
        } else {
          state.identityError = sliceErrorMessage(value && value.error, "Could not load identity candidates");
          failedDirtyKeys.add("identity");
          if (!silent) toast(`Could not load identity candidates: ${state.identityError}`, true);
        }
      } else if (key === "dossier") {
        if (value && value.ok) {
          state.dossier = value.value && typeof value.value === "object" ? value.value : null;
          state.dossierError = "";
        } else {
          state.dossierError = sliceErrorMessage(value && value.error, "Could not load dossier");
          failedDirtyKeys.add("dossier");
          if (!silent) toast(`Could not load dossier: ${state.dossierError}`, true);
        }
      } else if (key === "diagram") {
        if (value && value.ok) {
          state.diagram = value.value && typeof value.value === "object" ? value.value : null;
          state.diagramError = "";
        } else {
          state.diagramError = sliceErrorMessage(value && value.error, "Could not load diagram");
          failedDirtyKeys.add("diagram");
          if (!silent) toast(`Could not load diagram: ${state.diagramError}`, true);
        }
      }
    });
    if (flags.evidence && Array.isArray(state.evidence) && state.selectedEvidenceId
      && !state.evidence.some((item) => item.id === state.selectedEvidenceId)) {
      state.selectedEvidenceId = null;
      state.selectedEvidenceDetail = null;
    }
    if (state._dataDirty && state._dataDirty.caseId === caseId) {
      const counters = state._dataDirty.counters;
      DATA_DIRTY_KEYS.forEach((key) => {
        if (!flags[key] || deferredDirtyKeys.has(key)) return;
        const applied = Number(snapshot[key]) || 0;
        counters[key] = Math.max(0, (Number(counters[key]) || 0) - applied);
      });
      failedDirtyKeys.forEach((key) => {
        const applied = Number(snapshot[key]) || 0;
        if (applied) counters[key] = (Number(counters[key]) || 0) + applied;
      });
    }
    if (!silent || !isEditing()) {
      renderCaseData();
    } else {
      renderChat();
      updateComposerState();
    }
    await refreshSelectedReplayIfNeeded();
    if (controller.signal.aborted || state.activeCaseId !== caseId || (Number(state._refreshEpoch) || 0) !== epoch) return;
    const nowActive = hasActiveRun();
    if (wasActive && !nowActive) {
      await loadCases();
      if (state.activeCaseId !== caseId) return;
      if (state.activeTab === "report") await loadReport(true);
      if (state.activeTab === "review") {
        if (state.artifactsOpen) renderReview();
        else resetRenderCache("review");
      }
      if (state.activeTab === "dossier") {
        if (state.artifactsOpen) renderDossier();
        else resetRenderCache("dossier");
      }
      if (typeof processQueuedMessages === "function") {
        await processQueuedMessages();
      }
    }
  } catch (error) {
    if (isAbortError(error) || controller.signal.aborted) return;
    if (state.activeCaseId !== caseId || (Number(state._refreshEpoch) || 0) !== epoch) return;
    if (!silent) toast(error.message || String(error), true);
  } finally {
    if (state._refreshAbort === controller) state._refreshAbort = null;
  }
}, {
  mergeArgs: (previous, next) => {
    if (!previous || !next) return next;
    if (previous.caseId !== next.caseId) return SINGLE_FLIGHT_NO_MERGE;
    return {
      caseId: next.caseId,
      silent: Boolean(previous.silent && next.silent),
      skipCase: Boolean(previous.skipCase && next.skipCase),
    };
  },
});

function refreshCaseData(silent = false, options = {}) {
  const caseId = state.activeCaseId;
  if (!caseId) return Promise.resolve();
  if (!options.eventDirty) {
    const dirtyKeys = Array.isArray(options.dirtyKeys) ? options.dirtyKeys : DATA_DIRTY_KEYS;
    markCaseDataDirty(dirtyKeys, caseId);
  }
  return refreshCoalescer.run({
    caseId,
    silent: Boolean(silent),
    skipCase: Boolean(options.skipCase),
  });
}

function schedulePoll() {
  if (!state.activeCaseId) return;
  if (typeof ensureLiveStream === "function") {
    ensureLiveStream();
    return;
  }
  startPollTimer();
}

function startPollTimer() {
  if (state.pollTimer) return;
  state.pollFallbackActive = true;
  state.pollTimer = setInterval(pollTick, 1200);
}

function stopPollTimer() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
  state.pollFallbackActive = false;
}

async function pollTick() {
  const caseId = state.activeCaseId;
  if (!caseId) {
    stopPollTimer();
    return;
  }
  await refreshCaseData(true, { eventDirty: true });
  if (state.activeCaseId !== caseId) return;
  if (!hasActiveRun()) {
    stopPollTimer();
    await refreshCaseData(false);
    if (state.activeCaseId !== caseId) return;
    await loadCases();
    if (state.activeCaseId !== caseId) return;
    if (state.activeTab === "report") await loadReport(true);
    if (state.activeCaseId !== caseId) return;
    if (state.activeTab === "dossier") {
      if (state.artifactsOpen) renderDossier();
      else resetRenderCache("dossier");
    }
  }
}

function switchTab(tab, options = {}) {
  if (!artifactTabAllowed(tab)) tab = "dossier";
  if (options.reveal !== false) state.artifactsOpen = true;
  state.activeTab = tab;
  const moreMenu = document.getElementById("artifact-more-menu");
  if (moreMenu) moreMenu.classList.add("hidden");
  const moreBtn = document.getElementById("artifact-more-btn");
  if (moreBtn) moreBtn.setAttribute("aria-expanded", "false");
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tab);
  });
  ALL_ARTIFACT_TABS.forEach((name) => {
    const panel = document.getElementById(`tab-${name}`);
    if (panel) panel.classList.toggle("hidden", name !== tab);
  });
  const dirtyTab = Boolean(state.activeCaseId && state.activeCase && hasDirtyForTab(tab));
  if (tab === "dossier") {
    renderDossier();
    if (!dirtyTab && state.activeCaseId && !state.dossier && !state.dossierLoading) loadDossier(true);
  }
  if (tab === "map") renderMap();
  if (tab === "diagram" && typeof renderDiagram === "function") renderDiagram();
  if (tab === "evidence") {
    renderEvidenceList();
    if (typeof renderEvidenceCompare === "function") renderEvidenceCompare();
    if (typeof renderEvidenceDetail === "function") renderEvidenceDetail();
  }
  if (tab === "review") renderReview();
  if (tab === "runs") renderRuns();
  if (tab === "report") {
    if (typeof renderReport === "function") renderReport();
    loadReport(false);
  }
  if (tab === "benchmark") loadBenchmark();
  if (tab === "team") loadTeam();
  syncArtifactTabAria();
  if (tab === "evidence" && state.selectedEvidenceId && !state.selectedEvidenceDetail) {
    selectEvidence(state.selectedEvidenceId, { skipRouteSync: true });
  }
  if (dirtyTab && state.artifactsOpen) {
    void refreshCaseData(true, { eventDirty: true });
  }
  syncRoute();
}

async function applyAppRoute(route = null, options = {}) {
  const parsed = route && typeof route === "object" ? route : parseAppRoute(window.location);
  const seq = ++state._routeSeq;
  state._routeApplying = true;
  try {
    if (parsed.kind === "search") {
      if (typeof openSearchOverlay === "function") {
        openSearchOverlay(parsed.query || "", {
          updateRoute: false,
          focus: options.focus !== false,
        });
      }
      return true;
    }
    if (typeof closeSearchOverlay === "function" && state.searchOpen) {
      closeSearchOverlay({ restoreFocus: false, updateRoute: false });
    }
    if (parsed.kind === "watchlists") {
      if (typeof openWatchlistsView === "function") {
        await openWatchlistsView({
          watchlistId: parsed.watchlistId || null,
          focus: options.focus !== false,
          updateRoute: false,
        });
      }
      return true;
    }
    if (parsed.kind !== "case" || !parsed.caseId) {
      const shouldReset = Boolean(options.resetOnNew || parsed.malformed || state.activeCaseId || state.watchlistsOpen);
      if (shouldReset) {
        if (typeof resetToNewChat === "function") resetToNewChat({ skipRouteSync: true });
        state._routeApplying = false;
        if (parsed.malformed) syncRoute({ replace: true });
        else if (options.replaceNew) syncRoute({ replace: true });
      }
      return true;
    }
    const hasExplicitArtifact = Boolean(parsed.tab || parsed.evidenceId || parsed.runId);
    const ok = await selectCase(parsed.caseId, { skipRouteSync: true, autoReveal: !hasExplicitArtifact });
    if (seq !== state._routeSeq) return false;
    if (!ok) {
      if (options.fallbackOnError) {
        if (typeof resetToNewChat === "function") resetToNewChat({ skipRouteSync: true });
        state._routeApplying = false;
        syncRoute({ replace: true });
      }
      return false;
    }
    if (parsed.tab) {
      state.artifactsOpen = true;
      state.forcedArtifactsTab = parsed.tab;
      switchTab(parsed.tab);
      if (!parsed.evidenceId && !parsed.runId) updateArtifactVisibility();
    }
    if (parsed.evidenceId) {
      state.artifactsOpen = true;
      state.forcedArtifactsTab = "evidence";
      switchTab("evidence");
      updateArtifactVisibility();
      if (typeof selectEvidence === "function") {
        await selectEvidence(parsed.evidenceId, { skipRouteSync: true });
      }
    }
    if (parsed.runId) {
      state.artifactsOpen = true;
      state.forcedArtifactsTab = "runs";
      switchTab("runs");
      updateArtifactVisibility();
      if (typeof inspectRun === "function") {
        await inspectRun(parsed.runId, { skipRouteSync: true, scroll: false });
      }
    }
    return true;
  } catch (error) {
    toast(error.message, true);
    return false;
  } finally {
    if (seq === state._routeSeq) {
      state._routeApplying = false;
      syncRoute({ replace: true });
    }
  }
}

let modalLastFocused = null;
let modalCloseTimer = null;
let modalPreviousAriaHidden = null;

function modalFocusable(modal) {
  if (!modal) return [];
  return [...modal.querySelectorAll(
    "button:not([disabled]), [href], input:not([type='hidden']):not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])"
  )].filter((element) => element.offsetParent !== null);
}

function captureModalFocusToken() {
  const active = document.activeElement;
  const content = document.getElementById("modal-content");
  if (!active || !content || !content.contains(active)) return null;
  if (active.id) {
    return { selector: `#${typeof CSS !== "undefined" && CSS.escape ? CSS.escape(active.id) : active.id}` };
  }
  const attrs = [
    "data-provider-preset",
    "data-provider-edit",
    "data-provider-default",
    "data-provider-delete",
    "data-mcp-edit",
    "data-mcp-test-server",
    "data-mcp-delete",
  ];
  for (const attr of attrs) {
    const value = active.getAttribute(attr);
    if (value !== null) {
      const escaped = typeof CSS !== "undefined" && CSS.escape ? CSS.escape(value) : value.replace(/["\\]/g, "\\$&");
      return { selector: `[${attr}="${escaped}"]` };
    }
  }
  return null;
}

function restoreModalFocusToken(token) {
  const modal = document.getElementById("modal");
  if (!token || !modal) return false;
  const target = modal.querySelector(token.selector);
  if (!target || typeof target.focus !== "function" || target.offsetParent === null) return false;
  target.focus({ preventScroll: true });
  return true;
}

function setModalBackgroundInert(inert) {
  const shell = document.querySelector(".app-shell");
  if (!shell) return;
  if (inert) {
    if (!shell.hasAttribute("inert")) {
      shell.setAttribute("inert", "");
      modalPreviousAriaHidden = shell.getAttribute("aria-hidden");
    }
    shell.setAttribute("aria-hidden", "true");
  } else {
    shell.removeAttribute("inert");
    if (modalPreviousAriaHidden === null) shell.removeAttribute("aria-hidden");
    else shell.setAttribute("aria-hidden", modalPreviousAriaHidden);
    modalPreviousAriaHidden = null;
  }
}

function openModal(title, html, legacyHtml) {
  if (legacyHtml !== undefined) {
    title = html;
    html = legacyHtml;
  }
  state._modalRequestSeq = (Number(state._modalRequestSeq) || 0) + 1;
  const active = document.activeElement;
  const overlay = document.getElementById("modal-overlay");
  const topbarMenu = document.getElementById("topbar-menu");
  let trigger = active && active instanceof HTMLElement && active !== document.body ? active : null;
  if (trigger && topbarMenu && topbarMenu.contains(trigger)) {
    trigger = topbarMenu.querySelector("summary") || trigger;
  }
  if (trigger && overlay && !overlay.contains(trigger) && trigger.offsetParent !== null) {
    modalLastFocused = trigger;
  }
  clearTimeout(modalCloseTimer);
  modalCloseTimer = null;
  overlay.classList.remove("hidden", "is-closing");
  overlay.setAttribute("aria-hidden", "false");
  setModalBackgroundInert(true);
  document.getElementById("modal").classList.remove("modal-wide");
  const e = document.getElementById("modal-eyebrow");
  if (e) e.hidden = true;
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-content").innerHTML = html;
  window.requestAnimationFrame(() => {
    const modal = document.getElementById("modal");
    if (!modal || overlay.classList.contains("hidden")) return;
    if (modal.contains(document.activeElement) && document.activeElement !== modal) return;
    const content = document.getElementById("modal-content");
    const preferred = content ? modalFocusable(content)[0] : null;
    const first = preferred || modalFocusable(modal)[0];
    if (first && typeof first.focus === "function") {
      first.focus({ preventScroll: true });
    } else if (typeof modal.focus === "function") {
      modal.focus({ preventScroll: true });
    }
  });
}

function closeModal() {
  const overlay = document.getElementById("modal-overlay");
  if (!overlay) return;
  if (overlay.classList.contains("is-closing")) return;
  clearTimeout(modalCloseTimer);
  modalCloseTimer = null;
  state.modalMode = null;
  state._modalRequestSeq = (Number(state._modalRequestSeq) || 0) + 1;

  const restoreFocus = () => {
    if (modalLastFocused && modalLastFocused.isConnected && modalLastFocused.offsetParent !== null) {
      modalLastFocused.focus({ preventScroll: true });
    }
    modalLastFocused = null;
  };
  const finish = () => {
    overlay.classList.add("hidden");
    overlay.classList.remove("is-closing");
    overlay.setAttribute("aria-hidden", "true");
    setModalBackgroundInert(false);
    const content = document.getElementById("modal-content");
    if (content) content.innerHTML = "";
    const modal = document.getElementById("modal");
    if (modal) modal.classList.remove("modal-wide");
    restoreFocus();
  };

  if (overlay.classList.contains("hidden") || prefersReducedMotion()) {
    finish();
    return;
  }
  overlay.classList.add("is-closing");
  modalCloseTimer = setTimeout(finish, 170);
}

function openNewCaseModal() {
  if (!requireWrite()) return;
  state.modalMode = "new-case";
  openModal("Create investigation case", `
    <form id="new-case-form" class="form-grid">
      <div class="field">
        <label for="case-title-input">Title</label>
        <input id="case-title-input" required placeholder="Investigation title">
      </div>
      <div class="field">
        <label for="case-question-input">Question</label>
        <input id="case-question-input" required placeholder="What should Scout look into?">
      </div>
      <div class="field-row">
        <div class="field">
          <label for="case-selector-input">Selector</label>
          <input id="case-selector-input" required placeholder="username, @handle, domain or email">
        </div>
        <div class="field">
          <label for="case-scope-input">Scope</label>
          <input id="case-scope-input" required value="Public web and configured MCP sources; local case">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="case-auth-input">Authorization / legal basis</label>
          <input id="case-auth-input" required value="User-provided case request; analyst authorized local investigation">
        </div>
        <div class="field">
          <label for="case-retention-input">Retention TTL days (optional)</label>
          <input id="case-retention-input" type="number" min="0" placeholder="no expiry">
        </div>
      </div>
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

export { renderCaseList, renderHeader, renderCaseContextCard, autoRevealArtifacts, actorRole, isAdmin, isAnalyst, isViewer, canWrite, readOnlyMessage, requireWrite, PRIMARY_ARTIFACT_TABS, SECONDARY_ARTIFACT_TABS, ALL_ARTIFACT_TABS, artifactTabAllowed, visibleSecondaryTabs, dossierHasContent, artifactAvailability, resetArtifactVisibility, syncArtifactTabAria, updateArtifactVisibility, toggleArtifactsPane, renderCaseData, updateCounts, isFallbackProvider, updateProviderIndicators, setRoleDisabled, applyRoleUi, loadConfig, loadCases, selectCase, loadDossier, hasActiveRun, isEditing, resetDataDirty, markCaseDataDirty, markCaseDataDirtyFromEvent, hasDirtyForTab, cancelCaseRefresh, contiguousEventCursor, fetchCaseEventsIncremental, refreshCaseData, schedulePoll, startPollTimer, stopPollTimer, pollTick, switchTab, applyAppRoute, modalLastFocused, modalCloseTimer, modalPreviousAriaHidden, modalFocusable, captureModalFocusToken, restoreModalFocusToken, setModalBackgroundInert, openModal, closeModal, openNewCaseModal };
