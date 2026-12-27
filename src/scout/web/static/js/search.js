import { api, esc, routeEncodeSegment, state, syncRoute, toast } from "./core.js";
import { openDiagramNode } from "./diagram.js";
import { selectEvidence } from "./evidence.js";
import { nodeTitle } from "./map.js";
import { inspectRun } from "./runs.js";
import { ALL_ARTIFACT_TABS, selectCase, setModalBackgroundInert, switchTab, updateArtifactVisibility } from "./shell.js";

const SEARCH_KIND_ORDER = ["case", "node", "edge", "evidence", "event", "report"];
const SEARCH_KIND_LABELS = {
  case: "Cases",
  node: "Map nodes",
  edge: "Map edges",
  evidence: "Evidence",
  event: "Events",
  report: "Reports",
};

let searchDebounceTimer = null;

function highlightSearchText(value, query) {
  const text = String(value ?? "");
  const needle = String(query ?? "").trim();
  if (!needle) return esc(text);
  const lower = text.toLowerCase();
  const lowerNeedle = needle.toLowerCase();
  let out = "";
  let cursor = 0;
  let index = lower.indexOf(lowerNeedle);
  while (index !== -1) {
    out += esc(text.slice(cursor, index));
    out += `<mark class="search-highlight">${esc(text.slice(index, index + needle.length))}</mark>`;
    cursor = index + needle.length;
    index = lower.indexOf(lowerNeedle, cursor);
  }
  return out + esc(text.slice(cursor));
}

function searchResultFocusables() {
  return [...document.querySelectorAll("#global-search-results .search-result")];
}

function focusSearchResult(index) {
  const buttons = searchResultFocusables();
  if (!buttons.length) return false;
  const target = buttons[Math.max(0, Math.min(index, buttons.length - 1))];
  target.focus({ preventScroll: true });
  if (typeof target.scrollIntoView === "function") {
    target.scrollIntoView({ block: "nearest" });
  }
  return true;
}

function clearSearchQuery() {
  state.searchQuery = "";
  state.searchResults = null;
  state.searchError = "";
  state.searchFallback = false;
  state.searchLoading = false;
  state.searchRequestSeq += 1;
  clearTimeout(searchDebounceTimer);
  searchDebounceTimer = null;
  const input = document.getElementById("global-search-input");
  if (input) {
    input.value = "";
    input.focus({ preventScroll: true });
  }
  renderSearchResults();
  if (state.searchOpen) syncRoute({ replace: true });
}

function searchActiveCaseId() {
  if (state.searchScope === "current" && state.activeCaseId) return state.activeCaseId;
  return null;
}

function updateSearchScopeSelect() {
  const select = document.getElementById("global-search-scope");
  if (!select) return;
  const currentOption = select.querySelector('option[value="current"]');
  if (currentOption) {
    currentOption.disabled = !state.activeCaseId;
    currentOption.textContent = state.activeCaseId ? "Current case" : "Current case (no open case)";
  }
  if (!state.activeCaseId && state.searchScope === "current") state.searchScope = "";
  select.value = state.searchScope || "";
}

function openSearchOverlay(initialQuery = "", options = {}) {
  const wasOpen = state.searchOpen;
  if (!wasOpen) {
    const active = document.activeElement && document.activeElement !== document.body
      ? document.activeElement
      : null;
    const topbarMenu = document.getElementById("topbar-menu");
    state.searchLastFocus = active && topbarMenu && topbarMenu.contains(active)
      ? (topbarMenu.querySelector("summary") || active)
      : active;
  }
  state.searchOpen = true;
  const query = typeof initialQuery === "string" ? initialQuery.slice(0, 200) : "";
  state.searchQuery = query;
  if (!wasOpen || options.resetResults) {
    state.searchResults = null;
    state.searchError = "";
    state.searchFallback = false;
    state.searchLoading = false;
  }
  updateSearchScopeSelect();
  const overlay = document.getElementById("search-overlay");
  if (overlay) {
    overlay.classList.remove("hidden");
    overlay.setAttribute("aria-hidden", "false");
  }
  const topbarMenu = document.getElementById("topbar-menu");
  if (topbarMenu && topbarMenu.open) topbarMenu.open = false;
  if (typeof setModalBackgroundInert === "function") setModalBackgroundInert(true);
  const input = document.getElementById("global-search-input");
  if (input) input.value = query;
  if (options.updateRoute !== false) syncRoute();
  if (query.trim()) {
    runGlobalSearch(query);
  } else {
    state.searchLoading = false;
    state.searchError = "";
    state.searchFallback = false;
    state.searchResults = null;
    renderSearchResults();
  }
  if (options.focus !== false && input) {
    window.requestAnimationFrame(() => {
      if (!state.searchOpen) return;
      input.focus({ preventScroll: true });
      if (query && options.select !== false) input.select();
    });
  }
}

function closeSearchOverlay(options = {}) {
  const overlay = document.getElementById("search-overlay");
  if (!state.searchOpen && (!overlay || overlay.classList.contains("hidden"))) return;
  state.searchOpen = false;
  state.searchLoading = false;
  state.searchRequestSeq += 1;
  clearTimeout(searchDebounceTimer);
  searchDebounceTimer = null;
  if (overlay) {
    overlay.classList.add("hidden");
    overlay.setAttribute("aria-hidden", "true");
  }
  if (typeof setModalBackgroundInert === "function") setModalBackgroundInert(false);
  if (options.updateRoute !== false) {
    syncRoute({ replace: options.replaceRoute !== false });
  }
  if (options.restoreFocus !== false) {
    const target = state.searchLastFocus;
    state.searchLastFocus = null;
    const fallback = document.getElementById("global-search-btn");
    if (target && target.isConnected && target.offsetParent !== null && typeof target.focus === "function") {
      target.focus({ preventScroll: true });
    } else if (fallback && typeof fallback.focus === "function") {
      fallback.focus({ preventScroll: true });
    }
  } else if (options.clearFocus !== false) {
    state.searchLastFocus = null;
  }
}

function localSearchFallback(query, caseId) {
  const needle = String(query || "").trim().toLowerCase();
  if (!needle) return [];
  const results = [];
  const matches = (value) => String(value ?? "").toLowerCase().includes(needle);
  const add = (item) => {
    if (results.length < 50) results.push(item);
  };
  state.cases.forEach((caseItem) => {
    if (caseId && caseItem.id !== caseId) return;
    const haystack = `${caseItem.title || ""} ${caseItem.selector || ""} ${caseItem.question || ""}`;
    if (!matches(haystack)) return;
    add({
      kind: "case",
      id: caseItem.id,
      case_id: caseItem.id,
      title: caseItem.title || "Untitled case",
      snippet: caseItem.question || caseItem.selector || "",
    });
  });
  const activeId = state.activeCaseId;
  if (activeId && (!caseId || caseId === activeId)) {
    const map = state.map || { nodes: [], edges: [] };
    (map.nodes || []).forEach((node) => {
      if (results.length >= 50) return;
      const label = typeof nodeTitle === "function" ? nodeTitle(node) : (node.name || node.claim || node.question || node.id);
      const haystack = `${label || ""} ${node.id || ""} ${node.kind || ""} ${JSON.stringify(node)}`;
      if (!matches(haystack)) return;
      add({
        kind: "node",
        id: node.id,
        case_id: activeId,
        title: label || `${node.kind || "node"} ${node.id}`,
        snippet: `${node.kind || "node"}, ${node.id}`,
        ref: node.kind || "node",
      });
    });
    (map.edges || []).forEach((edge) => {
      const haystack = `${edge.id || ""} ${edge.kind || ""} ${edge.source_id || ""} ${edge.target_id || ""}`;
      if (!matches(haystack)) return;
      add({
        kind: "edge",
        id: edge.id,
        case_id: activeId,
        title: `${edge.kind || "related_to"}: ${edge.source_id || ""} to ${edge.target_id || ""}`,
        snippet: edge.id || "",
        ref: edge.kind || "related_to",
      });
    });
    (state.evidence || []).forEach((item) => {
      const haystack = `${item.id || ""} ${item.source_url || ""} ${item.sha256 || ""}`;
      if (!matches(haystack)) return;
      add({
        kind: "evidence",
        id: item.id,
        case_id: activeId,
        title: item.source_url || item.id,
        snippet: `${item.id}, ${String(item.sha256 || "").slice(0, 24)}`,
        ref: item.source_url || "",
      });
    });
  }
  return results;
}

async function runGlobalSearch(rawQuery) {
  const query = String(rawQuery ?? state.searchQuery ?? "").trim().slice(0, 200);
  if (!query) {
    state.searchRequestSeq += 1;
    state.searchLoading = false;
    state.searchError = "";
    state.searchFallback = false;
    state.searchResults = null;
    renderSearchResults();
    return;
  }
  const requestSeq = ++state.searchRequestSeq;
  const caseId = searchActiveCaseId();
  state.searchLoading = true;
  state.searchError = "";
  state.searchFallback = false;
  renderSearchResults();
  const params = new URLSearchParams();
  params.set("q", query);
  params.set("limit", "50");
  if (caseId) params.set("case_id", caseId);
  try {
    const payload = await api(`/api/search?${params.toString()}`);
    if (requestSeq !== state.searchRequestSeq) return;
    const results = (Array.isArray(payload && payload.results) ? payload.results : [])
      .filter((item) => item && typeof item === "object");
    state.searchLoading = false;
    state.searchResults = {
      query: payload && payload.query ? String(payload.query) : query,
      case_id: payload && payload.case_id !== undefined ? payload.case_id : caseId,
      total: Number(payload && payload.total !== undefined ? payload.total : results.length) || results.length,
      results,
    };
    renderSearchResults();
  } catch (error) {
    if (requestSeq !== state.searchRequestSeq) return;
    state.searchLoading = false;
    if (error && [404, 405, 501].includes(error.status)) {
      const fallback = localSearchFallback(query, caseId);
      state.searchFallback = true;
      state.searchError = "";
      state.searchResults = {
        query,
        case_id: caseId,
        total: fallback.length,
        results: fallback,
      };
    } else {
      state.searchError = (error && error.message) || "Search failed";
      state.searchResults = null;
    }
    renderSearchResults();
  }
}

function searchResultGroups(results) {
  const groups = new Map();
  (Array.isArray(results) ? results : [])
    .filter((item) => item && typeof item === "object")
    .forEach((result, index) => {
    const kind = String(result && result.kind || "other");
    if (!groups.has(kind)) groups.set(kind, []);
    groups.get(kind).push({ result, index });
  });
  const order = [
    ...SEARCH_KIND_ORDER.filter((kind) => groups.has(kind)),
    ...[...groups.keys()].filter((kind) => !SEARCH_KIND_ORDER.includes(kind)).sort(),
  ];
  return order.map((kind) => ({ kind, items: groups.get(kind) }));
}

function renderSearchResults() {
  const status = document.getElementById("global-search-status");
  const container = document.getElementById("global-search-results");
  if (!status || !container) return;
  const query = String(state.searchQuery || "").trim();
  container.setAttribute("aria-busy", state.searchLoading ? "true" : "false");
  status.classList.remove("is-error");
  if (state.searchLoading) {
    status.textContent = query ? `Searching for "${query}"…` : "Searching…";
    if (!state.searchResults) {
      container.innerHTML = `<div class="empty-note search-empty" role="status">Searching local cases…</div>`;
      return;
    }
  }
  if (state.searchError) {
    status.classList.add("is-error");
    status.textContent = `Search failed: ${state.searchError}`;
    container.innerHTML = `
      <div class="empty-note search-empty" role="alert">
        ${esc(state.searchError)}
        <br><button type="button" class="btn btn-ghost btn-sm" id="search-retry-btn">Retry search</button>
      </div>
    `;
    const retry = document.getElementById("search-retry-btn");
    if (retry) retry.addEventListener("click", () => runGlobalSearch(state.searchQuery));
    return;
  }
  if (!query) {
    status.textContent = "";
    container.innerHTML = "";
    return;
  }
  if (!state.searchResults) {
    status.textContent = `Searching for "${query}"…`;
    container.innerHTML = `<div class="empty-note search-empty" role="status">Waiting for results…</div>`;
    return;
  }
  const results = (Array.isArray(state.searchResults.results) ? state.searchResults.results : [])
    .filter((item) => item && typeof item === "object");
  const total = Number(state.searchResults.total || results.length) || 0;
  const fallbackNote = state.searchFallback ? ", showing saved results" : "";
  status.textContent = total
    ? `${total} result${total === 1 ? "" : "s"} for "${query}"${fallbackNote}`
    : `No results for "${query}"${fallbackNote}`;
  if (!results.length) {
    container.innerHTML = `
      <div class="empty-note search-empty" role="status">
        <button type="button" class="btn btn-ghost btn-sm" id="search-clear-query-btn">Clear search</button>
      </div>
    `;
    const clearBtn = document.getElementById("search-clear-query-btn");
    if (clearBtn) clearBtn.addEventListener("click", clearSearchQuery);
    return;
  }
  const groups = searchResultGroups(results);
  container.innerHTML = groups.map(({ kind, items }) => `
    <section class="search-group" aria-label="${esc(SEARCH_KIND_LABELS[kind] || kind)} results">
      <div class="search-group-head">
        <span class="search-group-title">${esc(SEARCH_KIND_LABELS[kind] || kind)}</span>
        <span class="count">${items.length}</span>
      </div>
      ${items.map(({ result, index }) => {
        const title = result.title || result.id || "(untitled)";
        const snippet = result.snippet || "";
        const metaBits = [];
        if (result.case_id) metaBits.push(result.case_id);
        if (result.seq !== undefined && result.seq !== null) metaBits.push(`#${result.seq}`);
        if (result.ref && typeof result.ref === "string" && !["case"].includes(result.kind)) metaBits.push(result.ref);
        return `
          <button type="button" class="search-result" data-search-result-index="${index}">
            <span class="search-result-top">
              <span class="search-result-title">${highlightSearchText(title, query)}</span>
              <span class="search-result-meta">${esc(metaBits.join(", "))}</span>
            </span>
            ${snippet ? `<span class="search-result-snippet">${highlightSearchText(snippet, query)}</span>` : ""}
          </button>
        `;
      }).join("")}
    </section>
  `).join("");
  container.querySelectorAll("[data-search-result-index]").forEach((button) => {
    button.addEventListener("click", () => {
      const index = Number(button.dataset.searchResultIndex);
      const result = results[index];
      if (result) navigateToSearchResult(result);
    });
  });
}

function searchNavigationFocusTarget(tab = null) {
  if (tab) {
    const panel = document.getElementById(`tab-${tab}`);
    if (panel && !panel.classList.contains("hidden")) return panel;
  } else {
    const composer = document.getElementById("chat-message-input");
    if (composer && !composer.disabled) return composer;
  }
  return document.getElementById("main-content");
}

async function navigateToSearchResult(result) {
  if (!result) return;
  const kind = String(result.kind || "");
  const rawRef = result.ref;
  const ref = rawRef && typeof rawRef === "object" ? rawRef : null;
  const refText = typeof rawRef === "string" ? rawRef : "";
  const targetCaseId = result.case_id || (kind === "case" ? result.id : state.activeCaseId);
  if (!targetCaseId || !routeEncodeSegment(targetCaseId)) {
    toast("This result has no navigable case", true);
    return;
  }
  let tab = null;
  let evidenceId = null;
  let runId = null;
  if (ref) {
    tab = ref.tab || null;
    evidenceId = ref.evidence_id || null;
    runId = ref.run_id || null;
  }
  if (kind === "evidence") {
    tab = "evidence";
    evidenceId = result.id;
  } else if (kind === "report") {
    tab = "report";
  } else if (kind === "node") {
    if (refText === "finding") tab = "review";
    else if (refText === "entity") tab = "diagram";
    else if (refText === "evidence") tab = "evidence";
    else if (refText === "report") tab = "report";
    else tab = "map";
  } else if (kind === "edge") {
    tab = "map";
  } else if (kind === "event") {
    tab = /report/i.test(`${refText} ${result.title || ""}`) ? "report" : "runs";
  }
  if (tab && typeof ALL_ARTIFACT_TABS !== "undefined" && !ALL_ARTIFACT_TABS.includes(tab)) tab = null;
  closeSearchOverlay({ restoreFocus: false, updateRoute: false, clearFocus: true });
  state._routeApplying = true;
  try {
    if (targetCaseId !== state.activeCaseId || !state.activeCase || state.watchlistsOpen) {
      const ok = await selectCase(targetCaseId, { skipRouteSync: true });
      if (!ok) return;
    }
    if (kind === "event" && !runId) {
      const match = (state.chatEvents || []).find((event) => (
        event && (event.id === result.id || (result.seq !== undefined && Number(event.seq) === Number(result.seq)))
      ));
      if (match && match.run_id) {
        runId = String(match.run_id);
        tab = "runs";
      }
    }
    if (kind === "node" && refText === "evidence" && !evidenceId) {
      const node = (state.map && Array.isArray(state.map.nodes) ? state.map.nodes : [])
        .find((item) => String(item.id) === String(result.id));
      if (node && node.evidence_id) evidenceId = String(node.evidence_id);
    }
    if (tab) {
      state.artifactsOpen = true;
      state.forcedArtifactsTab = tab;
      switchTab(tab);
      updateArtifactVisibility();
    } else if (kind === "case") {
      state.artifactsOpen = false;
      updateArtifactVisibility();
    }
    if (kind === "node" && refText === "entity") {
      const node = (state.map && Array.isArray(state.map.nodes) ? state.map.nodes : [])
        .find((item) => String(item.id) === String(result.id));
      if (node && typeof openDiagramNode === "function") openDiagramNode(node.id);
    }
    if (evidenceId) await selectEvidence(evidenceId, { skipRouteSync: true });
    if (runId) await inspectRun(runId, { skipRouteSync: true, scroll: false });
  } catch (error) {
    toast(error.message, true);
  } finally {
    state._routeApplying = false;
    syncRoute();
    const focusTarget = searchNavigationFocusTarget(tab);
    if (focusTarget && typeof focusTarget.focus === "function") {
      focusTarget.focus({ preventScroll: true });
    }
  }
}

function initGlobalSearch() {
  const openers = [
    document.getElementById("global-search-btn"),
    document.getElementById("global-search-top-btn"),
    document.getElementById("global-search-menu-btn"),
  ].filter(Boolean);
  openers.forEach((button) => {
    button.addEventListener("click", () => openSearchOverlay("", { updateRoute: true }));
  });
  const closeBtn = document.getElementById("search-close-btn");
  if (closeBtn) closeBtn.addEventListener("click", () => closeSearchOverlay());
  const overlay = document.getElementById("search-overlay");
  if (overlay) {
    overlay.addEventListener("click", (event) => {
      if (event.target === overlay) closeSearchOverlay();
    });
    overlay.addEventListener("keydown", (event) => {
      if (event.key !== "Tab") return;
      const focusables = [...overlay.querySelectorAll(
        "button:not([disabled]), [href], input:not([type='hidden']):not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])"
      )].filter((element) => element.offsetParent !== null);
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && (document.activeElement === first || !overlay.contains(document.activeElement))) {
        event.preventDefault();
        last.focus({ preventScroll: true });
      } else if (!event.shiftKey && (document.activeElement === last || !overlay.contains(document.activeElement))) {
        event.preventDefault();
        first.focus({ preventScroll: true });
      }
    });
  }
  const input = document.getElementById("global-search-input");
  if (input) {
    input.addEventListener("input", () => {
      state.searchQuery = (input.value || "").slice(0, 200);
      if (state.searchOpen) syncRoute({ replace: true });
      clearTimeout(searchDebounceTimer);
      const value = state.searchQuery.trim();
      if (!value) {
        runGlobalSearch("");
        return;
      }
      searchDebounceTimer = setTimeout(() => runGlobalSearch(value), 180);
    });
    input.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        closeSearchOverlay();
      } else if (event.key === "Enter") {
        event.preventDefault();
        clearTimeout(searchDebounceTimer);
        runGlobalSearch(input.value || "");
      } else if (event.key === "ArrowDown") {
        if (focusSearchResult(0)) event.preventDefault();
      }
    });
  }
  const results = document.getElementById("global-search-results");
  if (results) {
    results.addEventListener("keydown", (event) => {
      const current = event.target.closest(".search-result");
      if (!current) return;
      const buttons = searchResultFocusables();
      const index = buttons.indexOf(current);
      if (index < 0) return;
      if (event.key === "ArrowDown") {
        event.preventDefault();
        focusSearchResult(index + 1);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        if (index <= 0) input?.focus({ preventScroll: true });
        else focusSearchResult(index - 1);
      } else if (event.key === "Home") {
        event.preventDefault();
        focusSearchResult(0);
      } else if (event.key === "End") {
        event.preventDefault();
        focusSearchResult(buttons.length - 1);
      }
    });
  }
  const scope = document.getElementById("global-search-scope");
  if (scope) {
    scope.addEventListener("change", () => {
      state.searchScope = scope.value === "current" ? "current" : "";
      if (state.searchQuery.trim()) runGlobalSearch(state.searchQuery);
    });
  }
}

export { SEARCH_KIND_ORDER, SEARCH_KIND_LABELS, searchDebounceTimer, highlightSearchText, searchResultFocusables, focusSearchResult, clearSearchQuery, searchActiveCaseId, updateSearchScopeSelect, openSearchOverlay, closeSearchOverlay, localSearchFallback, runGlobalSearch, searchResultGroups, renderSearchResults, searchNavigationFocusTarget, navigateToSearchResult, initGlobalSearch };
