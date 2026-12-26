import { api, canWrite, esc, fmtTime, humanizeStatusLabel, readOnlyMessage, requireWrite, state, statusMarkup, syncRoute, toast } from "./core.js";
import { inspectRun } from "./runs.js";
import { closeModal, openModal, selectCase, switchTab, updateArtifactVisibility } from "./shell.js";
import { stopLiveUpdates } from "./stream.js";

let watchlistListRenderSignature = "";
let watchlistDetailRenderSignature = "";

// Local watchlists manager: list, create/edit, run checks, and review history.

const WATCHLIST_STATUS_LABELS = {
  running: "Running",
  awaiting_approval: "Awaiting approval",
  paused: "Paused",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
};

const WATCHLIST_SKIP_REASONS = {
  active_run: "A check is already active for this watchlist.",
};

function watchlistSkipMessage(reason) {
  return WATCHLIST_SKIP_REASONS[String(reason || "")] || "Watchlist check skipped.";
}

function updateWatchlistsNavState(active) {
  const isActive = Boolean(active);
  ["watchlists-nav-btn", "open-watchlists-btn"].forEach((id) => {
    const button = document.getElementById(id);
    if (!button) return;
    button.classList.toggle("is-active", isActive);
    if (isActive) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
}

function updateWatchlistsTopbarTitle() {
  const topbar = document.getElementById("topbar-case-label");
  if (!topbar || !state.watchlistsOpen) return;
  const watchlist = state.watchlistId
    ? state.watchlists.find((item) => String(item.id) === String(state.watchlistId))
    : null;
  const label = watchlist && watchlist.name ? watchlist.name : "Watchlists";
  topbar.textContent = label;
  topbar.title = label;
}

const WATCHLIST_CHANGE_GROUPS = [
  [
    "Evidence",
    [
      ["Added", "added_evidence"],
      ["Changed", "changed_evidence"],
      ["Removed", "removed_evidence"],
    ],
  ],
  [
    "Findings",
    [
      ["Added", "added_findings"],
      ["Changed", "changed_findings"],
      ["Removed", "removed_findings"],
    ],
  ],
  [
    "Entities",
    [
      ["Added", "added_entities"],
      ["Changed", "changed_entities"],
      ["Removed", "removed_entities"],
    ],
  ],
];

function watchlistStatusLabel(status) {
  if (!status) return "Not checked";
  const key = String(status);
  if (WATCHLIST_STATUS_LABELS[key]) return WATCHLIST_STATUS_LABELS[key];
  return humanizeStatusLabel(key) || "Not checked";
}

const WATCHLIST_ALERT_STATUSES = new Set(["failed", "awaiting_approval"]);

function watchlistStatusTag(status, label) {
  const statusText = status ? String(status) : "";
  return statusMarkup(statusText, {
    fallback: label || "Not checked",
    label: label || undefined,
    exception: (key) => WATCHLIST_ALERT_STATUSES.has(key),
    normalClass: statusText ? `status-${statusText}` : "",
    pillClass: `status-${statusText}`,
  });
}

function watchlistStatusPill(watchlist) {
  const status = watchlist && watchlist.last_run_status ? String(watchlist.last_run_status) : "";
  return watchlistStatusTag(status, watchlistStatusLabel(status));
}

function watchlistModeLabel(mode) {
  return mode === "unrestricted" ? "Full access (unrestricted)" : "Ask first (restricted)";
}

function watchlistFormatInterval(seconds) {
  const value = Number(seconds);
  if (!Number.isFinite(value) || value <= 0) return "Manual only";
  if (value % 86400 === 0) return `Every ${value / 86400}d`;
  if (value % 3600 === 0) return `Every ${value / 3600}h`;
  if (value % 60 === 0) return `Every ${value / 60}m`;
  return `Every ${value}s`;
}

function watchlistShortValue(value) {
  if (value === null || value === undefined) return "—";
  let text;
  if (typeof value === "object") {
    try {
      text = JSON.stringify(value);
    } catch (_) {
      text = String(value);
    }
  } else {
    text = String(value);
  }
  return text.length > 110 ? `${text.slice(0, 109)}…` : text;
}

function watchlistPlaybookOptions(selected) {
  const current = String(selected || "auto");
  const options = [`<option value="auto"${current === "auto" ? " selected" : ""}>Automatic (choose from selector)</option>`];
  const seen = new Set(["auto"]);
  const playbooks = Array.isArray(state.config?.playbooks) ? state.config.playbooks : [];
  playbooks.forEach((playbook) => {
    const name = String(playbook && (playbook.name || playbook.id) || "").trim();
    if (!name || seen.has(name)) return;
    seen.add(name);
    const title = String(playbook.title || playbook.description || name);
    options.push(`<option value="${esc(name)}"${current === name ? " selected" : ""}>${esc(title)} (${esc(name)})</option>`);
  });
  if (current !== "auto" && !seen.has(current)) {
    options.push(`<option value="${esc(current)}" selected>${esc(current)}</option>`);
  }
  return options.join("");
}

function watchlistProviderOptions(selected) {
  const current = String(selected || "");
  const options = [`<option value=""${current ? "" : " selected"}>Default provider</option>`];
  const seen = new Set([""]);
  const profiles = Array.isArray(state.providers?.profiles) ? state.providers.profiles : [];
  profiles.forEach((profile) => {
    const id = String(profile && (profile.id || profile.profile_id) || "").trim();
    if (!id || seen.has(id)) return;
    seen.add(id);
    const label = String(profile.label || profile.provider_label || id);
    options.push(`<option value="${esc(id)}"${current === id ? " selected" : ""}>${esc(label)} (${esc(id)})</option>`);
  });
  if (current && !seen.has(current)) {
    options.push(`<option value="${esc(current)}" selected>${esc(current)}</option>`);
  }
  return options.join("");
}

function isWatchlistBusy(watchlistId, action) {
  if (!state.watchlistBusy || typeof state.watchlistBusy !== "object") state.watchlistBusy = {};
  return Boolean(state.watchlistBusy[`${watchlistId}:${action}`]);
}

function setWatchlistBusy(watchlistId, action, busy) {
  if (!state.watchlistBusy || typeof state.watchlistBusy !== "object") state.watchlistBusy = {};
  const key = `${watchlistId}:${action}`;
  if (busy) state.watchlistBusy[key] = true;
  else delete state.watchlistBusy[key];
}

function clearWatchlistPoll() {
  if (state._watchlistPollTimer) clearTimeout(state._watchlistPollTimer);
  state._watchlistPollTimer = null;
}

function setWatchlistNotice(message, isError = false) {
  state.watchlistNotice = String(message || "");
  state.watchlistNoticeError = Boolean(isError);
  updateWatchlistsStatus();
}

function updateWatchlistsStatus() {
  const node = document.getElementById("watchlists-status");
  if (!node) return;
  let text = state.watchlistNotice || "";
  if (!text) {
    if (state.watchlistsLoading) text = "Loading watchlists…";
    else if (state.watchlistsError) text = `Could not load watchlists: ${state.watchlistsError}`;
    else if (state.watchlistDetailLoading) text = "Loading watchlist history…";
    else if (state.watchlists.length) {
      text = `${state.watchlists.length} watchlist${state.watchlists.length === 1 ? "" : "s"} stored locally.`;
    }
  }
  node.textContent = text;
  node.classList.toggle("is-error", Boolean(state.watchlistNoticeError || (!state.watchlistNotice && state.watchlistsError)));
}

function clearWatchlistHistory() {
  state.watchlistChanges = [];
  state.watchlistRuns = [];
  state.watchlistDetailError = "";
  state.watchlistDetailLoading = false;
}

function renderWatchlistList() {
  const container = document.getElementById("watchlist-list");
  const count = document.getElementById("watchlist-count");
  if (count) count.textContent = String(state.watchlists.length);
  updateWatchlistsStatus();
  if (!container) return;
  container.setAttribute("aria-busy", state.watchlistsLoading ? "true" : "false");
  const listSignature = JSON.stringify([
    state.watchlists,
    state.watchlistsLoading,
    state.watchlistsError,
    state.watchlistId,
    state.watchlistBusy,
    Boolean(canWrite()),
  ]);
  if (listSignature === watchlistListRenderSignature && container.firstElementChild) return;
  watchlistListRenderSignature = listSignature;
  const writable = canWrite();
  if (state.watchlistsLoading && !state.watchlists.length) {
    container.innerHTML = `<div class="empty-note" role="status">Loading watchlists…</div>`;
    return;
  }
  if (state.watchlistsError && !state.watchlists.length) {
    container.innerHTML = `
      <div class="empty-note" role="alert">
        Could not load watchlists: ${esc(state.watchlistsError)}
        <br><button type="button" class="btn btn-ghost btn-sm" id="watchlists-retry-btn">Retry</button>
      </div>
    `;
    const retry = document.getElementById("watchlists-retry-btn");
    if (retry) retry.addEventListener("click", () => refreshWatchlistsView());
    return;
  }
  if (!state.watchlists.length) {
    container.innerHTML = `
      <div class="empty-note">
        No watchlists yet.
        ${writable ? `<br><button type="button" class="btn btn-ghost btn-sm" id="empty-new-watchlist-btn">New watchlist</button>` : `<br><span class="muted small">${esc(readOnlyMessage())}</span>`}
      </div>
    `;
    const createBtn = document.getElementById("empty-new-watchlist-btn");
    if (createBtn) createBtn.addEventListener("click", () => openWatchlistForm(null));
    return;
  }
  const errorBanner = state.watchlistsError
    ? `<div class="watchlist-error-banner" role="alert">
        Could not refresh watchlists: ${esc(state.watchlistsError)}
        <button type="button" class="btn btn-ghost btn-sm" id="watchlists-retry-btn">Retry</button>
      </div>`
    : "";
  container.innerHTML = `${errorBanner}${state.watchlists.map((watchlist) => {
    const id = String(watchlist.id || "");
    const active = id === state.watchlistId;
    const enabled = Boolean(watchlist.enabled);
    const toggleBusy = isWatchlistBusy(id, "toggle") || isWatchlistBusy(id, "delete");
    const lastChecked = watchlist.last_checked_at
      ? `checked ${fmtTime(watchlist.last_checked_at)}`
      : "never checked";
    const changes = Number(watchlist.change_count || 0);
    const summary = watchlist.last_change_summary ? `, ${watchlist.last_change_summary}` : "";
    const error = watchlist.last_error ? `<span class="watchlist-card-error">${esc(watchlist.last_error)}</span>` : "";
    return `
      <article class="watchlist-card ${active ? "active" : ""} ${enabled ? "" : "is-disabled"}" role="listitem" data-watchlist-card="${esc(id)}">
        <button type="button" class="watchlist-card-select" data-watchlist-select="${esc(id)}" aria-current="${active ? "true" : "false"}" aria-label="Open watchlist ${esc(watchlist.name || id)}">
          <span class="watchlist-card-top">
            <span class="watchlist-card-name">${esc(watchlist.name || "Untitled watchlist")}</span>
            ${watchlistStatusPill(watchlist)}
          </span>
          <span class="watchlist-card-selector mono">${esc(watchlist.selector || "—")}</span>
          <span class="watchlist-card-question">${esc(watchlist.question || "")}</span>
          <span class="watchlist-card-meta">${esc(lastChecked)}, ${esc(String(changes))} change${changes === 1 ? "" : "s"}, ${esc(watchlistModeLabel(watchlist.mode || "restricted"))}${esc(summary)}</span>
          ${error}
        </button>
        <div class="watchlist-card-foot">
          <label class="watchlist-toggle" title="${writable ? "" : esc(readOnlyMessage())}">
            <input type="checkbox" data-watchlist-toggle="${esc(id)}" ${enabled ? "checked" : ""} ${(toggleBusy || !writable) ? "disabled" : ""} aria-label="${enabled ? "Disable" : "Enable"} watchlist ${esc(watchlist.name || id)}">
            <span>${enabled ? "Enabled" : "Disabled"}</span>
          </label>
          ${watchlist.last_case_id ? `<span class="watchlist-card-case mono">case ${esc(watchlist.last_case_id)}</span>` : ""}
        </div>
      </article>
    `;
  }).join("")}`;
  const retry = document.getElementById("watchlists-retry-btn");
  if (retry) retry.addEventListener("click", () => refreshWatchlistsView());
  container.querySelectorAll("[data-watchlist-select]").forEach((button) => {
    button.addEventListener("click", () => {
      selectWatchlist(button.dataset.watchlistSelect, { updateRoute: true, replaceRoute: false });
    });
  });
  container.querySelectorAll("[data-watchlist-toggle]").forEach((checkbox) => {
    checkbox.addEventListener("change", () => {
      toggleWatchlist(checkbox.dataset.watchlistToggle, checkbox.checked);
    });
  });
}

function watchlistFact(label, value, mono = false) {
  const text = value === null || value === undefined || value === "" ? "—" : String(value);
  return `
    <div class="watchlist-fact">
      <span class="lbl">${esc(label)}</span>
      <span class="val${mono ? " mono" : ""}">${esc(text)}</span>
    </div>
  `;
}

function watchlistChangeValue(key, value) {
  if (String(key || "").toLowerCase() === "status" && value !== null && value !== undefined && value !== "") {
    return humanizeStatusLabel(value);
  }
  return watchlistShortValue(value);
}

function watchlistChangeEntryMarkup(kind, item, mode) {
  const entry = item && typeof item === "object" ? item : {};
  const id = entry.id ? String(entry.id) : "—";
  if (mode === "changed") {
    const before = entry.before && typeof entry.before === "object" ? entry.before : {};
    const after = entry.after && typeof entry.after === "object" ? entry.after : {};
    const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].filter((key) => key !== "id").sort();
    const changes = [];
    keys.forEach((key) => {
      if (JSON.stringify(before[key]) !== JSON.stringify(after[key])) {
        const label = humanizeStatusLabel(key);
        const beforeValue = watchlistChangeValue(key, before[key]);
        const afterValue = watchlistChangeValue(key, after[key]);
        changes.push(`${label} changed from ${beforeValue} to ${afterValue}`);
      }
    });
    return `
      <li class="watchlist-change-entry">
        <span class="watchlist-change-entry-id mono">${esc(id)}</span>
        <span class="watchlist-change-entry-meta">${esc(changes.join(", ") || "updated")}</span>
      </li>
    `;
  }
  const bits = [];
  if (kind === "evidence") {
    if (entry.source_url) bits.push(String(entry.source_url));
    if (entry.content_type) bits.push(String(entry.content_type));
    if (entry.sha256) bits.push(`sha ${String(entry.sha256).slice(0, 12)}…`);
    if (entry.size_bytes !== undefined && entry.size_bytes !== null) bits.push(`${entry.size_bytes} B`);
  } else if (kind === "finding") {
    if (entry.claim) bits.push(String(entry.claim));
    if (entry.status) bits.push(`status ${humanizeStatusLabel(entry.status)}`);
    if (entry.confidence !== undefined && entry.confidence !== null) bits.push(`confidence ${entry.confidence}`);
  } else if (kind === "entity") {
    if (entry.name) bits.push(String(entry.name));
    if (entry.entity_type) bits.push(humanizeStatusLabel(entry.entity_type));
    if (entry.status) bits.push(`status ${humanizeStatusLabel(entry.status)}`);
  }
  return `
    <li class="watchlist-change-entry">
      <span class="watchlist-change-entry-id mono">${esc(id)}</span>
      <span class="watchlist-change-entry-meta">${esc(bits.join(", "))}</span>
    </li>
  `;
}

function watchlistChangeMarkup(change, index, watchlist) {
  const data = change && typeof change === "object" ? change : {};
  const summaryText = data.summary || (data.baseline ? "Baseline snapshot recorded." : (data.changed ? "Changes detected." : "No changes detected."));
  const groups = [];
  WATCHLIST_CHANGE_GROUPS.forEach(([label, entries]) => {
    const subgroups = [];
    entries.forEach(([subLabel, key]) => {
      const kind = key.includes("evidence") ? "evidence" : (key.includes("finding") ? "finding" : "entity");
      const items = Array.isArray(data[key]) ? data[key] : [];
      if (!items.length) return;
      const mode = subLabel.toLowerCase();
      subgroups.push(`
        <div class="watchlist-change-subgroup">
          <div class="watchlist-change-subgroup-title">${esc(subLabel)} (${items.length})</div>
          <ul class="watchlist-change-list">${items.map((item) => watchlistChangeEntryMarkup(kind, item, mode)).join("")}</ul>
        </div>
      `);
    });
    if (subgroups.length) {
      groups.push(`
        <div class="watchlist-change-group">
          <h4>${esc(label)}</h4>
          ${subgroups.join("")}
        </div>
      `);
    }
  });
  const caseId = data.case_id || watchlist?.last_case_id || "";
  const runId = data.run_id || "";
  const actions = [];
  if (caseId) actions.push(`<button type="button" class="btn btn-ghost btn-sm" data-watchlist-open-case="${esc(caseId)}">Open case</button>`);
  if (caseId && runId) actions.push(`<button type="button" class="btn btn-ghost btn-sm" data-watchlist-open-run="${esc(runId)}" data-watchlist-open-run-case="${esc(caseId)}">Inspect run</button>`);
  return `
    <details class="watchlist-change-card" ${index === 0 ? "open" : ""}>
      <summary>
        <span class="watchlist-change-summary-text">${esc(summaryText)}</span>
        <span class="watchlist-change-time mono">${esc(fmtTime(data.created_at))}</span>
      </summary>
      <div class="watchlist-change-body">
        ${groups.length
          ? `<div class="watchlist-change-groups">${groups.join("")}</div>`
          : `<div class="muted small">No delta items recorded for this check.</div>`}
        ${data.fingerprint ? `<div class="mono muted small watchlist-fingerprint">fingerprint ${esc(String(data.fingerprint).slice(0, 16))}…</div>` : ""}
        ${actions.length ? `<div class="watchlist-run-actions">${actions.join("")}</div>` : ""}
      </div>
    </details>
  `;
}

function watchlistRunMarkup(run, watchlist) {
  const data = run && typeof run === "object" ? run : {};
  const status = String(data.status || "unknown");
  const caseId = data.case_id || watchlist?.last_case_id || "";
  const runId = data.run_id || "";
  const summaryObj = data.change_summary && typeof data.change_summary === "object" ? data.change_summary : {};
  const summary = summaryObj.summary || data.summary || (data.baseline ? "Baseline snapshot stored." : (data.changed ? "Changes detected." : "No changes detected."));
  const actions = [];
  if (caseId) actions.push(`<button type="button" class="btn btn-ghost btn-sm" data-watchlist-open-case="${esc(caseId)}">Open case</button>`);
  if (caseId && runId) actions.push(`<button type="button" class="btn btn-ghost btn-sm" data-watchlist-open-run="${esc(runId)}" data-watchlist-open-run-case="${esc(caseId)}">Inspect run</button>`);
  return `
    <article class="watchlist-run-item">
      <div class="watchlist-run-head">
        ${watchlistStatusTag(status, watchlistStatusLabel(status))}
        <span class="mono muted small">${esc(runId || "—")}</span>
      </div>
      <div class="watchlist-run-meta muted small">
        started ${esc(fmtTime(data.started_at || data.created_at))}${data.finished_at ? `, finished ${esc(fmtTime(data.finished_at))}` : ""}${caseId ? `, case ${esc(caseId)}` : ""}
      </div>
      <div class="watchlist-run-summary">${esc(summary)}</div>
      ${data.error ? `<div class="watchlist-run-error fail" role="alert">${esc(data.error)}</div>` : ""}
      ${actions.length ? `<div class="watchlist-run-actions">${actions.join("")}</div>` : ""}
    </article>
  `;
}

function renderWatchlistDetail() {
  const container = document.getElementById("watchlist-detail");
  if (!container) return;
  updateWatchlistsStatus();
  updateWatchlistsTopbarTitle();
  container.setAttribute("aria-busy", state.watchlistDetailLoading ? "true" : "false");
  const id = state.watchlistId;
  const detailSignature = JSON.stringify([
    id,
    state.watchlists,
    state.watchlistsLoading,
    state.watchlistChanges,
    state.watchlistRuns,
    state.watchlistDetailLoading,
    state.watchlistDetailError,
    state.watchlistBusy,
    Boolean(canWrite()),
  ]);
  if (detailSignature === watchlistDetailRenderSignature && container.firstElementChild) return;
  watchlistDetailRenderSignature = detailSignature;
  if (!id) {
    if (state.watchlistDetailError) {
      container.innerHTML = `
        <div class="empty-note" role="alert">
          ${esc(state.watchlistDetailError)}
          <br><button type="button" class="btn btn-ghost btn-sm" id="watchlist-detail-retry-btn">Reload watchlists</button>
        </div>
      `;
      const retry = document.getElementById("watchlist-detail-retry-btn");
      if (retry) retry.addEventListener("click", () => refreshWatchlistsView());
      return;
    }
    const empty = state.watchlistsLoading
      ? "Loading watchlists…"
      : "Select a watchlist.";
    container.innerHTML = `<div class="empty-note" role="status">${esc(empty)}</div>`;
    return;
  }
  const watchlist = state.watchlists.find((item) => String(item.id) === String(id));
  if (!watchlist) {
    container.innerHTML = state.watchlistDetailLoading
      ? `<div class="empty-note" role="status">Loading watchlist…</div>`
      : `<div class="empty-note" role="alert">${esc(state.watchlistDetailError || `Watchlist not found: ${id}`)}</div>`;
    return;
  }
  const lastStatus = String(watchlist.last_run_status || "");
  const activeStatus = ["running", "awaiting_approval", "paused"].includes(lastStatus);
  const writable = canWrite();
  const runBusy = isWatchlistBusy(id, "run");
  const toggleBusy = isWatchlistBusy(id, "toggle");
  const deleteBusy = isWatchlistBusy(id, "delete");
  const editDisabled = runBusy || toggleBusy || deleteBusy;
  const caseId = watchlist.last_case_id || "";
  const runId = watchlist.last_run_id || "";
  const changes = Array.isArray(state.watchlistChanges) ? state.watchlistChanges : [];
  const runs = Array.isArray(state.watchlistRuns) ? state.watchlistRuns : [];
  const historyLoading = state.watchlistDetailLoading;
  const detailError = state.watchlistDetailError;
  const errorBanner = detailError
    ? `<div class="watchlist-error-banner" role="alert">
        ${esc(detailError)}
        <button type="button" class="btn btn-ghost btn-sm" data-watchlist-retry-detail="${esc(id)}">Retry history</button>
      </div>`
    : "";
  const caseActions = [];
  if (caseId) caseActions.push(`<a class="btn btn-ghost btn-sm" href="/cases/${encodeURIComponent(caseId)}" data-watchlist-open-case="${esc(caseId)}">Open case</a>`);
  if (caseId && runId) caseActions.push(`<button type="button" class="btn btn-ghost btn-sm" data-watchlist-open-run="${esc(runId)}" data-watchlist-open-run-case="${esc(caseId)}">Inspect last run</button>`);
  const changesBody = historyLoading && !changes.length
    ? `<div class="empty-note" role="status">Loading change history…</div>`
    : changes.length
      ? changes.map((change, index) => watchlistChangeMarkup(change, index, watchlist)).join("")
      : `<div class="empty-note">No change history yet.</div>`;
  const runsBody = historyLoading && !runs.length
    ? `<div class="empty-note" role="status">Loading check runs…</div>`
    : runs.length
      ? runs.map((run) => watchlistRunMarkup(run, watchlist)).join("")
      : `<div class="empty-note">No checks yet.</div>`;
  container.innerHTML = `
    <div class="watchlist-detail-head">
      <div>
        <h2>${esc(watchlist.name || "Untitled watchlist")}</h2>
        <div class="row wrap gap-sm">
          ${watchlistStatusPill(watchlist)}
          <span class="muted small">${watchlist.enabled ? "Enabled" : "Disabled"}</span>
          <span class="muted small">${esc(watchlistModeLabel(watchlist.mode || "restricted"))}</span>
          <span class="muted small">playbook ${esc(watchlist.playbook || "auto")}</span>
        </div>
      </div>
      <div class="watchlist-detail-actions row wrap gap-sm">
        ${writable ? `
        <button type="button" class="btn btn-ghost btn-sm" data-watchlist-run="${esc(id)}" ${activeStatus || runBusy ? "disabled" : ""}>${runBusy ? "Starting…" : "Run now"}</button>
        <button type="button" class="btn btn-ghost btn-sm" data-watchlist-edit="${esc(id)}" ${editDisabled ? "disabled" : ""}>Edit</button>
        <button type="button" class="btn btn-ghost btn-sm" data-watchlist-toggle-btn="${esc(id)}" ${editDisabled ? "disabled" : ""}>${toggleBusy ? "Saving…" : (watchlist.enabled ? "Disable" : "Enable")}</button>
        <button type="button" class="btn btn-danger btn-sm" data-watchlist-delete="${esc(id)}" ${editDisabled ? "disabled" : ""}>${deleteBusy ? "Deleting…" : "Delete"}</button>
        ` : `<span class="muted small">${esc(readOnlyMessage())}</span>`}
      </div>
    </div>
    <div class="watchlist-question">
      <span class="lbl">Question</span>
      <div>${esc(watchlist.question || "—")}</div>
    </div>
    <div class="watchlist-facts">
      ${watchlistFact("Selector", watchlist.selector || "—", true)}
      ${watchlistFact("Interval", watchlistFormatInterval(watchlist.interval_seconds))}
      ${watchlistFact("Max steps", watchlist.max_steps ?? "—", true)}
      ${watchlistFact("Provider profile", watchlist.provider_profile || "Default")}
      ${watchlistFact("Model", watchlist.model || "Default")}
      ${watchlistFact("Last checked", watchlist.last_checked_at ? fmtTime(watchlist.last_checked_at) : "Never")}
      ${watchlistFact("Changes", String(watchlist.change_count || 0), true)}
      ${watchlistFact("Last change", watchlist.last_change_at ? fmtTime(watchlist.last_change_at) : "—")}
      ${watchlistFact("Scope", watchlist.scope || "Default local scope")}
      ${watchlistFact("Authorization", watchlist.authorization || "Default local authorization")}
      ${watchlistFact("Created", fmtTime(watchlist.created_at))}
      ${watchlistFact("Updated", fmtTime(watchlist.updated_at))}
    </div>
    ${watchlist.last_change_summary ? `<div class="watchlist-summary-line"><span class="lbl">Latest change summary</span><span>${esc(watchlist.last_change_summary)}</span></div>` : ""}
    ${watchlist.last_error ? `<div class="watchlist-error-banner" role="alert">Last check error: ${esc(watchlist.last_error)}</div>` : ""}
    ${errorBanner}
    <div class="watchlist-detail-links row wrap gap-sm">
      ${caseActions.join("")}
    </div>
    <section class="watchlist-section" aria-labelledby="watchlist-changes-title">
      <div class="watchlist-section-head">
        <h3 id="watchlist-changes-title">Change history</h3>
        <span class="count">${changes.length}</span>
      </div>
      <div id="watchlist-changes-list" class="watchlist-history-list">${changesBody}</div>
    </section>
    <section class="watchlist-section" aria-labelledby="watchlist-runs-title">
      <div class="watchlist-section-head">
        <h3 id="watchlist-runs-title">Check runs</h3>
        <span class="count">${runs.length}</span>
      </div>
      <div id="watchlist-runs-list" class="watchlist-history-list">${runsBody}</div>
    </section>
  `;
  container.querySelectorAll("[data-watchlist-run]").forEach((button) => {
    button.addEventListener("click", () => runWatchlistNow(button.dataset.watchlistRun));
  });
  container.querySelectorAll("[data-watchlist-edit]").forEach((button) => {
    button.addEventListener("click", () => openWatchlistForm(watchlist));
  });
  container.querySelectorAll("[data-watchlist-toggle-btn]").forEach((button) => {
    button.addEventListener("click", () => toggleWatchlist(button.dataset.watchlistToggleBtn, !watchlist.enabled));
  });
  container.querySelectorAll("[data-watchlist-delete]").forEach((button) => {
    button.addEventListener("click", () => deleteWatchlist(button.dataset.watchlistDelete));
  });
  container.querySelectorAll("[data-watchlist-open-case]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      openWatchlistCase(link.dataset.watchlistOpenCase);
    });
  });
  container.querySelectorAll("[data-watchlist-open-run]").forEach((button) => {
    button.addEventListener("click", () => {
      openWatchlistCase(button.dataset.watchlistOpenRunCase, { runId: button.dataset.watchlistOpenRun });
    });
  });
  container.querySelectorAll("[data-watchlist-retry-detail]").forEach((button) => {
    button.addEventListener("click", () => loadWatchlistDetail(id, { silent: false }));
  });
}

async function loadWatchlists(options = {}) {
  const seq = Number(state._watchlistListSeq || 0) + 1;
  state._watchlistListSeq = seq;
  state.watchlistsLoading = true;
  state.watchlistsError = "";
  if (!options.silent) {
    renderWatchlistList();
    updateWatchlistsStatus();
  }
  try {
    const items = await api("/api/watchlists");
    if (seq !== state._watchlistListSeq) return null;
    state.watchlists = Array.isArray(items) ? items : [];
    state.watchlistsLoading = false;
    const requested = options.watchlistId !== undefined ? options.watchlistId : null;
    const current = state.watchlistId;
    if (requested) {
      state.watchlistId = state.watchlists.some((item) => String(item.id) === String(requested)) ? requested : null;
    } else if (!options.keepSelection) {
      if (current && state.watchlists.some((item) => String(item.id) === String(current))) {
        state.watchlistId = current;
      } else {
        state.watchlistId = state.watchlists[0]?.id || null;
      }
    }
    renderWatchlistList();
    if (!options.skipDetailRender) renderWatchlistDetail();
    return state.watchlists;
  } catch (error) {
    if (seq !== state._watchlistListSeq) return null;
    const hadItems = state.watchlists.length > 0;
    state.watchlistsLoading = false;
    state.watchlistsError = (error && error.message) || "request failed";
    if (!hadItems && !options.watchlistId) state.watchlistId = null;
    if (!options.silent || !hadItems) state.watchlists = [];
    renderWatchlistList();
    if (!options.skipDetailRender) renderWatchlistDetail();
    return null;
  }
}

async function loadWatchlistDetail(watchlistId, options = {}) {
  if (!watchlistId) return;
  const seq = Number(state.watchlistDetailRequestSeq || 0) + 1;
  state.watchlistDetailRequestSeq = seq;
  const switched = String(state.watchlistId) !== String(watchlistId);
  if (switched) clearWatchlistHistory();
  state.watchlistId = watchlistId;
  state.watchlistDetailLoading = true;
  state.watchlistDetailError = "";
  if (!options.silent) renderWatchlistDetail();
  else updateWatchlistsStatus();
  try {
    const encoded = encodeURIComponent(watchlistId);
    const [changes, runs] = await Promise.all([
      api(`/api/watchlists/${encoded}/changes`),
      api(`/api/watchlists/${encoded}/runs`),
    ]);
    if (seq !== state.watchlistDetailRequestSeq || String(state.watchlistId) !== String(watchlistId)) return;
    state.watchlistChanges = Array.isArray(changes) ? changes : [];
    state.watchlistRuns = Array.isArray(runs) ? runs : [];
    state.watchlistDetailLoading = false;
    state.watchlistDetailError = "";
    renderWatchlistDetail();
  } catch (error) {
    if (seq !== state.watchlistDetailRequestSeq || String(state.watchlistId) !== String(watchlistId)) return;
    state.watchlistDetailLoading = false;
    state.watchlistDetailError = (error && error.message) || "Could not load watchlist history";
    if (!options.silent) toast(state.watchlistDetailError, true);
    renderWatchlistDetail();
  }
}

async function selectWatchlist(watchlistId, options = {}) {
  if (!watchlistId) return;
  clearWatchlistPoll();
  state.watchlistId = watchlistId;
  state.watchlistRouteId = watchlistId;
  state.watchlistDetailError = "";
  state.watchlistDetailLoading = true;
  state.watchlistNotice = "";
  state.watchlistNoticeError = false;
  state.watchlistChanges = [];
  state.watchlistRuns = [];
  renderWatchlistList();
  renderWatchlistDetail();
  if (options.updateRoute !== false) syncRoute({ replace: options.replaceRoute !== false });
  await loadWatchlistDetail(watchlistId, { silent: true });
}

async function refreshWatchlistsView() {
  clearWatchlistPoll();
  state.watchlistNotice = "";
  state.watchlistNoticeError = false;
  const selected = state.watchlistId;
  const list = await loadWatchlists({ silent: false, watchlistId: selected || undefined });
  if (!list) {
    toast(state.watchlistsError || "Could not refresh watchlists", true);
    updateWatchlistsStatus();
    return;
  }
  if (state.watchlistId) await loadWatchlistDetail(state.watchlistId, { silent: true });
  else {
    clearWatchlistHistory();
    renderWatchlistDetail();
  }
  updateWatchlistsStatus();
  toast("Watchlists refreshed");
}

async function openWatchlistsView(options = {}) {
  if (typeof stopLiveUpdates === "function") stopLiveUpdates();
  clearWatchlistPoll();
  state.watchlistsOpen = true;
  state.watchlistRouteId = options.watchlistId ? String(options.watchlistId) : null;
  state.watchlistNotice = "";
  state.watchlistNoticeError = false;
  updateWatchlistsNavState(true);
  const view = document.getElementById("watchlists-view");
  const empty = document.getElementById("empty-state");
  const caseView = document.getElementById("case-view");
  if (view) {
    view.classList.remove("hidden");
    view.setAttribute("aria-busy", "true");
  }
  if (empty) empty.classList.add("hidden");
  if (caseView) caseView.classList.add("hidden");
  updateWatchlistsTopbarTitle();
  if (options.updateRoute !== false) syncRoute();
  const requestedId = options.watchlistId ? String(options.watchlistId) : null;
  const list = await loadWatchlists({
    silent: false,
    watchlistId: requestedId || undefined,
    skipDetailRender: true,
  });
  if (view) view.setAttribute("aria-busy", "false");
  if (!state.watchlistsOpen) return;
  if (!list) {
    updateWatchlistsStatus();
    renderWatchlistDetail();
    return;
  }
  if (requestedId && !state.watchlists.some((item) => String(item.id) === requestedId)) {
    clearWatchlistHistory();
    state.watchlistId = null;
    state.watchlistRouteId = null;
    state.watchlistDetailError = `Watchlist not found: ${requestedId}`;
    renderWatchlistDetail();
    updateWatchlistsStatus();
    if (options.updateRoute === false) syncRoute({ replace: true });
    return;
  }
  if (state.watchlistId) {
    await loadWatchlistDetail(state.watchlistId, { silent: true });
  } else {
    clearWatchlistHistory();
    renderWatchlistDetail();
  }
  renderWatchlistList();
  if (options.focus && state.watchlistsOpen) {
    window.requestAnimationFrame(() => {
      if (!state.watchlistsOpen) return;
      const target = state.watchlistId
        ? document.querySelector(`[data-watchlist-select="${typeof CSS !== "undefined" && CSS.escape ? CSS.escape(String(state.watchlistId)) : String(state.watchlistId)}"]`)
        : document.getElementById("new-watchlist-btn");
      if (target && typeof target.focus === "function") target.focus({ preventScroll: true });
    });
  }
}

function leaveWatchlistsView(options = {}) {
  const wasOpen = state.watchlistsOpen;
  state.watchlistsOpen = false;
  state.watchlistRouteId = null;
  clearWatchlistPoll();
  state._watchlistListSeq = Number(state._watchlistListSeq || 0) + 1;
  state.watchlistDetailRequestSeq = Number(state.watchlistDetailRequestSeq || 0) + 1;
  state.watchlistsLoading = false;
  state.watchlistDetailLoading = false;
  updateWatchlistsNavState(false);
  const view = document.getElementById("watchlists-view");
  if (view) {
    view.classList.add("hidden");
    view.removeAttribute("aria-busy");
  }
  if (!wasOpen && options.skipRouteSync !== false) return;
  if (!options.skipRouteSync) syncRoute();
}

function scheduleWatchlistPoll(watchlistId) {
  clearWatchlistPoll();
  if (!state.watchlistsOpen) return;
  state._watchlistPollTimer = setTimeout(async () => {
    state._watchlistPollTimer = null;
    if (!state.watchlistsOpen) return;
    await loadWatchlists({ silent: true, skipDetailRender: true });
    if (!state.watchlistsOpen) return;
    if (String(state.watchlistId) === String(watchlistId)) {
      await loadWatchlistDetail(watchlistId, { silent: true });
    }
    renderWatchlistList();
    renderWatchlistDetail();
    const current = state.watchlists.find((item) => String(item.id) === String(watchlistId));
    const status = String(current?.last_run_status || "");
    if (status === "running" && state.watchlistsOpen) {
      scheduleWatchlistPoll(watchlistId);
    } else if (state.watchlistsOpen && String(state.watchlistId) === String(watchlistId)) {
      if (status === "completed") setWatchlistNotice("Watchlist check completed.");
      else if (status === "failed") setWatchlistNotice("Watchlist check failed.", true);
      else if (status === "awaiting_approval") setWatchlistNotice("Watchlist check is awaiting approval. Open the associated case to review pending approvals.");
    }
  }, 1400);
}

async function runWatchlistNow(watchlistId) {
  if (!watchlistId || isWatchlistBusy(watchlistId, "run")) return;
  if (!requireWrite()) return;
  if (typeof stopLiveUpdates === "function") stopLiveUpdates();
  clearWatchlistPoll();
  setWatchlistBusy(watchlistId, "run", true);
  state.watchlistNotice = "";
  state.watchlistNoticeError = false;
  renderWatchlistList();
  renderWatchlistDetail();
  try {
    const payload = await api(`/api/watchlists/${encodeURIComponent(watchlistId)}/run`, { method: "POST" });
    const updated = payload && payload.watchlist && typeof payload.watchlist === "object" ? payload.watchlist : null;
    if (updated) {
      const index = state.watchlists.findIndex((item) => String(item.id) === String(updated.id));
      if (index >= 0) state.watchlists[index] = updated;
      else state.watchlists.unshift(updated);
    }
    const skipped = Boolean(payload && payload.skipped);
    const runStatus = String(payload?.watchlist_run?.status || payload?.run?.status || updated?.last_run_status || "");
    let message = "Watchlist check requested.";
    let isError = false;
    if (skipped) {
      message = watchlistSkipMessage(payload.skip_reason);
    } else if (runStatus === "awaiting_approval") {
      message = "Watchlist check is awaiting approval. Open the associated case to review pending approvals.";
    } else if (runStatus === "running") {
      message = "Watchlist check started in background…";
    } else if (runStatus === "paused") {
      message = "Watchlist check paused.";
    } else if (runStatus === "completed") {
      const change = payload && payload.change && typeof payload.change === "object" ? payload.change : null;
      if (change && change.baseline) message = "Baseline check completed.";
      else if (change && change.changed) message = `Check completed: ${change.summary || "changes detected"}.`;
      else message = "Check completed: no changes detected.";
    } else if (runStatus === "failed") {
      message = String(payload?.watchlist_run?.error || payload?.run?.error || "Watchlist check failed.");
      isError = true;
    } else if (runStatus === "cancelled") {
      message = "Watchlist check cancelled.";
    }
    setWatchlistBusy(watchlistId, "run", false);
    state.watchlistNotice = message;
    state.watchlistNoticeError = isError;
    toast(message, isError);
    await loadWatchlists({ silent: true, skipDetailRender: true });
    if (String(state.watchlistId) === String(watchlistId)) {
      await loadWatchlistDetail(watchlistId, { silent: true });
    } else {
      renderWatchlistList();
      renderWatchlistDetail();
    }
    const current = state.watchlists.find((item) => String(item.id) === String(watchlistId));
    if (current ? String(current.last_run_status || "") === "running" : runStatus === "running") {
      scheduleWatchlistPoll(watchlistId);
    }
  } catch (error) {
    setWatchlistBusy(watchlistId, "run", false);
    const message = (error && error.message) || "Watchlist check failed";
    state.watchlistNotice = message;
    state.watchlistNoticeError = true;
    toast(message, true);
    renderWatchlistList();
    renderWatchlistDetail();
  }
}

async function toggleWatchlist(watchlistId, enabled) {
  const watchlist = state.watchlists.find((item) => String(item.id) === String(watchlistId));
  if (!watchlist || isWatchlistBusy(watchlistId, "toggle") || isWatchlistBusy(watchlistId, "delete")) return;
  if (!requireWrite()) return;
  setWatchlistBusy(watchlistId, "toggle", true);
  renderWatchlistList();
  renderWatchlistDetail();
  try {
    const updated = await api(`/api/watchlists/${encodeURIComponent(watchlistId)}`, {
      method: "PATCH",
      body: { enabled: Boolean(enabled) },
    });
    const index = state.watchlists.findIndex((item) => String(item.id) === String(watchlistId));
    if (index >= 0) state.watchlists[index] = updated;
    setWatchlistBusy(watchlistId, "toggle", false);
    toast(updated.enabled ? "Watchlist enabled" : "Watchlist disabled");
    renderWatchlistList();
    renderWatchlistDetail();
  } catch (error) {
    setWatchlistBusy(watchlistId, "toggle", false);
    toast(error.message, true);
    renderWatchlistList();
    renderWatchlistDetail();
  }
}

async function deleteWatchlist(watchlistId) {
  const watchlist = state.watchlists.find((item) => String(item.id) === String(watchlistId));
  if (!watchlist || isWatchlistBusy(watchlistId, "delete")) return;
  if (!requireWrite()) return;
  const label = watchlist.name || watchlist.selector || watchlistId;
  const confirmed = window.confirm(`Delete watchlist "${label}"? Its check runs and change history will be removed from this local machine.`);
  if (!confirmed) return;
  clearWatchlistPoll();
  setWatchlistBusy(watchlistId, "delete", true);
  renderWatchlistList();
  renderWatchlistDetail();
  try {
    await api(`/api/watchlists/${encodeURIComponent(watchlistId)}`, { method: "DELETE" });
    setWatchlistBusy(watchlistId, "delete", false);
    state.watchlists = state.watchlists.filter((item) => String(item.id) !== String(watchlistId));
    if (String(state.watchlistId) === String(watchlistId)) {
      state.watchlistId = state.watchlists[0]?.id || null;
      state.watchlistRouteId = String(state.watchlistRouteId) === String(watchlistId) ? null : state.watchlistRouteId;
      clearWatchlistHistory();
    }
    setWatchlistNotice("Watchlist deleted.");
    toast("Watchlist deleted");
    renderWatchlistList();
    renderWatchlistDetail();
    syncRoute({ replace: true });
    if (state.watchlistId) await loadWatchlistDetail(state.watchlistId, { silent: true });
  } catch (error) {
    setWatchlistBusy(watchlistId, "delete", false);
    toast(error.message, true);
    renderWatchlistList();
    renderWatchlistDetail();
  }
}

async function openWatchlistCase(caseId, options = {}) {
  if (!caseId) return;
  clearWatchlistPoll();
  if (typeof leaveWatchlistsView === "function") leaveWatchlistsView({ skipRouteSync: true });
  const skipRoute = Boolean(options.runId);
  const ok = await selectCase(caseId, { skipRouteSync: skipRoute });
  if (!ok) return;
  if (options.runId) {
    state.artifactsOpen = true;
    state.forcedArtifactsTab = "runs";
    switchTab("runs");
    updateArtifactVisibility();
    if (typeof inspectRun === "function") await inspectRun(options.runId, { scroll: false });
    else syncRoute();
  }
}

function openWatchlistForm(existing = null) {
  if (!requireWrite()) return;
  const editing = Boolean(existing && existing.id);
  const watchlist = existing || {
    name: "",
    selector: "",
    question: "",
    playbook: "auto",
    mode: "restricted",
    interval_seconds: null,
    enabled: true,
    provider_profile: "",
    model: "",
    max_steps: 12,
    scope: "",
    authorization: "",
  };
  const intervalValue = watchlist.interval_seconds !== null && watchlist.interval_seconds !== undefined
    ? String(watchlist.interval_seconds)
    : "";
  const maxStepsValue = watchlist.max_steps !== null && watchlist.max_steps !== undefined
    ? String(watchlist.max_steps)
    : "12";
  openModal(editing ? "Edit watchlist" : "New watchlist", `
    <form id="watchlist-form" class="form-grid watchlist-form">
      <div class="field">
        <label for="watchlist-name">Name / title</label>
        <input id="watchlist-name" required maxlength="200" value="${esc(watchlist.name || "")}" placeholder="Watchlist name">
      </div>
      <div class="field-row">
        <div class="field">
          <label for="watchlist-selector">Selector</label>
          <input id="watchlist-selector" required maxlength="512" value="${esc(watchlist.selector || "")}" placeholder="username, @handle, domain or http(s) URL">
        </div>
        <div class="field">
          <label for="watchlist-playbook">Playbook</label>
          <select id="watchlist-playbook">${watchlistPlaybookOptions(watchlist.playbook || "auto")}</select>
        </div>
      </div>
      <div class="field">
        <label for="watchlist-question">Question</label>
        <textarea id="watchlist-question" required maxlength="4000" rows="2" placeholder="What should Scout check for this selector?">${esc(watchlist.question || "")}</textarea>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="watchlist-mode">Permissions / mode</label>
          <select id="watchlist-mode">
            <option value="restricted"${watchlist.mode === "unrestricted" ? "" : " selected"}>Ask first (restricted)</option>
            <option value="unrestricted"${watchlist.mode === "unrestricted" ? " selected" : ""}>Full access (unrestricted)</option>
          </select>
        </div>
        <div class="field">
          <label for="watchlist-interval-seconds">Interval seconds (optional)</label>
          <input id="watchlist-interval-seconds" type="number" min="1" max="2592000" step="1" value="${esc(intervalValue)}" placeholder="No schedule; run manually">
        </div>
        <div class="field">
          <label for="watchlist-max-steps">Max steps</label>
          <input id="watchlist-max-steps" type="number" min="1" max="100" step="1" value="${esc(maxStepsValue)}">
        </div>
      </div>
      <div class="field">
        <label class="watchlist-check">
          <input id="watchlist-enabled" type="checkbox" ${watchlist.enabled === false ? "" : "checked"}>
          <span>Enabled for scheduled checks when an interval is set</span>
        </label>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="watchlist-provider-profile">Provider profile (optional)</label>
          <select id="watchlist-provider-profile">${watchlistProviderOptions(watchlist.provider_profile || "")}</select>
        </div>
        <div class="field">
          <label for="watchlist-model">Model (optional)</label>
          <input id="watchlist-model" maxlength="200" value="${esc(watchlist.model || "")}" placeholder="Default model">
        </div>
      </div>
      <div class="field">
        <label for="watchlist-scope">Scope (optional)</label>
        <input id="watchlist-scope" maxlength="2000" value="${esc(watchlist.scope || "")}" placeholder="Default local watchlist monitoring scope">
      </div>
      <div class="field">
        <label for="watchlist-authorization">Authorization / legal basis (optional)</label>
        <input id="watchlist-authorization" maxlength="2000" value="${esc(watchlist.authorization || "")}" placeholder="Default local analyst authorization">
      </div>
      <div id="watchlist-form-error" class="form-error hidden" role="alert" tabindex="-1"></div>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="watchlist-cancel-btn">Cancel</button>
        <button type="submit" class="btn btn-primary" id="watchlist-save-btn">${editing ? "Save changes" : "Create watchlist"}</button>
      </div>
    </form>
  `);
  const form = document.getElementById("watchlist-form");
  const errorBox = document.getElementById("watchlist-form-error");
  const cancelBtn = document.getElementById("watchlist-cancel-btn");
  if (cancelBtn) cancelBtn.addEventListener("click", closeModal);
  if (!form) return;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.submitter || document.getElementById("watchlist-save-btn");
    const showError = (message, fieldId = "") => {
      if (errorBox) {
        errorBox.textContent = message;
        errorBox.classList.remove("hidden");
      }
      const field = fieldId ? document.getElementById(fieldId) : null;
      if (field) {
        field.setAttribute("aria-invalid", "true");
        field.focus({ preventScroll: true });
      } else if (errorBox) {
        errorBox.focus({ preventScroll: true });
      }
      toast(message, true);
    };
    form.querySelectorAll("[aria-invalid]").forEach((field) => field.removeAttribute("aria-invalid"));
    if (errorBox) {
      errorBox.textContent = "";
      errorBox.classList.add("hidden");
    }
    const valueOf = (id) => {
      const element = document.getElementById(id);
      return element ? String(element.value || "").trim() : "";
    };
    const name = valueOf("watchlist-name");
    const selector = valueOf("watchlist-selector");
    const question = valueOf("watchlist-question");
    if (!name) {
      showError("Name is required.", "watchlist-name");
      return;
    }
    if (!selector) {
      showError("Selector is required.", "watchlist-selector");
      return;
    }
    if (!question) {
      showError("Question is required.", "watchlist-question");
      return;
    }
    const maxSteps = Number(valueOf("watchlist-max-steps") || "12");
    if (!Number.isInteger(maxSteps) || maxSteps < 1 || maxSteps > 100) {
      showError("Max steps must be a whole number between 1 and 100.", "watchlist-max-steps");
      return;
    }
    const intervalRaw = valueOf("watchlist-interval-seconds");
    let intervalSeconds = null;
    if (intervalRaw !== "") {
      intervalSeconds = Number(intervalRaw);
      if (!Number.isInteger(intervalSeconds) || intervalSeconds < 1 || intervalSeconds > 2592000) {
        showError("Interval must be a whole number between 1 and 2592000 seconds, or left empty.", "watchlist-interval-seconds");
        return;
      }
    }
    const payload = {
      name,
      selector,
      question,
      playbook: valueOf("watchlist-playbook") || "auto",
      mode: valueOf("watchlist-mode") === "unrestricted" ? "unrestricted" : "restricted",
      max_steps: maxSteps,
      interval_seconds: intervalSeconds,
      enabled: Boolean(document.getElementById("watchlist-enabled")?.checked),
      provider_profile: valueOf("watchlist-provider-profile") || null,
      model: valueOf("watchlist-model") || null,
      scope: valueOf("watchlist-scope") || null,
      authorization: valueOf("watchlist-authorization") || null,
    };
    if (submit) submit.disabled = true;
    try {
      const saved = await api(
        editing ? `/api/watchlists/${encodeURIComponent(existing.id)}` : "/api/watchlists",
        { method: editing ? "PATCH" : "POST", body: payload }
      );
      closeModal();
      const message = editing ? "Watchlist updated" : "Watchlist created";
      state.watchlistNotice = message;
      state.watchlistNoticeError = false;
      toast(message);
      if (!state.watchlistsOpen) {
        await openWatchlistsView({ watchlistId: saved && saved.id ? saved.id : null, updateRoute: true });
      } else {
        await loadWatchlists({ watchlistId: saved && saved.id ? saved.id : state.watchlistId, silent: true, skipDetailRender: true });
        if (state.watchlistId) {
          state.watchlistRouteId = editing ? state.watchlistRouteId : state.watchlistId;
          renderWatchlistList();
          await loadWatchlistDetail(state.watchlistId, { silent: true });
        } else {
          renderWatchlistList();
          renderWatchlistDetail();
        }
        if (state.watchlistRouteId) syncRoute({ replace: true });
      }
    } catch (error) {
      const message = (error && error.message) || "Could not save watchlist";
      showError(message);
      if (submit) submit.disabled = false;
    }
  });
  form.addEventListener("input", (event) => {
    const target = event.target;
    if (target && typeof target.removeAttribute === "function") target.removeAttribute("aria-invalid");
  });
}

function initWatchlists() {
  const openers = [
    document.getElementById("watchlists-nav-btn"),
    document.getElementById("open-watchlists-btn"),
  ].filter(Boolean);
  openers.forEach((button) => {
    button.addEventListener("click", () => {
      openWatchlistsView({ updateRoute: true, focus: true }).catch((error) => {
        toast(error.message, true);
      });
    });
  });
  const newBtn = document.getElementById("new-watchlist-btn");
  if (newBtn) newBtn.addEventListener("click", () => openWatchlistForm(null));
  const refreshBtn = document.getElementById("refresh-watchlists-btn");
  if (refreshBtn) refreshBtn.addEventListener("click", () => {
    refreshWatchlistsView().catch((error) => toast(error.message, true));
  });
}

export { WATCHLIST_STATUS_LABELS, WATCHLIST_SKIP_REASONS, watchlistSkipMessage, watchlistChangeValue, updateWatchlistsNavState, updateWatchlistsTopbarTitle, WATCHLIST_CHANGE_GROUPS, watchlistStatusLabel, watchlistStatusPill, watchlistModeLabel, watchlistFormatInterval, watchlistShortValue, watchlistPlaybookOptions, watchlistProviderOptions, isWatchlistBusy, setWatchlistBusy, clearWatchlistPoll, setWatchlistNotice, updateWatchlistsStatus, clearWatchlistHistory, renderWatchlistList, watchlistFact, watchlistChangeEntryMarkup, watchlistChangeMarkup, watchlistRunMarkup, renderWatchlistDetail, loadWatchlists, loadWatchlistDetail, selectWatchlist, refreshWatchlistsView, openWatchlistsView, leaveWatchlistsView, scheduleWatchlistPoll, runWatchlistNow, toggleWatchlist, deleteWatchlist, openWatchlistCase, openWatchlistForm, initWatchlists };
