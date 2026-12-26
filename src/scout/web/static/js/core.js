const TOKEN_META = typeof document !== "undefined"
  ? /** @type {HTMLMetaElement | null} */ (document.querySelector('meta[name="scout-token"]'))
  : null;
const TOKEN = TOKEN_META?.content || "";

const state = {
  config: null,
  cases: [],
  caseSearch: "",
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
  benchmarkSuite: "hermetic",
  identityCandidates: [],
  dossier: null,
  diagram: null,
  dossierLoading: false,
  dossierError: "",
  identityError: "",
  diagramError: "",
  benchmarkError: "",
  benchmarkErrorKind: "",
  teamError: "",
  actorError: "",
  mcpConfig: null,
  mcpEditingId: null,
  providers: null,
  providersDefault: "default",
  providersActive: null,
  providersEditingId: null,
  providersTestResult: null,
  providersError: null,
  providersPresetKey: "openai",
  selectedModelSelection: null,
  providerModels: {},
  activeTab: "dossier",
  artifactsOpen: false,
  forcedArtifactsTab: null,
  mapView: "board",
  team: null,
  actor: null,
  newMemberToken: null,
  pollTimer: null,
  modalMode: null,
  chatEvents: [],
  localMessages: {},
  queuedMessages: {},
  messageDeliveryMode: "steer",
  chatSignature: "",
  mapTimelineFilters: { query: "", type: "all", from: "", to: "" },
  evidenceCompareIds: [],
  evidenceCompareData: {},
  evidenceCompareOpen: false,
  evidenceCompareLoading: false,
  evidenceCompareError: "",
  reviewSelectedApprovals: [],
  reviewSelectedFindings: [],
  reviewSelectionCaseId: null,
  bulkReviewRunning: false,
  branchDiff: null,
  branchConflictPolicy: "prefer_branch",
  searchOpen: false,
  searchQuery: "",
  searchScope: "",
  searchResults: null,
  searchLoading: false,
  searchError: "",
  searchFallback: false,
  searchRequestSeq: 0,
  searchLastFocus: null,
  streamAbort: null,
  streamGeneration: 0,
  streamActive: false,
  streamConnecting: false,
  streamUnsupported: false,
  streamAfterSeq: 0,
  streamCaseId: null,
  streamRefreshTimer: null,
  streamReconnectTimer: null,
  pollFallbackActive: false,
  watchlistsOpen: false,
  watchlists: [],
  watchlistsLoading: false,
  watchlistsError: "",
  watchlistId: null,
  watchlistRouteId: null,
  watchlistDetailLoading: false,
  watchlistDetailError: "",
  watchlistChanges: [],
  watchlistRuns: [],
  watchlistDetailRequestSeq: 0,
  watchlistNotice: "",
  watchlistNoticeError: false,
  watchlistBusy: {},
  _watchlistPollTimer: null,
  _routeApplying: false,
  _routeSeq: 0,
  /** @type {Record<string, string>} */
  _renderSignatures: {},
  _dataDirty: null,
  _refreshEpoch: 0,
  _refreshAbort: null,
  _eventsSyncCaseId: null,
  _eventsAfterSeq: 0,
  _dossierRequestSeq: 0,
  _reportRequestSeq: 0,
  _reportGenerateRequestSeq: 0,
  _modalRequestSeq: 0,
  _replayRequestSeq: 0,
};

/**
 * Resolve the authenticated actor role from shared state.
 * @returns {string}
 */
function actorRole() {
  const actor = state.actor && typeof state.actor === "object" ? state.actor : null;
  return String(actor && actor.role ? actor.role : "").trim().toLowerCase();
}

/**
 * Whether the current actor has admin permissions.
 * @returns {boolean}
 */
function isAdmin() {
  return actorRole() === "admin";
}

/**
 * Whether the current actor has analyst-level mutation permissions.
 * @returns {boolean}
 */
function isAnalyst() {
  const role = actorRole();
  return role === "analyst" || role === "admin";
}

/**
 * Whether the current actor is a read-only viewer.
 * @returns {boolean}
 */
function isViewer() {
  return actorRole() === "viewer";
}

/**
 * Whether the current actor can perform mutation actions.
 * @returns {boolean}
 */
function canWrite() {
  return isAnalyst();
}

/**
 * Plain-language explanation for disabled write controls.
 * @returns {string}
 */
function readOnlyMessage() {
  const role = actorRole();
  if (role === "viewer") return "Viewer role is read-only.";
  if (!role) return "Role is unavailable; editing is disabled.";
  return `${role.charAt(0).toUpperCase()}${role.slice(1)} role cannot make changes.`;
}

/**
 * Guard a write action and announce why it was blocked when needed.
 * @returns {boolean}
 */
function requireWrite() {
  if (canWrite()) return true;
  toast(readOnlyMessage(), true);
  return false;
}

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

const NODE_COLORS = {
  question: "#2f6fed",
  hypothesis: "#7254c8",
  lead: "#b7791f",
  entity: "#0f8a8a",
  evidence: "#ef5b2a",
  finding: "#268f63",
  contradiction: "#d24a4a",
  gap: "#b7791f",
  report: "#5f6670",
};

/**
 * Escape text for safe interpolation into HTML markup and attribute values.
 * @param {unknown} value
 * @returns {string}
 */
function esc(value) {
  /** @type {Record<string, string>} */
  const entity = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  };
  return String(value ?? "").replace(/[&<>"']/g, (ch) => entity[ch]);
}

/**
 * Build an inline SVG icon reference using the page sprite.
 * @param {string} name
 * @param {string} [cls]
 * @returns {string}
 */
function icon(name, cls = "") {
  return `<svg class="icon ${esc(cls)}" aria-hidden="true" focusable="false"><use href="#i-${esc(name)}"></use></svg>`;
}

/**
 * Normalize a user-provided URL, allowing only http(s) links.
 * @param {unknown} value
 * @returns {string}
 */
function safeUrl(value) {
  const raw = String(value ?? "").trim();
  if (!raw) return "";
  try {
    const url = new URL(raw);
    if (url.protocol === "http:" || url.protocol === "https:") return url.href;
  } catch (_) {
    return "";
  }
  return "";
}

/**
 * Render an external link when the URL is safe, otherwise plain escaped text.
 * @param {unknown} url
 * @param {unknown} [label]
 * @param {string} [cls]
 * @returns {string}
 */
function externalAnchor(url, label, cls = "") {
  const href = safeUrl(url);
  const text = esc(label ?? url ?? "");
  if (!href) return `<span class="link-plain ${esc(cls)}">${text}</span>`;
  return `<a class="ext-link ${esc(cls)}" href="${esc(href)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
}

const VOLATILE_RENDER_KEYS = ["generated_at"];

/**
 * Return a copy of a JSON-like value without volatile render fields.
 * @param {unknown} value
 * @param {Iterable<string>} [keys]
 * @returns {unknown}
 */
function stripVolatileFields(value, keys = VOLATILE_RENDER_KEYS) {
  const keySet = keys instanceof Set ? keys : new Set(keys || []);
  const walk = (item) => {
    if (Array.isArray(item)) return item.map(walk);
    if (item && typeof item === "object") {
      const out = {};
      for (const [key, nested] of Object.entries(item)) {
        if (keySet.has(key)) continue;
        out[key] = walk(nested);
      }
      return out;
    }
    return item;
  };
  return walk(value);
}

/**
 * Build a render signature while ignoring volatile server timestamps.
 * @param {unknown} value
 * @param {Iterable<string>} [keys]
 * @returns {string}
 */
function renderSignature(value, keys = VOLATILE_RENDER_KEYS) {
  return JSON.stringify(stripVolatileFields(value, keys));
}

/**
 * Compact stable hash for render-signature cache keys.
 * @param {unknown} value
 * @returns {string}
 */
function signatureHash(value) {
  const text = String(value ?? "");
  let h1 = 0xdeadbeef ^ text.length;
  let h2 = 0x41c6ce57 ^ text.length;
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    h1 = Math.imul(h1 ^ code, 2654435761);
    h2 = Math.imul(h2 ^ code, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return `${(h2 >>> 0).toString(36)}:${(h1 >>> 0).toString(36)}:${text.length.toString(36)}`;
}

/**
 * Convert raw status tokens such as awaiting_approval into display labels.
 * @param {unknown} value
 * @returns {string}
 */
function humanizeStatusLabel(value) {
  const raw = String(value ?? "").trim();
  if (!raw) return "";
  const normalized = raw.replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim();
  if (!normalized) return raw;
  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}

const STATUS_EXCEPTION_CLASSES = {
  pending: "status-awaiting_approval",
  awaiting: "status-awaiting_approval",
  awaiting_approval: "status-awaiting_approval",
  needs_review: "status-awaiting_approval",
  gap: "status-awaiting_approval",
  rejected: "fail",
  failed: "fail",
  contradiction: "fail",
  refuted: "fail",
  blocked: "fail",
  error: "fail",
  excluded: "fail",
  denied: "fail",
};

function statusExceptionClass(value) {
  const key = String(value ?? "").trim().toLowerCase();
  return STATUS_EXCEPTION_CLASSES[key] || "";
}

/**
 * Render a status label. Normal states are plain muted text; only exception
 * states receive a pill badge. Labels are humanized (snake_case -> words).
 * @param {unknown} status
 * @param {{ fallback?: unknown, label?: unknown, exception?: ((key: string) => boolean) | boolean | null, normalClass?: string | ((key: string) => string), pillClass?: string | ((key: string) => string) }} [options]
 * @returns {string}
 */
function statusMarkup(status, options = {}) {
  const raw = String(status ?? "").trim();
  const fallback = options.fallback === undefined || options.fallback === null
    ? ""
    : String(options.fallback).trim();
  const value = raw || fallback;
  if (!value) return "";
  const key = value.toLowerCase();
  const explicitLabel = options.label === undefined || options.label === null
    ? ""
    : String(options.label).trim();
  const label = explicitLabel || humanizeStatusLabel(value);
  const exception = typeof options.exception === "function"
    ? Boolean(options.exception(key))
    : options.exception === true
      ? true
      : options.exception === false
        ? false
        : Boolean(statusExceptionClass(key));
  if (!exception) {
    const extra = typeof options.normalClass === "function"
      ? String(options.normalClass(key) || "")
      : String(options.normalClass || "");
    const classes = ["muted", "small", extra].filter(Boolean).join(" ");
    return `<span class="${esc(classes)}">${esc(label)}</span>`;
  }
  const extra = typeof options.pillClass === "function"
    ? String(options.pillClass(key) || "")
    : String(options.pillClass || "");
  const pillExtra = extra || (options.pillClass ? "" : (statusExceptionClass(key) || "fail"));
  const classes = ["pill", pillExtra].filter(Boolean).join(" ");
  return `<span class="${esc(classes)}">${esc(label)}</span>`;
}

/**
 * Avoid rebuilding a renderer's DOM when its inputs have not changed.
 * Signatures are scoped by the active case id and stored as compact hashes.
 * @param {string} key
 * @param {string} signature
 * @returns {boolean}
 */
function isRenderUnchanged(key, signature) {
  const cache = state._renderSignatures || (state._renderSignatures = {});
  const full = `${state.activeCaseId || ""}\u0000${signatureHash(signature)}`;
  if (cache[key] === full) return true;
  cache[key] = full;
  return false;
}

/**
 * Clear renderer signatures so the next render rebuilds visible panels.
 * @param {string} [key]
 */
function resetRenderCache(key = "") {
  if (!state._renderSignatures) {
    state._renderSignatures = {};
    return;
  }
  if (key) delete state._renderSignatures[key];
  else state._renderSignatures = {};
}

const SINGLE_FLIGHT_NO_MERGE = Symbol("single-flight-no-merge");

/**
 * Run an async task with single-flight semantics and trailing coalescing.
 * Calls made while a run is active merge into one queued rerun with the latest
 * arguments (or the result of mergeArgs) and all callers share its result.
 * @param {(args: any) => Promise<any>} task
 * @param {{ mergeArgs?: (previous: any, next: any) => any }} [options]
 */
function createSingleFlight(task, options = {}) {
  const mergeArgs = typeof options.mergeArgs === "function"
    ? options.mergeArgs
    : (_previous, next) => next;
  const queue = [];
  let running = false;
  const pump = async () => {
    if (running) return;
    running = true;
    try {
      while (queue.length) {
        const job = queue.shift();
        try {
          const result = await task(job.args);
          job.waiters.forEach((waiter) => waiter.resolve(result));
        } catch (error) {
          job.waiters.forEach((waiter) => waiter.reject(error));
        }
      }
    } finally {
      running = false;
    }
  };
  const run = (args) => new Promise((resolve, reject) => {
    const waiter = { resolve, reject };
    if (queue.length) {
      const last = queue[queue.length - 1];
      const merged = mergeArgs(last.args, args);
      if (merged === SINGLE_FLIGHT_NO_MERGE) {
        queue.push({ args, waiters: [waiter] });
      } else {
        last.args = merged;
        last.waiters.push(waiter);
      }
    } else {
      queue.push({ args, waiters: [waiter] });
    }
    void pump();
  });
  return {
    run,
    isRunning: () => running,
    pendingCount: () => queue.length,
  };
}

/**
 * Merge incremental event payloads into an existing ordered list.
 * @param {any[]} existing
 * @param {any[]} incoming
 * @returns {any[]}
 */
function mergeEventLists(existing, incoming) {
  if (!Array.isArray(incoming) || !incoming.length) {
    return Array.isArray(existing) ? existing : [];
  }
  const byKey = new Map();
  const add = (event) => {
    if (!event || typeof event !== "object") return;
    const seq = Number(event.seq);
    const key = Number.isFinite(seq)
      ? `seq:${seq}`
      : `id:${event.id || `${event.type || ""}:${event.timestamp || ""}:${event.run_id || ""}`}`;
    byKey.set(key, event);
  };
  (Array.isArray(existing) ? existing : []).forEach(add);
  incoming.forEach(add);
  return [...byKey.values()].sort((a, b) => Number(a.seq ?? 0) - Number(b.seq ?? 0));
}

const MAP_AFFECTING_EVENTS = new Set([
  "node_added",
  "node_updated",
  "node_removed",
  "edge_added",
  "edge_updated",
  "edge_removed",
  "entity_merged",
  "finding_proposed",
  "finding_confirmed",
  "finding_rejected",
  "contradiction_recorded",
  "gap_recorded",
  "branch_merged",
  "branch_merge_failed",
  "analyst_decision",
  "finding_decision",
]);
const EVIDENCE_AFFECTING_EVENTS = new Set([
  "evidence_stored",
  "evidence_pruned",
  "attachment_stored",
  "attachment_analyzed",
]);
const APPROVAL_AFFECTING_EVENTS = new Set([
  "approval_requested",
  "approval_resolved",
  "tool_call_approved",
  "tool_call_denied",
]);
const RUN_AFFECTING_EVENTS = new Set([
  "run_started",
  "run_paused",
  "run_resumed",
  "run_cancelled",
  "run_completed",
  "run_steered",
  "branch_forked",
  "branch_merged",
  "branch_merge_failed",
  "approval_requested",
  "approval_resolved",
]);
const CASE_AFFECTING_EVENTS = new Set(["case_created", "scope_set"]);
const CHAT_ONLY_EVENTS = new Set([
  "user_message",
  "plan_updated",
  "model_turn",
  "context_compacted",
  "tool_call_requested",
  "tool_call_executed",
  "report_generated",
  "watchlist_run",
  "watchlist_change",
]);
const ALL_DATA_DIRTY_FLAGS = ["case", "map", "evidence", "approvals", "runs", "identity", "dossier", "diagram"];

/**
 * Map a persisted event type to the case data slices it can affect.
 * Unknown event types fall back to marking everything dirty.
 * @param {unknown} eventType
 * @returns {string[]}
 */
function eventDataDirtyFlags(eventType) {
  const type = String(eventType || "");
  if (!type) return [];
  const flags = new Set();
  if (MAP_AFFECTING_EVENTS.has(type)) {
    flags.add("map");
    flags.add("identity");
    flags.add("dossier");
    flags.add("diagram");
  }
  if (EVIDENCE_AFFECTING_EVENTS.has(type)) {
    flags.add("evidence");
    flags.add("dossier");
  }
  if (APPROVAL_AFFECTING_EVENTS.has(type)) {
    flags.add("approvals");
    flags.add("runs");
  }
  if (RUN_AFFECTING_EVENTS.has(type)) {
    flags.add("runs");
    if (type === "run_completed" || type === "run_cancelled") flags.add("dossier");
  }
  if (CASE_AFFECTING_EVENTS.has(type)) flags.add("case");
  if (!flags.size && !CHAT_ONLY_EVENTS.has(type) && !MAP_AFFECTING_EVENTS.has(type)) {
    return [...ALL_DATA_DIRTY_FLAGS];
  }
  return [...flags];
}

/** @type {Map<string, Promise<string>>} */
const PROXIED_MEDIA_CACHE = new Map();
const PROXIED_MEDIA_CACHE_LIMIT = 80;

function mediaCaseContext(caseId = state.activeCaseId) {
  return String(caseId ?? "").trim();
}

function mediaProxyUrl(value, caseId = state.activeCaseId) {
  const href = safeUrl(value);
  if (!href) return "";
  const base = `/api/media?url=${encodeURIComponent(href)}`;
  const contextCaseId = mediaCaseContext(caseId);
  if (!contextCaseId) return base;
  return `${base}&case_id=${encodeURIComponent(contextCaseId)}`;
}

/**
 * Fetch an image through the local media proxy and cache its object URL.
 * Cache keys include the active case so switching cases records ownership again.
 * @param {unknown} value
 * @param {unknown} [caseId]
 * @returns {Promise<string>}
 */
async function loadProxiedMediaUrl(value, caseId = state.activeCaseId) {
  const href = safeUrl(value);
  if (!href) return "";
  const contextCaseId = mediaCaseContext(caseId);
  const cacheKey = `${contextCaseId}\u0000${href}`;
  const existing = PROXIED_MEDIA_CACHE.get(cacheKey);
  if (existing) {
    PROXIED_MEDIA_CACHE.delete(cacheKey);
    PROXIED_MEDIA_CACHE.set(cacheKey, existing);
    try {
      return await existing;
    } catch (_) {
      PROXIED_MEDIA_CACHE.delete(cacheKey);
      return "";
    }
  }
  const pending = (async () => {
    const response = await fetch(mediaProxyUrl(href, contextCaseId), {
      headers: { "X-Scout-Token": TOKEN },
      cache: "no-store",
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const blob = await response.blob();
    if (!blob.type || !blob.type.startsWith("image/")) {
      throw new Error("Unsupported media type");
    }
    return URL.createObjectURL(blob);
  })();
  PROXIED_MEDIA_CACHE.set(cacheKey, pending);
  try {
    const objectUrl = await pending;
    while (PROXIED_MEDIA_CACHE.size > PROXIED_MEDIA_CACHE_LIMIT) {
      const oldestKey = PROXIED_MEDIA_CACHE.keys().next().value;
      const oldest = PROXIED_MEDIA_CACHE.get(oldestKey);
      PROXIED_MEDIA_CACHE.delete(oldestKey);
      if (oldest) {
        oldest.then((url) => {
          if (typeof url === "string" && url.startsWith("blob:")) URL.revokeObjectURL(url);
        }).catch(() => {});
      }
    }
    return objectUrl;
  } catch (error) {
    PROXIED_MEDIA_CACHE.delete(cacheKey);
    throw error;
  }
}

/**
 * Remove a failed proxied photo and its empty inspector hero if applicable.
 * @param {any} image
 */
function dropFailedPhoto(image) {
  if (!image) return;
  const hero = image.closest ? image.closest(".identity-inspector-hero") : null;
  if (hero && hero.contains(image)) {
    const loaded = [...hero.querySelectorAll("img")].some((img) => img !== image && !img.hidden);
    if (!loaded) {
      hero.remove();
      return;
    }
  }
  image.remove();
}

/**
 * Hydrate lazy proxied photos inside a rendered container.
 * @param {ParentNode | null | undefined} root
 */
function hydrateProxiedPhotos(root) {
  if (!root) return;
  const selector = "img[data-identity-photo], img[data-map-photo], image[data-lc-avatar], image[data-map-avatar]";
  root.querySelectorAll(selector).forEach((rawImage) => {
    const image = /** @type {any} */ (rawImage);
    if (image.dataset.proxyBound === "1") return;
    image.dataset.proxyBound = "1";
    const rawUrl = image.getAttribute("data-photo-url") || "";
    if (!rawUrl) {
      dropFailedPhoto(image);
      return;
    }
    if (image.dataset.fallbackBound !== "1") {
      image.dataset.fallbackBound = "1";
      image.addEventListener("error", () => dropFailedPhoto(image));
    }
    loadProxiedMediaUrl(rawUrl).then((objectUrl) => {
      if (!image.isConnected) return;
      if (!objectUrl) {
        dropFailedPhoto(image);
        return;
      }
      if (String(image.tagName || "").toLowerCase() === "img") {
        image.src = objectUrl;
        image.hidden = false;
        image.classList.remove("hidden");
      } else {
        image.setAttribute("href", objectUrl);
        image.setAttribute("opacity", "1");
      }
    }).catch(() => {
      if (image.isConnected) dropFailedPhoto(image);
    });
  });
}

/**
 * Format an ISO timestamp for display, returning an em dash when absent.
 * @param {string | number | Date | null | undefined} value
 * @returns {string}
 */
function fmtTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
}

/**
 * Whether the user prefers reduced motion.
 * @returns {boolean}
 */
function prefersReducedMotion() {
  return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
}

/**
 * Whether a DOM event target is an editable form control.
 * @param {any} target
 * @returns {boolean}
 */
function isEditableTarget(target) {
  if (!target) return false;
  const tag = String(target.tagName || "").toUpperCase();
  if (["INPUT", "TEXTAREA", "SELECT"].includes(tag)) return true;
  return Boolean(target.isContentEditable);
}

let toastTimer = 0;
let toastHideTimer = 0;

/**
 * Announce a short status or error message in the shared live toast.
 * @param {string} message
 * @param {boolean} [isError]
 */
function toast(message, isError = false) {
  const node = document.getElementById("toast");
  if (!node) return;
  node.textContent = message;
  node.classList.toggle("error", isError);
  node.setAttribute("role", isError ? "alert" : "status");
  node.setAttribute("aria-live", isError ? "assertive" : "polite");
  node.classList.remove("hidden", "is-leaving", "is-entering");
  clearTimeout(toastTimer);
  clearTimeout(toastHideTimer);
  const visibleMs = isError ? 6500 : 4200;
  const finish = () => {
    node.classList.add("hidden");
    node.classList.remove("is-entering", "is-leaving");
  };
  if (prefersReducedMotion()) {
    toastTimer = setTimeout(finish, visibleMs);
    return;
  }
  void node.offsetWidth;
  node.classList.add("is-entering");
  toastTimer = setTimeout(() => {
    node.classList.add("is-leaving");
    toastHideTimer = setTimeout(finish, 220);
  }, visibleMs - 220);
}

/**
 * Extract a JSON error detail from a raw fetch Response, matching api().
 * @param {Response} response
 * @returns {Promise<string>}
 */
async function readApiError(response) {
  let detail = `HTTP ${response.status}`;
  try {
    const text = await response.text();
    if (text) {
      try {
        const parsed = JSON.parse(text);
        if (parsed && parsed.detail !== undefined && parsed.detail !== null) {
          detail = typeof parsed.detail === "string" ? parsed.detail : JSON.stringify(parsed.detail);
        } else {
          detail = text;
        }
      } catch (_) {
        detail = text;
      }
    }
  } catch (_) {
    // Keep the HTTP status fallback when the error body cannot be read.
  }
  return detail;
}

/**
 * Call a local Scout API route with token auth and JSON handling.
 * @param {string} path
 * @param {RequestInit & { headers?: Record<string, string> }} [options]
 * @returns {Promise<any>}
 */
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
    let parsedBody = null;
    try {
      const text = await response.text();
      try {
        const parsed = JSON.parse(text);
        parsedBody = parsed;
        detail = parsed && parsed.detail
          ? (typeof parsed.detail === "string" ? parsed.detail : JSON.stringify(parsed.detail))
          : text;
      } catch (_) {
        detail = text;
      }
    } catch (_) {
      detail = `HTTP ${response.status}`;
    }
    const error = /** @type {Error & { status?: number, data?: any }} */ (
      new Error(detail || `HTTP ${response.status}`)
    );
    error.status = response.status;
    error.data = parsedBody;
    throw error;
  }
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) return response.json();
  return response.text();
}

const THEME_COLOR_CACHE = new Map();
let themeColorCacheTheme = null;

/**
 * Read a CSS custom property from the document root, caching by theme name.
 * @param {string} token
 * @param {string} [fallback]
 * @returns {string}
 */
function themeColor(token, fallback = "") {
  try {
    const root = document.documentElement;
    const theme = root.getAttribute("data-theme") || "";
    if (theme !== themeColorCacheTheme) {
      THEME_COLOR_CACHE.clear();
      themeColorCacheTheme = theme;
    }
    const key = `${theme}\u0000${token}`;
    if (THEME_COLOR_CACHE.has(key)) {
      const cached = THEME_COLOR_CACHE.get(key);
      return cached || fallback;
    }
    const value = getComputedStyle(root).getPropertyValue(token).trim();
    THEME_COLOR_CACHE.set(key, value);
    return value || fallback;
  } catch (_) {
    return fallback;
  }
}

/**
 * Drop cached resolved theme colors so the next lookup reads fresh CSS values.
 */
function resetThemeColorCache() {
  THEME_COLOR_CACHE.clear();
  themeColorCacheTheme = null;
}

// ------------------------------------------------------------------ browser routing
// Route states:
//   /                                  new chat
//   /cases/{caseId}                    case view (artifacts closed)
//   /cases/{caseId}/artifacts/{tab}    case view with artifacts pane + tab open
//   /cases/{caseId}/evidence/{id}      evidence tab with item selected
//   /cases/{caseId}/runs/{runId}       runs tab with replay inspector open
//   /watchlists                        local watchlists manager
//   /watchlists/{watchlistId}          watchlists manager with one selection
//   /search?q=...                      global search overlay
const ARTIFACT_ROUTE_TABS = ["dossier", "map", "diagram", "evidence", "review", "runs", "report", "benchmark", "team"];
const ROUTE_SEGMENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;

/**
 * Decode and validate one route path segment.
 * @param {string} raw
 * @returns {string | null}
 */
function routeDecodeSegment(raw) {
  if (typeof raw !== "string" || !raw) return null;
  let value;
  try {
    value = decodeURIComponent(raw);
  } catch (_) {
    return null;
  }
  if (!ROUTE_SEGMENT_PATTERN.test(value)) return null;
  return value;
}

/**
 * Encode a route segment when it matches the allowed pattern.
 * @param {unknown} value
 * @returns {string}
 */
function routeEncodeSegment(value) {
  const raw = String(value ?? "").trim();
  if (!raw || !ROUTE_SEGMENT_PATTERN.test(raw)) return "";
  return encodeURIComponent(raw);
}

/**
 * Parse a browser location-like object or URL string into a UI route.
 * @param {string | { pathname?: string, search?: string } | null | undefined} locationLike
 * @returns {{ kind: string, malformed: boolean, [key: string]: unknown }}
 */
function parseAppRoute(locationLike) {
  let pathname = "/";
  let params = new URLSearchParams();
  try {
    if (typeof locationLike === "string") {
      const base = (typeof window !== "undefined" && window.location && window.location.origin) || "http://localhost";
      const url = new URL(locationLike, base);
      pathname = url.pathname || "/";
      params = url.searchParams;
    } else if (locationLike && typeof locationLike === "object") {
      pathname = locationLike.pathname || "/";
      params = new URLSearchParams(locationLike.search || "");
    }
  } catch (_) {
    return { kind: "new", malformed: true };
  }
  const segments = String(pathname || "/").split("/").filter(Boolean);
  if (!segments.length) return { kind: "new", malformed: false };
  if (segments.length === 1 && segments[0] === "search") {
    const rawQuery = params.get("q") || "";
    return { kind: "search", query: rawQuery.slice(0, 200), malformed: false };
  }
  if (segments[0] === "watchlists") {
    if (segments.length === 1) {
      return { kind: "watchlists", watchlistId: null, malformed: false };
    }
    if (segments.length === 2) {
      const watchlistId = routeDecodeSegment(segments[1]);
      if (!watchlistId) return { kind: "new", malformed: true };
      return { kind: "watchlists", watchlistId, malformed: false };
    }
    return { kind: "new", malformed: true };
  }
  if (segments[0] !== "cases") return { kind: "new", malformed: true };
  const caseId = routeDecodeSegment(segments[1]);
  if (!caseId) return { kind: "new", malformed: true };
  const route = { kind: "case", caseId, tab: null, evidenceId: null, runId: null, malformed: false };
  if (segments.length === 2) return route;
  if (segments.length === 4 && segments[2] === "artifacts") {
    const tab = routeDecodeSegment(segments[3]);
    const validTabs = ARTIFACT_ROUTE_TABS;
    if (!tab || !validTabs.includes(tab)) return { kind: "new", malformed: true };
    route.tab = tab;
    return route;
  }
  if (segments.length === 4 && segments[2] === "evidence") {
    const evidenceId = routeDecodeSegment(segments[3]);
    if (!evidenceId) return { kind: "new", malformed: true };
    route.tab = "evidence";
    route.evidenceId = evidenceId;
    return route;
  }
  if (segments.length === 4 && segments[2] === "runs") {
    const runId = routeDecodeSegment(segments[3]);
    if (!runId) return { kind: "new", malformed: true };
    route.tab = "runs";
    route.runId = runId;
    return route;
  }
  return { kind: "new", malformed: true };
}

/**
 * Build the canonical URL path for the current UI state.
 * @returns {string}
 */
function routeUrlForState() {
  if (state.searchOpen) {
    const query = String(state.searchQuery || "").trim();
    return query ? `/search?q=${encodeURIComponent(query)}` : "/search";
  }
  if (state.watchlistsOpen) {
    const watchlistId = routeEncodeSegment(state.watchlistRouteId);
    return watchlistId ? `/watchlists/${watchlistId}` : "/watchlists";
  }
  const encodedCase = routeEncodeSegment(state.activeCaseId);
  if (!encodedCase) return "/";
  const base = `/cases/${encodedCase}`;
  const tab = routeEncodeSegment(state.activeTab || "dossier") || "dossier";
  if (state.artifactsOpen && state.activeTab === "evidence" && state.selectedEvidenceId) {
    const evidenceSegment = routeEncodeSegment(state.selectedEvidenceId);
    if (evidenceSegment) return `${base}/evidence/${evidenceSegment}`;
  }
  if (state.artifactsOpen && state.activeTab === "runs" && state.selectedRunId && state.replay) {
    const runSegment = routeEncodeSegment(state.selectedRunId);
    if (runSegment) return `${base}/runs/${runSegment}`;
  }
  if (state.artifactsOpen) return `${base}/artifacts/${tab}`;
  return base;
}

/**
 * Persist the current UI route to the browser history when it changed.
 * @param {{ replace?: boolean }} [options]
 */
function syncRoute(options = {}) {
  if (state._routeApplying) return;
  const url = routeUrlForState();
  const current = `${window.location.pathname}${window.location.search}`;
  if (url === current) return;
  try {
    if (options.replace) window.history.replaceState({ scout: true }, "", url);
    else window.history.pushState({ scout: true }, "", url);
  } catch (_) {
    // History API may be unavailable in embedded contexts.
  }
}

// ------------------------------------------------------------------ render core

export { TOKEN, state, actorRole, isAdmin, isAnalyst, isViewer, canWrite, readOnlyMessage, requireWrite, NODE_KINDS, NODE_COLORS, esc, icon, safeUrl, externalAnchor, VOLATILE_RENDER_KEYS, stripVolatileFields, renderSignature, signatureHash, humanizeStatusLabel, statusExceptionClass, statusMarkup, isRenderUnchanged, resetRenderCache, SINGLE_FLIGHT_NO_MERGE, createSingleFlight, mergeEventLists, ALL_DATA_DIRTY_FLAGS, eventDataDirtyFlags, PROXIED_MEDIA_CACHE, PROXIED_MEDIA_CACHE_LIMIT, mediaProxyUrl, loadProxiedMediaUrl, dropFailedPhoto, hydrateProxiedPhotos, fmtTime, prefersReducedMotion, toast, readApiError, api, themeColor, resetThemeColorCache, isEditableTarget, ARTIFACT_ROUTE_TABS, ROUTE_SEGMENT_PATTERN, routeDecodeSegment, routeEncodeSegment, parseAppRoute, routeUrlForState, syncRoute };
