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
};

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

/**
 * Avoid rebuilding a renderer's DOM when its inputs have not changed.
 * Signatures are scoped by the active case id and cleared on case switch.
 * @param {string} key
 * @param {string} signature
 * @returns {boolean}
 */
function isRenderUnchanged(key, signature) {
  const cache = state._renderSignatures || (state._renderSignatures = {});
  const full = `${state.activeCaseId || ""}\u0000${signature}`;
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

/** @type {Map<string, Promise<string>>} */
const PROXIED_MEDIA_CACHE = new Map();
const PROXIED_MEDIA_CACHE_LIMIT = 80;

function mediaProxyUrl(value) {
  const href = safeUrl(value);
  if (!href) return "";
  return `/api/media?url=${encodeURIComponent(href)}`;
}

/**
 * Fetch an image through the local media proxy and cache its object URL.
 * @param {unknown} value
 * @returns {Promise<string>}
 */
async function loadProxiedMediaUrl(value) {
  const href = safeUrl(value);
  if (!href) return "";
  const existing = PROXIED_MEDIA_CACHE.get(href);
  if (existing) {
    PROXIED_MEDIA_CACHE.delete(href);
    PROXIED_MEDIA_CACHE.set(href, existing);
    try {
      return await existing;
    } catch (_) {
      PROXIED_MEDIA_CACHE.delete(href);
      return "";
    }
  }
  const pending = (async () => {
    const response = await fetch(mediaProxyUrl(href), {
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
  PROXIED_MEDIA_CACHE.set(href, pending);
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
    PROXIED_MEDIA_CACHE.delete(href);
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

/**
 * Read a CSS custom property from the document root.
 * @param {string} token
 * @param {string} [fallback]
 * @returns {string}
 */
function themeColor(token, fallback = "") {
  try {
    const root = document.documentElement;
    const value = getComputedStyle(root).getPropertyValue(token).trim();
    return value || fallback;
  } catch (_) {
    return fallback;
  }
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

export { TOKEN, state, NODE_KINDS, NODE_COLORS, esc, icon, safeUrl, externalAnchor, isRenderUnchanged, resetRenderCache, PROXIED_MEDIA_CACHE, PROXIED_MEDIA_CACHE_LIMIT, mediaProxyUrl, loadProxiedMediaUrl, dropFailedPhoto, hydrateProxiedPhotos, fmtTime, prefersReducedMotion, toast, api, themeColor, isEditableTarget, ARTIFACT_ROUTE_TABS, ROUTE_SEGMENT_PATTERN, routeDecodeSegment, routeEncodeSegment, parseAppRoute, routeUrlForState, syncRoute };
