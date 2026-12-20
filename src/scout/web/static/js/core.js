const TOKEN = document.querySelector('meta[name="scout-token"]').content;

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

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch]));
}

function icon(name, cls = "") {
  return `<svg class="icon ${esc(cls)}" aria-hidden="true" focusable="false"><use href="#i-${esc(name)}"></use></svg>`;
}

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

function externalAnchor(url, label, cls = "") {
  const href = safeUrl(url);
  const text = esc(label ?? url ?? "");
  if (!href) return `<span class="link-plain ${esc(cls)}">${text}</span>`;
  return `<a class="ext-link ${esc(cls)}" href="${esc(href)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
}

const PROXIED_MEDIA_CACHE = new Map();
const PROXIED_MEDIA_CACHE_LIMIT = 80;

function mediaProxyUrl(value) {
  const href = safeUrl(value);
  if (!href) return "";
  return `/api/media?url=${encodeURIComponent(href)}`;
}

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
      if (oldest && typeof oldest.then === "function") {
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

function hydrateProxiedPhotos(root) {
  if (!root) return;
  const selector = "img[data-identity-photo], img[data-map-photo], image[data-lc-avatar], image[data-map-avatar]";
  root.querySelectorAll(selector).forEach((image) => {
    if (image.dataset.proxyBound === "1") return;
    image.dataset.proxyBound = "1";
    const rawUrl = image.getAttribute("data-photo-url") || "";
    if (!rawUrl) {
      image.remove();
      return;
    }
    if (image.dataset.fallbackBound !== "1") {
      image.dataset.fallbackBound = "1";
      image.addEventListener("error", () => image.remove());
    }
    loadProxiedMediaUrl(rawUrl).then((objectUrl) => {
      if (!objectUrl) {
        image.remove();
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
      image.remove();
    });
  });
}

function fmtTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
}

function prefersReducedMotion() {
  return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
}

function toast(message, isError = false) {
  const node = document.getElementById("toast");
  if (!node) return;
  node.textContent = message;
  node.classList.toggle("error", isError);
  node.setAttribute("role", isError ? "alert" : "status");
  node.setAttribute("aria-live", isError ? "assertive" : "polite");
  node.classList.remove("hidden", "is-leaving", "is-entering");
  void node.offsetWidth;
  node.classList.add("is-entering");
  clearTimeout(toast._timer);
  clearTimeout(toast._hideTimer);
  const visibleMs = isError ? 6500 : 4200;
  const finish = () => {
    node.classList.add("hidden");
    node.classList.remove("is-entering", "is-leaving");
  };
  if (prefersReducedMotion()) {
    toast._timer = setTimeout(finish, visibleMs);
    return;
  }
  toast._timer = setTimeout(() => {
    node.classList.add("is-leaving");
    toast._hideTimer = setTimeout(finish, 220);
  }, visibleMs - 220);
}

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
    try {
      const text = await response.text();
      try {
        const parsed = JSON.parse(text);
        detail = parsed.detail ? (typeof parsed.detail === "string" ? parsed.detail : JSON.stringify(parsed.detail)) : text;
      } catch (_) {
        detail = text;
      }
    } catch (_) {
      detail = `HTTP ${response.status}`;
    }
    throw new Error(detail || `HTTP ${response.status}`);
  }
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) return response.json();
  return response.text();
}

// ------------------------------------------------------------------ render core
