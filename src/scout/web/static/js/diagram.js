import { api, canWrite, esc, externalAnchor, fmtTime, humanizeStatusLabel, hydrateProxiedPhotos, isRenderUnchanged, renderSignature, requireWrite, resetRenderCache, safeUrl, state, statusMarkup, themeColor, toast } from "./core.js";
import { selectEvidence } from "./evidence.js";
import { closeModal, openModal, refreshCaseData, switchTab } from "./shell.js";

/* Link chart: interactive identity cards, typed relationships, inspector and exports. */

const DIAGRAM_ENTITY_TYPES = [
  "person",
  "username",
  "profile",
  "email",
  "phone",
  "organization",
  "domain",
  "url",
  "ip",
  "photo",
  "location",
  "other",
];
const DIAGRAM_ENTITY_LABELS = {
  person: "Person",
  username: "Username",
  profile: "Profile",
  email: "Email",
  phone: "Phone",
  organization: "Organization",
  domain: "Domain",
  url: "URL",
  ip: "IP address",
  photo: "Photo",
  location: "Location",
  other: "Other",
};
const DIAGRAM_ENTITY_COLORS = {
  person: "#7aa7f0",
  username: "#b08fe8",
  profile: "#6fd3e8",
  email: "#ef7a7a",
  phone: "#ef7a7a",
  organization: "#6fcf97",
  domain: "#f2a35c",
  url: "#d9b36c",
  ip: "#9fb4c7",
  photo: "#f08fc0",
  location: "#e6c86e",
  other: "#8f939c",
};
const DIAGRAM_RELATIONSHIP_KINDS = [
  "same_as",
  "alias_of",
  "related_to",
  "associated_with",
  "has_account",
  "has_profile",
  "has_username",
  "has_email",
  "has_phone",
  "has_photo",
  "owns",
  "operates",
  "controls",
  "uses",
  "works_at",
  "member_of",
  "located_in",
  "resides_at",
  "contacted_via",
  "communicates_with",
  "registered_with",
  "founded",
  "led_by",
];
const DIAGRAM_STATUSES = ["confirmed", "probable", "candidate", "open", "excluded"];
const DIAGRAM_STATUS_LABELS = {
  confirmed: "Confirmed",
  probable: "Probable",
  candidate: "Candidate",
  open: "Open lead",
  excluded: "Excluded",
  unrated: "Unrated",
};
const DIAGRAM_STATUS_COLORS = {
  confirmed: "#78d6a1",
  probable: "#86b1f4",
  candidate: "#e9bb6e",
  open: "#f2a35c",
  excluded: "#f08989",
  unrated: "#8f939c",
};
const DIAGRAM_STATUS_DASH = {
  confirmed: "",
  probable: "",
  candidate: "4 3",
  open: "9 4",
  excluded: "2 3",
  unrated: "2 6",
};
const DIAGRAM_MARK_FAMILIES = [
  { key: "identity", label: "Identity", shape: "circle", types: ["person", "username", "profile"] },
  { key: "infrastructure", label: "Infrastructure", shape: "square", types: ["organization", "domain", "url", "ip"] },
  { key: "artifact", label: "Artifact", shape: "diamond", types: ["photo"] },
  { key: "contact", label: "Contact", shape: "triangle", types: ["email", "phone", "location"] },
  { key: "note", label: "Note", shape: "hollow", types: ["other"] },
];
const DIAGRAM_MARK_SHAPE_BY_TYPE = {};
const DIAGRAM_MARK_FAMILY_BY_TYPE = {};
DIAGRAM_MARK_FAMILIES.forEach((family) => {
  family.types.forEach((type) => {
    DIAGRAM_MARK_SHAPE_BY_TYPE[type] = family.shape;
    DIAGRAM_MARK_FAMILY_BY_TYPE[type] = family;
  });
});
const DIAGRAM_CARD_W = 232;
const DIAGRAM_CARD_H = 108;
const DIAGRAM_COL_GAP = 74;
const DIAGRAM_ROW_GAP = 32;
const DIAGRAM_MARGIN_X = 34;
const DIAGRAM_MARGIN_TOP = 84;
const DIAGRAM_MARGIN_BOTTOM = 40;

const diagramUi = {
  caseId: null,
  search: "",
  typeFilter: "all",
  statusFilter: "all",
  zoom: 1,
  selectedNodeId: null,
  selectedEdgeId: null,
  baseWidth: 760,
  baseHeight: 420,
  positions: null,
  autoFitPending: false,
};

function relationshipKindLabel(kind) {
  return String(kind || "related_to").replace(/_/g, " ");
}

function setDiagramFormError(form, message, focusId = "") {
  const box = form ? form.querySelector(".form-error") : null;
  if (box) {
    if (message) {
      box.textContent = message;
      box.classList.remove("hidden");
    } else {
      box.textContent = "";
      box.classList.add("hidden");
    }
  }
  if (!message) return;
  const focusTarget = focusId ? document.getElementById(focusId) : box;
  if (focusTarget) {
    if (focusId && typeof focusTarget.setAttribute === "function") {
      focusTarget.setAttribute("aria-invalid", "true");
    }
    if (typeof focusTarget.focus === "function") focusTarget.focus({ preventScroll: true });
  }
}

function clearDiagramFormInvalid(form) {
  if (!form) return;
  form.querySelectorAll("[aria-invalid]").forEach((field) => field.removeAttribute("aria-invalid"));
}

function bindDiagramFormErrorReset(form) {
  if (!form) return;
  const reset = (event) => {
    if (event.target && typeof event.target.removeAttribute === "function") {
      event.target.removeAttribute("aria-invalid");
    }
    const box = form.querySelector(".form-error");
    if (box && !box.classList.contains("hidden")) {
      box.textContent = "";
      box.classList.add("hidden");
    }
  };
  form.addEventListener("input", reset);
  form.addEventListener("change", reset);
}

function diagramEntityType(node) {
  return String(node?.entity_type || node?.type || "other");
}

function diagramEntityLabel(type) {
  return DIAGRAM_ENTITY_LABELS[type] || String(type || "other");
}

function diagramEntityColor(type) {
  return themeColor(`--entity-${type}`, DIAGRAM_ENTITY_COLORS[type] || DIAGRAM_ENTITY_COLORS.other);
}

function diagramStatusColor(status, fallback = "") {
  return themeColor(`--status-${status}`, fallback || DIAGRAM_STATUS_COLORS[status] || DIAGRAM_STATUS_COLORS.unrated);
}

function diagramMarkShape(type) {
  return DIAGRAM_MARK_SHAPE_BY_TYPE[String(type || "").toLowerCase()] || "hollow";
}

function diagramMarkFamily(type) {
  return DIAGRAM_MARK_FAMILY_BY_TYPE[String(type || "").toLowerCase()] || DIAGRAM_MARK_FAMILIES[DIAGRAM_MARK_FAMILIES.length - 1];
}

function diagramCardShapeMarkup(shape, color, cx, cy, r) {
  const fill = esc(color);
  if (shape === "square") {
    const side = r * 0.78;
    return `<rect class="lc-type-shape" x="${(cx - side).toFixed(1)}" y="${(cy - side).toFixed(1)}" width="${(side * 2).toFixed(1)}" height="${(side * 2).toFixed(1)}" rx="1" fill="${fill}"></rect>`;
  }
  if (shape === "diamond") {
    return `<path class="lc-type-shape" d="M ${cx.toFixed(1)} ${(cy - r).toFixed(1)} L ${(cx + r).toFixed(1)} ${cy.toFixed(1)} L ${cx.toFixed(1)} ${(cy + r).toFixed(1)} L ${(cx - r).toFixed(1)} ${cy.toFixed(1)} Z" fill="${fill}"></path>`;
  }
  if (shape === "triangle") {
    const half = r * 0.866;
    return `<path class="lc-type-shape" d="M ${cx.toFixed(1)} ${(cy - r).toFixed(1)} L ${(cx + half).toFixed(1)} ${(cy + r * 0.5).toFixed(1)} L ${(cx - half).toFixed(1)} ${(cy + r * 0.5).toFixed(1)} Z" fill="${fill}"></path>`;
  }
  if (shape === "hollow") {
    return `<circle class="lc-type-shape" cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${r.toFixed(1)}" fill="none" stroke="${fill}" stroke-width="1.2"></circle>`;
  }
  return `<circle class="lc-type-shape" cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${r.toFixed(1)}" fill="${fill}"></circle>`;
}

function diagramShapeSvg(shape, color, size = 11) {
  const fill = esc(color);
  let inner = "";
  if (shape === "square") {
    inner = `<rect x="2.8" y="2.8" width="6.4" height="6.4" rx="0.8" fill="${fill}"></rect>`;
  } else if (shape === "diamond") {
    inner = `<path d="M6 1.6 10.4 6 6 10.4 1.6 6Z" fill="${fill}"></path>`;
  } else if (shape === "triangle") {
    inner = `<path d="M6 1.8 10.4 9.4H1.6Z" fill="${fill}"></path>`;
  } else if (shape === "hollow") {
    inner = `<circle cx="6" cy="6" r="3.6" fill="none" stroke="${fill}" stroke-width="1.2"></circle>`;
  } else {
    inner = `<circle cx="6" cy="6" r="3.8" fill="${fill}"></circle>`;
  }
  return `<svg class="identity-legend-shape" width="${size}" height="${size}" viewBox="0 0 12 12" aria-hidden="true" focusable="false">${inner}</svg>`;
}

function lcRoundedRectPath(x, y, w, h, r) {
  return [
    `M ${(x + w / 2).toFixed(1)} ${y.toFixed(1)}`,
    `H ${(x + w - r).toFixed(1)}`,
    `A ${r} ${r} 0 0 1 ${(x + w).toFixed(1)} ${(y + r).toFixed(1)}`,
    `V ${(y + h - r).toFixed(1)}`,
    `A ${r} ${r} 0 0 1 ${(x + w - r).toFixed(1)} ${(y + h).toFixed(1)}`,
    `H ${(x + r).toFixed(1)}`,
    `A ${r} ${r} 0 0 1 ${x.toFixed(1)} ${(y + h - r).toFixed(1)}`,
    `V ${(y + r).toFixed(1)}`,
    `A ${r} ${r} 0 0 1 ${(x + r).toFixed(1)} ${y.toFixed(1)}`,
    "Z",
  ].join(" ");
}

function lcStatusRingAttrs(status) {
  if (status === "candidate") return ' stroke-width="2" stroke-dasharray="4 3"';
  if (status === "open") return ' stroke-width="2" pathLength="100" stroke-dasharray="0 8 84 8"';
  if (status === "probable") return ' stroke-width="1.7"';
  if (status === "confirmed") return ' stroke-width="2.2"';
  if (!status || status === "unrated") return ' stroke-width="1.2" stroke-opacity="0.55"';
  return ' stroke-width="2"';
}

function diagramAvatarGeometry(node) {
  const degree = Math.max(0, Number(node?.degree) || 0);
  const r = 13 + Math.min(8, degree);
  return { r, cx: DIAGRAM_CARD_W - 11 - r, cy: 11 + r, degree };
}

function diagramStatus(node) {
  const value = String(node?.status || "").toLowerCase();
  return DIAGRAM_STATUSES.includes(value) ? value : "unrated";
}

function diagramStatusLabel(node) {
  return DIAGRAM_STATUS_LABELS[diagramStatus(node)] || "Unrated";
}

function diagramIdentityStatusMarkup(node) {
  const status = diagramStatus(node);
  return statusMarkup(status, {
    label: diagramStatusLabel(node),
    exception: (key) => key === "excluded",
    normalClass: (key) => `identity-status-pill status-${key}`,
    pillClass: (key) => `identity-status-pill status-${key}`,
  });
}

function diagramRelationshipStatusMarkup(status) {
  const value = String(status || "").trim();
  if (!value) return "";
  return statusMarkup(value, {
    exception: (key) => ["rejected", "failed", "excluded", "needs_review"].includes(key),
    pillClass: "fail",
  });
}

function diagramInitials(name) {
  const text = String(name || "").replace(/^@/, "").trim();
  if (!text) return "?";
  const parts = text.split(/[\s._-]+/).filter(Boolean);
  if (parts.length > 1) return parts.slice(0, 2).map((part) => part[0]).join("").toUpperCase();
  return text.slice(0, 2).toUpperCase();
}

function diagramPhotoUrl(node) {
  return safeUrl(node?.photo_url || node?.avatar_url || "");
}

function lcTruncate(value, max = 25) {
  const text = String(value ?? "");
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function lcEscape(value) {
  return esc(String(value ?? ""));
}

function diagramUrlHost(value) {
  const href = safeUrl(value);
  if (!href) return "";
  try {
    return new URL(href).hostname.replace(/^www\./, "");
  } catch (_) {
    return "";
  }
}

function diagramIdentityPairs(node) {
  const pairs = [];
  const add = (label, value) => {
    const text = String(value ?? "").trim();
    if (text) pairs.push({ label, value: text });
  };
  if (node?.username) {
    const handle = String(node.username).trim();
    add("Username", handle.startsWith("@") ? handle : `@${handle}`);
  }
  add("Email", node?.email);
  add("Phone", node?.phone);
  add("Organization", node?.organization);
  add("Location", node?.location);
  const platforms = Array.isArray(node?.platforms) ? node.platforms.filter(Boolean) : [];
  if (platforms.length) add("Platforms", platforms.join(", "));
  if (safeUrl(node?.profile_url)) add("Profile URL", safeUrl(node.profile_url));
  if (safeUrl(node?.photo_url)) add("Photo URL", safeUrl(node.photo_url));
  return pairs;
}

function diagramSearchText(node) {
  const parts = [
    node?.id,
    node?.name,
    node?.label,
    diagramEntityType(node),
    ...(Array.isArray(node?.identifiers) ? node.identifiers : []),
    ...diagramIdentityPairs(node).map((pair) => `${pair.label} ${pair.value}`),
    node?.notes,
  ];
  try {
    if (node?.attributes && typeof node.attributes === "object") {
      parts.push(JSON.stringify(node.attributes));
    }
  } catch (_) {
    // ignore non-serializable attributes
  }
  return parts.filter(Boolean).join(" ").toLowerCase();
}

function diagramCardFieldLines(node) {
  const items = [];
  if (node?.username) {
    const handle = String(node.username).trim();
    items.push(handle.startsWith("@") ? handle : `@${handle}`);
  }
  ["email", "phone", "organization", "location"].forEach((key) => {
    const value = String(node?.[key] ?? "").trim();
    if (value) items.push(value);
  });
  const platforms = Array.isArray(node?.platforms) ? node.platforms.filter(Boolean) : [];
  if (platforms.length) items.push(platforms.join(", "));
  if (safeUrl(node?.profile_url)) {
    const host = diagramUrlHost(node.profile_url);
    if (host) items.push(host);
  }
  if (items.length < 2) {
    for (const identifier of Array.isArray(node?.identifiers) ? node.identifiers : []) {
      const text = String(identifier || "").trim();
      if (text && !items.includes(text)) items.push(text);
      if (items.length >= 2) break;
    }
  }
  return items.slice(0, 2).map((item) => lcTruncate(item, 33));
}

function diagramPositionsKey(caseId) {
  return `scout.diagram.positions.${caseId || "default"}`;
}

function loadDiagramPositions(caseId) {
  try {
    const raw = window.localStorage.getItem(diagramPositionsKey(caseId));
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch (_) {
    return {};
  }
}

function saveDiagramPositions(caseId, positions) {
  try {
    window.localStorage.setItem(diagramPositionsKey(caseId), JSON.stringify(positions));
  } catch (_) {
    // layout still works in-memory if storage is unavailable
  }
}

function clearDiagramPositions(caseId) {
  try {
    window.localStorage.removeItem(diagramPositionsKey(caseId));
  } catch (_) {
    // ignore storage errors
  }
}

function diagramDefaultLayout(chart) {
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const columns = new Map();
  for (const node of nodes) {
    const type = diagramEntityType(node);
    if (!columns.has(type)) columns.set(type, []);
    columns.get(type).push(node);
  }
  const orderedTypes = [
    ...DIAGRAM_ENTITY_TYPES.filter((type) => columns.has(type)),
    ...[...columns.keys()].filter((type) => !DIAGRAM_ENTITY_TYPES.includes(type)).sort(),
  ];
  const positions = {};
  let maxRows = 0;
  orderedTypes.forEach((type, colIndex) => {
    const items = columns.get(type) || [];
    maxRows = Math.max(maxRows, items.length);
    const x = DIAGRAM_MARGIN_X + colIndex * (DIAGRAM_CARD_W + DIAGRAM_COL_GAP);
    items.forEach((node, rowIndex) => {
      positions[String(node.id)] = {
        x,
        y: DIAGRAM_MARGIN_TOP + rowIndex * (DIAGRAM_CARD_H + DIAGRAM_ROW_GAP),
      };
    });
  });
  const width = Math.max(
    760,
    DIAGRAM_MARGIN_X * 2 + orderedTypes.length * DIAGRAM_CARD_W
      + Math.max(0, orderedTypes.length - 1) * DIAGRAM_COL_GAP
  );
  const height = Math.max(
    430,
    DIAGRAM_MARGIN_TOP + maxRows * DIAGRAM_CARD_H
      + Math.max(0, maxRows - 1) * DIAGRAM_ROW_GAP + DIAGRAM_MARGIN_BOTTOM
  );
  return { positions, width, height };
}

function diagramForceLayout(chart) {
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  const columns = diagramDefaultLayout(chart);
  if (!nodes.length || !edges.length || nodes.length > 160) return columns;
  const nodeIds = nodes.map((node) => String(node.id));
  const indexById = new Map(nodeIds.map((id, index) => [id, index]));
  const links = [];
  for (const edge of edges) {
    const a = indexById.get(String(edge.source_id));
    const b = indexById.get(String(edge.target_id));
    if (a !== undefined && b !== undefined && a !== b) links.push({ a, b });
  }
  if (!links.length) return columns;
  const gapX = 36;
  const gapY = 28;
  const pts = nodes.map((node, index) => {
    const base = columns.positions[nodeIds[index]] || {
      x: DIAGRAM_MARGIN_X + (index % 4) * (DIAGRAM_CARD_W + 40),
      y: DIAGRAM_MARGIN_TOP + Math.floor(index / 4) * (DIAGRAM_CARD_H + 32),
    };
    const angle = index * 2.399963229728653;
    const spread = Math.min(42, 12 + index * 3);
    return {
      id: nodeIds[index],
      x: base.x + Math.cos(angle) * spread,
      y: base.y + Math.sin(angle) * spread,
      vx: 0,
      vy: 0,
    };
  });
  let meanX = 0;
  let meanY = 0;
  pts.forEach((pt) => { meanX += pt.x; meanY += pt.y; });
  meanX /= pts.length;
  meanY /= pts.length;
  pts.forEach((pt) => { pt.x -= meanX; pt.y -= meanY; });
  const iterations = nodes.length > 80 ? 70 : 140;
  const idealLink = 330;
  const damping = 0.86;
  for (let iter = 0; iter < iterations; iter += 1) {
    const fx = new Float64Array(pts.length);
    const fy = new Float64Array(pts.length);
    for (const { a, b } of links) {
      const dx = pts[b].x - pts[a].x;
      const dy = pts[b].y - pts[a].y;
      const distance = Math.max(1, Math.hypot(dx, dy));
      const force = (distance - idealLink) * 0.018;
      const ux = dx / distance;
      const uy = dy / distance;
      fx[a] += ux * force;
      fy[a] += uy * force;
      fx[b] -= ux * force;
      fy[b] -= uy * force;
    }
    for (let i = 0; i < pts.length; i += 1) {
      for (let j = i + 1; j < pts.length; j += 1) {
        let dx = pts[j].x - pts[i].x;
        let dy = pts[j].y - pts[i].y;
        if (dx === 0 && dy === 0) {
          dx = 0.1;
          dy = 0.05;
        }
        const distance = Math.hypot(dx, dy);
        const overlapX = DIAGRAM_CARD_W + gapX - Math.abs(dx);
        const overlapY = DIAGRAM_CARD_H + gapY - Math.abs(dy);
        if (overlapX > 0 && overlapY > 0) {
          if (overlapX / DIAGRAM_CARD_W < overlapY / DIAGRAM_CARD_H) {
            const push = overlapX * 0.22 * (dx >= 0 ? 1 : -1);
            fx[i] -= push;
            fx[j] += push;
          } else {
            const push = overlapY * 0.22 * (dy >= 0 ? 1 : -1);
            fy[i] -= push;
            fy[j] += push;
          }
        } else {
          const repel = Math.min(0.8, 26000 / (distance * distance));
          if (repel > 0.01) {
            const ux = dx / distance;
            const uy = dy / distance;
            fx[i] -= ux * repel;
            fy[i] -= uy * repel;
            fx[j] += ux * repel;
            fy[j] += uy * repel;
          }
        }
      }
    }
    for (let i = 0; i < pts.length; i += 1) {
      fx[i] -= pts[i].x * 0.0012;
      fy[i] -= pts[i].y * 0.0012;
      pts[i].vx = (pts[i].vx + fx[i]) * damping;
      pts[i].vy = (pts[i].vy + fy[i]) * damping;
      const speed = Math.hypot(pts[i].vx, pts[i].vy);
      if (speed > 24) {
        pts[i].vx = (pts[i].vx / speed) * 24;
        pts[i].vy = (pts[i].vy / speed) * 24;
      }
      pts[i].x += pts[i].vx;
      pts[i].y += pts[i].vy;
    }
  }
  for (let pass = 0; pass < 80; pass += 1) {
    let moved = false;
    for (let i = 0; i < pts.length; i += 1) {
      for (let j = i + 1; j < pts.length; j += 1) {
        const dx = pts[j].x - pts[i].x;
        const dy = pts[j].y - pts[i].y;
        const overlapX = DIAGRAM_CARD_W + gapX - Math.abs(dx);
        const overlapY = DIAGRAM_CARD_H + gapY - Math.abs(dy);
        if (overlapX <= 0 || overlapY <= 0) continue;
        moved = true;
        if (overlapX / DIAGRAM_CARD_W < overlapY / DIAGRAM_CARD_H) {
          const shift = (overlapX / 2 + 0.5) * (dx >= 0 ? 1 : -1);
          pts[i].x -= shift;
          pts[j].x += shift;
        } else {
          const shift = (overlapY / 2 + 0.5) * (dy >= 0 ? 1 : -1);
          pts[i].y -= shift;
          pts[j].y += shift;
        }
      }
    }
    if (!moved) break;
  }
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  pts.forEach((pt) => {
    minX = Math.min(minX, pt.x);
    minY = Math.min(minY, pt.y);
    maxX = Math.max(maxX, pt.x);
    maxY = Math.max(maxY, pt.y);
  });
  const offsetX = DIAGRAM_MARGIN_X - minX;
  const offsetY = DIAGRAM_MARGIN_TOP - minY;
  const positions = {};
  pts.forEach((pt) => {
    positions[pt.id] = {
      x: Math.round(pt.x + offsetX),
      y: Math.round(pt.y + offsetY),
    };
  });
  const width = Math.max(
    760,
    DIAGRAM_MARGIN_X * 2 + (maxX - minX) + DIAGRAM_CARD_W
  );
  const height = Math.max(
    430,
    DIAGRAM_MARGIN_TOP + (maxY - minY) + DIAGRAM_CARD_H + DIAGRAM_MARGIN_BOTTOM
  );
  return { positions, width, height };
}

function diagramAutoLayout(chart) {
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  if (nodes.length && edges.length) return diagramForceLayout(chart);
  return diagramDefaultLayout(chart);
}

function resolveDiagramPositions(chart) {
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const saved = loadDiagramPositions(state.activeCaseId);
  const hasSaved = Object.keys(saved || {}).some((key) => saved[key] && typeof saved[key] === "object");
  const cached = diagramUi.caseId === state.activeCaseId && diagramUi.positions ? diagramUi.positions : {};
  const hasCached = Object.keys(cached).length > 0;
  const existingPositions = {};
  let needsBase = false;
  for (const node of nodes) {
    const id = String(node.id);
    const candidate = cached[id] || (saved[id] && typeof saved[id] === "object" ? saved[id] : null);
    if (candidate) {
      const x = Number(candidate.x);
      const y = Number(candidate.y);
      if (Number.isFinite(x) && Number.isFinite(y)) existingPositions[id] = { x, y };
    }
    if (!existingPositions[id]) needsBase = true;
  }
  let base;
  if (needsBase) {
    base = (hasSaved || hasCached) ? diagramDefaultLayout(chart) : diagramAutoLayout(chart);
  } else {
    base = diagramDefaultLayout(chart);
  }
  const positions = {};
  const placed = Object.values(existingPositions).map((position) => ({ ...position }));
  let width = Math.max(760, base.width || 760);
  let height = Math.max(430, base.height || 430);
  for (const node of nodes) {
    const id = String(node.id);
    let position = existingPositions[id];
    if (!position) {
      const basePos = base.positions[id] || { x: DIAGRAM_MARGIN_X, y: DIAGRAM_MARGIN_TOP };
      let x = Number(basePos.x);
      let y = Number(basePos.y);
      if (!Number.isFinite(x)) x = DIAGRAM_MARGIN_X;
      if (!Number.isFinite(y)) y = DIAGRAM_MARGIN_TOP;
      let guard = 0;
      while (guard < 80) {
        const overlap = placed.some((other) =>
          Math.abs(x - other.x) < DIAGRAM_CARD_W + 24
          && Math.abs(y - other.y) < DIAGRAM_CARD_H + 20
        );
        if (!overlap) break;
        y += DIAGRAM_CARD_H + DIAGRAM_ROW_GAP;
        guard += 1;
      }
      position = { x, y };
      placed.push(position);
    }
    positions[id] = position;
    width = Math.max(width, position.x + DIAGRAM_CARD_W + DIAGRAM_MARGIN_X);
    height = Math.max(height, position.y + DIAGRAM_CARD_H + DIAGRAM_MARGIN_BOTTOM);
  }
  diagramUi.positions = positions;
  return { positions, saved, width, height };
}

function lcEdgeGeometry(sourcePos, targetPos, index) {
  let sx = sourcePos.x + DIAGRAM_CARD_W;
  let sy = sourcePos.y + DIAGRAM_CARD_H / 2;
  let tx = targetPos.x;
  let ty = targetPos.y + DIAGRAM_CARD_H / 2;
  if (Math.abs(sourcePos.x - targetPos.x) < 8) {
    sx = sourcePos.x + DIAGRAM_CARD_W / 2;
    sy = sourcePos.y + DIAGRAM_CARD_H;
    tx = targetPos.x + DIAGRAM_CARD_W / 2;
    ty = targetPos.y;
  }
  const bend = ((index % 3) - 1) * 26;
  const cx = (sx + tx) / 2 + bend;
  const cy = (sy + ty) / 2 - bend;
  const mx = (sx + 2 * cx + tx) / 4;
  const my = (sy + 2 * cy + ty) / 4;
  return { sx, sy, tx, ty, cx, cy, mx, my };
}

function diagramEdgeLabel(edge) {
  const parts = [relationshipKindLabel(edge.kind)];
  if (edge.status) parts.push(String(edge.status));
  if (edge.note) parts.push(lcTruncate(String(edge.note), 22));
  const evidenceCount = Array.isArray(edge.evidence_ids) ? edge.evidence_ids.length : 0;
  if (evidenceCount) parts.push(`${evidenceCount} evidence`);
  return lcTruncate(parts.join(", "), 46);
}

function diagramSvgMarkup(chart, positions, width, height) {
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  const clipDefs = nodes.map((node, index) => {
    if (!diagramPhotoUrl(node)) return "";
    const geometry = diagramAvatarGeometry(node);
    return `<clipPath id="lc-photo-clip-${index}"><circle cx="${geometry.cx}" cy="${geometry.cy}" r="${geometry.r}"></circle></clipPath>`;
  }).join("");

  const edgeParts = edges.map((edge, index) => {
    const sourcePos = positions[String(edge.source_id)];
    const targetPos = positions[String(edge.target_id)];
    if (!sourcePos || !targetPos) return "";
    const geometry = lcEdgeGeometry(sourcePos, targetPos, index);
    const label = diagramEdgeLabel(edge);
    const labelWidth = Math.min(260, Math.max(64, label.length * 6.2 + 14));
    const dashed = edge.status === "candidate"
      ? ' stroke-dasharray="6 5"'
      : edge.status === "rejected"
        ? ' stroke-dasharray="2 4"'
        : "";
    const titleBits = [
      `${edge.source_name || edge.source_id} to ${edge.target_name || edge.target_id}`,
      relationshipKindLabel(edge.kind),
    ];
    if (edge.status) titleBits.push(String(edge.status));
    if (edge.confidence !== null && edge.confidence !== undefined) {
      titleBits.push(`confidence ${edge.confidence}`);
    }
    if (edge.note) titleBits.push(String(edge.note));
    if (Array.isArray(edge.evidence_ids) && edge.evidence_ids.length) {
      titleBits.push(`evidence ${edge.evidence_ids.join(", ")}`);
    }
    return `
      <g class="lc-edge" data-edge-id="${esc(edge.id)}" data-source-id="${esc(edge.source_id)}" data-target-id="${esc(edge.target_id)}" data-bend="${index}" role="button" tabindex="0" aria-label="${esc(titleBits.join(", "))}">
        <title>${esc(titleBits.join(", "))}</title>
        <path class="lc-edge-path" d="M ${geometry.sx.toFixed(1)} ${geometry.sy.toFixed(1)} Q ${geometry.cx.toFixed(1)} ${geometry.cy.toFixed(1)} ${geometry.tx.toFixed(1)} ${geometry.ty.toFixed(1)}" fill="none" stroke="${esc(themeColor("--diagram-edge", "#737986"))}" stroke-width="1.7"${dashed} marker-end="url(#lc-arrow)"></path>
        <rect class="lc-edge-label-bg" x="${(geometry.mx - labelWidth / 2).toFixed(1)}" y="${(geometry.my - 18).toFixed(1)}" width="${labelWidth.toFixed(1)}" height="17" rx="5" fill="${esc(themeColor("--diagram-edge-label-bg", "#0f1011"))}" fill-opacity="0.92"></rect>
        <text class="lc-edge-label" x="${geometry.mx.toFixed(1)}" y="${(geometry.my - 6).toFixed(1)}" text-anchor="middle" fill="${esc(themeColor("--diagram-edge-label", "#b6bbc4"))}" font-family="monospace" font-size="9">${esc(label)}</text>
      </g>
    `;
  }).join("");

  const ringPath = lcRoundedRectPath(-5, -5, DIAGRAM_CARD_W + 10, DIAGRAM_CARD_H + 10, 16);
  const nodeParts = nodes.map((node, index) => {
    const id = String(node.id);
    const position = positions[id] || { x: DIAGRAM_MARGIN_X, y: DIAGRAM_MARGIN_TOP };
    const type = diagramEntityType(node);
    const label = diagramEntityLabel(type);
    const color = diagramEntityColor(type);
    const shape = diagramMarkShape(type);
    const family = diagramMarkFamily(type);
    const name = String(node.name || node.label || id);
    const status = diagramStatus(node);
    const statusLabel = diagramStatusLabel(node);
    const statusColor = diagramStatusColor(status, color);
    const excluded = status === "excluded";
    const photoUrl = diagramPhotoUrl(node);
    const initials = diagramInitials(name);
    const fields = diagramCardFieldLines(node);
    const evidenceIds = Array.isArray(node.evidence_ids) ? node.evidence_ids.filter(Boolean) : [];
    const footerLeftBits = [statusLabel];
    if (node.confidence !== null && node.confidence !== undefined) {
      footerLeftBits.push(String(node.confidence));
    }
    const footerRight = evidenceIds.length ? `${evidenceIds.length} evidence` : "";
    const titleBits = [`${name}, ${family.label}, ${label}`, statusLabel];
    const ariaBits = [name, label, statusLabel];
    if (node.username) {
      const handle = String(node.username).trim();
      titleBits.push(`username ${handle.startsWith("@") ? handle : `@${handle}`}`);
    }
    ["email", "phone", "organization", "location"].forEach((key) => {
      if (node[key]) titleBits.push(`${key} ${node[key]}`);
    });
    if (Array.isArray(node.platforms) && node.platforms.length) {
      titleBits.push(`platforms ${node.platforms.join(", ")}`);
    }
    if (node.profile_url) titleBits.push(`profile ${node.profile_url}`);
    if (evidenceIds.length) {
      const evidenceLabel = `${evidenceIds.length} evidence`;
      titleBits.push(evidenceLabel);
      ariaBits.push(evidenceLabel);
      titleBits.push(`evidence ${evidenceIds.join(", ")}`);
    }
    if (node.notes) titleBits.push(String(node.notes));
    if (node.degree) titleBits.push(`${node.degree} link${Number(node.degree) === 1 ? "" : "s"}`);
    const avatar = diagramAvatarGeometry(node);
    const photoMarkup = photoUrl
      ? `<image class="lc-avatar-photo" data-lc-avatar="1" data-photo-url="${esc(photoUrl)}" x="${avatar.cx - avatar.r}" y="${avatar.cy - avatar.r}" width="${avatar.r * 2}" height="${avatar.r * 2}" opacity="0" preserveAspectRatio="xMidYMid slice" clip-path="url(#lc-photo-clip-${index})"></image>`
      : "";
    const hatchMarkup = excluded
      ? `<rect class="lc-hatch" x="0" y="0" width="${DIAGRAM_CARD_W}" height="${DIAGRAM_CARD_H}" rx="11" fill="url(#lc-hatch)"></rect>`
      : "";
    const excludedSlash = excluded
      ? `<line class="lc-excluded-slash" x1="14" y1="20" x2="${DIAGRAM_CARD_W - 14}" y2="${DIAGRAM_CARD_H - 16}" stroke="${esc(themeColor("--status-excluded", "#f08989"))}" stroke-width="1.2" stroke-opacity="0.65"></line>`
      : "";
    const statusRing = excluded
      ? ""
      : `<path class="lc-status-ring" d="${ringPath}" fill="none" stroke="${statusColor}"${lcStatusRingAttrs(status)}></path>`;
    const nameAttrs = status === "candidate"
      ? ' font-style="italic"'
      : excluded
        ? ' text-decoration="line-through"'
        : "";
    const fieldMarkup = fields.map((field, lineIndex) => `
      <text class="lc-field" x="14" y="${57 + lineIndex * 14}" fill="${esc(themeColor("--muted", "#a3a8b1"))}" font-family="monospace" font-size="9">${esc(field)}</text>
    `).join("");
    const initialsFont = Math.min(11, Math.max(8, avatar.r * 0.55)).toFixed(1);
    return `
      <g class="lc-node lc-status-${esc(status)}" data-node-id="${esc(id)}" data-entity-type="${esc(type)}" data-mark-shape="${esc(shape)}" data-mark-family="${esc(family.key)}" data-status="${esc(status)}" data-degree="${avatar.degree}" transform="translate(${position.x} ${position.y})" tabindex="0" role="button" aria-label="${esc(ariaBits.join(", "))}">
        <title>${esc(titleBits.join(", "))}</title>
        <rect class="lc-card" width="${DIAGRAM_CARD_W}" height="${DIAGRAM_CARD_H}" rx="11" fill="${esc(themeColor("--diagram-card", "#16171a"))}" stroke="${color}" stroke-opacity="0.55" stroke-width="1.4"></rect>
        ${hatchMarkup}
        ${diagramCardShapeMarkup(shape, color, 19, 15, 4.6)}
        <text class="lc-type" x="30" y="19" fill="${color}" font-family="monospace" font-size="9">${esc(label)}</text>
        <text class="lc-name" x="14" y="40" fill="${esc(themeColor("--text", "#eef0f2"))}" font-family="sans-serif" font-size="13" font-weight="600"${nameAttrs}>${esc(lcTruncate(name, 25))}</text>
        ${fieldMarkup}
        <line x1="14" y1="80" x2="${DIAGRAM_CARD_W - 14}" y2="80" stroke="${esc(themeColor("--diagram-divider", "#2b2e34"))}" stroke-width="1"></line>
        <text class="lc-footer" x="14" y="95" fill="${esc(themeColor("--faint", "#8f939c"))}" font-family="monospace" font-size="8.5">${esc(lcTruncate(footerLeftBits.join(", "), 24))}</text>
        ${footerRight ? `<text class="lc-footer" x="${DIAGRAM_CARD_W - 14}" y="95" text-anchor="end" fill="${esc(themeColor("--faint", "#8f939c"))}" font-family="monospace" font-size="8.5">${esc(footerRight)}</text>` : ""}
        <circle class="lc-avatar-bg" cx="${avatar.cx}" cy="${avatar.cy}" r="${avatar.r}" fill="${esc(themeColor("--diagram-avatar-bg", "#101114"))}" stroke="${color}" stroke-opacity="0.35" stroke-width="1"></circle>
        <text class="lc-avatar-initials" x="${avatar.cx}" y="${(avatar.cy + avatar.r * 0.34).toFixed(1)}" text-anchor="middle" fill="${color}" font-family="monospace" font-size="${initialsFont}" font-weight="700">${esc(initials)}</text>
        ${photoMarkup}
        ${statusRing}
        ${excludedSlash}
      </g>
    `;
  }).join("");

  const title = chart?.title || chart?.case_id || "Link chart";
  const summary = chart?.summary || {};
  return `
    <svg class="link-chart-svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" data-base-width="${width}" data-base-height="${height}" role="group" aria-label="Interactive identity link chart for ${esc(title)}. Use Tab to focus cards and relationships, Enter to inspect, and Escape to clear selection.">
      <defs>
        <marker id="lc-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="${esc(themeColor("--diagram-edge", "#737986"))}"></path>
        </marker>
        <pattern id="lc-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <line x1="0" y1="0" x2="0" y2="6" stroke="${esc(themeColor("--status-excluded", "#f08989"))}" stroke-width="1" stroke-opacity="0.5"></line>
        </pattern>
        ${clipDefs}
      </defs>
      <rect width="${width}" height="${height}" rx="14" fill="${esc(themeColor("--diagram-bg", "#121315"))}"></rect>
      <text x="20" y="32" fill="${esc(themeColor("--text", "#eef0f2"))}" font-family="sans-serif" font-size="16" font-weight="650">${esc(lcTruncate(title, 72))}</text>
      <text x="20" y="52" fill="${esc(themeColor("--faint", "#8f939c"))}" font-family="sans-serif" font-size="11">${esc(String(summary.entities || 0))} identities, ${esc(String(summary.relationships || 0))} relationships, ${esc(String((Number(summary.evidence_links) || 0) + (Number(summary.entity_evidence_links) || 0)))} evidence links</text>
      ${edgeParts}
      ${nodeParts}
    </svg>
  `;
}

function updateDiagramGeometry(svg, positions) {
  svg.querySelectorAll(".lc-node").forEach((node) => {
    const id = node.dataset.nodeId;
    const position = positions[id];
    if (position) node.setAttribute("transform", `translate(${position.x} ${position.y})`);
  });
  svg.querySelectorAll(".lc-edge").forEach((edge) => {
    const sourcePos = positions[edge.dataset.sourceId];
    const targetPos = positions[edge.dataset.targetId];
    if (!sourcePos || !targetPos) return;
    const index = Number(edge.dataset.bend) || 0;
    const geometry = lcEdgeGeometry(sourcePos, targetPos, index);
    const path = edge.querySelector("path");
    if (path) {
      path.setAttribute(
        "d",
        `M ${geometry.sx.toFixed(1)} ${geometry.sy.toFixed(1)} Q ${geometry.cx.toFixed(1)} ${geometry.cy.toFixed(1)} ${geometry.tx.toFixed(1)} ${geometry.ty.toFixed(1)}`
      );
    }
    const rect = edge.querySelector("rect");
    const text = edge.querySelector("text");
    const labelWidth = rect ? Number(rect.getAttribute("width")) : 80;
    if (rect) {
      rect.setAttribute("x", (geometry.mx - labelWidth / 2).toFixed(1));
      rect.setAttribute("y", (geometry.my - 18).toFixed(1));
    }
    if (text) {
      text.setAttribute("x", geometry.mx.toFixed(1));
      text.setAttribute("y", (geometry.my - 6).toFixed(1));
    }
  });
  updateDiagramFocusOverlay(svg);
}

function updateDiagramFocusOverlay(svg) {
  if (!svg) return;
  let overlay = svg.querySelector(".lc-focus-overlay");
  const selectedId = diagramUi.selectedNodeId;
  const positions = diagramUi.positions || {};
  const position = selectedId ? positions[String(selectedId)] : null;
  if (!selectedId || !position) {
    if (overlay) overlay.remove();
    return;
  }
  if (!overlay) {
    overlay = document.createElementNS("http://www.w3.org/2000/svg", "g");
    overlay.setAttribute("class", "lc-focus-overlay");
    overlay.setAttribute("pointer-events", "none");
    overlay.setAttribute("aria-hidden", "true");
    svg.appendChild(overlay);
  }
  const baseWidth = Number(svg.dataset.baseWidth) || diagramUi.baseWidth || 760;
  const baseHeight = Number(svg.dataset.baseHeight) || diagramUi.baseHeight || 430;
  const pad = 9;
  const arm = 14;
  const x = position.x - pad;
  const y = position.y - pad;
  const w = DIAGRAM_CARD_W + pad * 2;
  const h = DIAGRAM_CARD_H + pad * 2;
  const bracketPath = [
    `M ${x} ${y + arm} L ${x} ${y} L ${x + arm} ${y}`,
    `M ${x + w - arm} ${y} L ${x + w} ${y} L ${x + w} ${y + arm}`,
    `M ${x + w} ${y + h - arm} L ${x + w} ${y + h} L ${x + w - arm} ${y + h}`,
    `M ${x + arm} ${y + h} L ${x} ${y + h} L ${x} ${y + h - arm}`,
  ].join(" ");
  const cx = position.x + DIAGRAM_CARD_W / 2;
  const cy = position.y + DIAGRAM_CARD_H / 2;
  overlay.innerHTML = `
    <line class="lc-crosshair" x1="0" y1="${cy.toFixed(1)}" x2="${baseWidth}" y2="${cy.toFixed(1)}"></line>
    <line class="lc-crosshair" x1="${cx.toFixed(1)}" y1="0" x2="${cx.toFixed(1)}" y2="${baseHeight}"></line>
    <path class="lc-brackets" d="${bracketPath}"></path>
  `;
}

function diagramStatusSwatchSvg(status, color) {
  const stroke = esc(color);
  let inner = "";
  if (status === "excluded") {
    inner = `<rect x="1.5" y="1.5" width="11" height="11" rx="3" fill="none" stroke="${stroke}" stroke-width="1" stroke-dasharray="1.5 1.5"></rect><line x1="3" y1="11" x2="11" y2="3" stroke="${stroke}" stroke-width="1.2"></line>`;
  } else if (status === "open") {
    inner = `<rect x="1.5" y="1.5" width="11" height="11" rx="3" fill="none" stroke="${stroke}" stroke-width="1.7" pathLength="100" stroke-dasharray="0 9 82 9"></rect>`;
  } else if (status === "candidate") {
    inner = `<rect x="1.5" y="1.5" width="11" height="11" rx="3" fill="none" stroke="${stroke}" stroke-width="1.6" stroke-dasharray="2.2 2"></rect>`;
  } else if (status === "probable") {
    inner = `<rect x="1.5" y="1.5" width="11" height="11" rx="3" fill="none" stroke="${stroke}" stroke-width="1.3"></rect>`;
  } else {
    inner = `<rect x="1.5" y="1.5" width="11" height="11" rx="3" fill="none" stroke="${stroke}" stroke-width="1.8"></rect>`;
  }
  return `<svg class="identity-ring-swatch-svg" width="14" height="14" viewBox="0 0 14 14" aria-hidden="true" focusable="false">${inner}</svg>`;
}

function diagramLegendMarkup(chart) {
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const presentTypes = [...new Set(nodes.map((node) => diagramEntityType(node)))];
  const orderedTypes = [
    ...DIAGRAM_ENTITY_TYPES.filter((type) => presentTypes.includes(type)),
    ...presentTypes.filter((type) => !DIAGRAM_ENTITY_TYPES.includes(type)),
  ];
  const typeItems = orderedTypes.map((type) => `
    <span class="identity-legend-item">${diagramShapeSvg(diagramMarkShape(type), diagramEntityColor(type), 11)}${esc(diagramEntityLabel(type))}</span>
  `).join("");
  const statusItems = DIAGRAM_STATUSES.map((status) => `
    <span class="identity-legend-item">${diagramStatusSwatchSvg(status, diagramStatusColor(status))}${esc(DIAGRAM_STATUS_LABELS[status])}</span>
  `).join("");
  return `
    <div class="identity-legend-group">${typeItems || `<span class="muted small">No identity types yet</span>`}</div>
    <div class="identity-legend-group identity-legend-statuses">
      <span class="identity-legend-title">Status ring</span>
      ${statusItems}
    </div>
  `;
}

function diagramRelationshipCards(chart) {
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  if (!edges.length) {
    return `<div class="empty-note">No relationships yet.</div>`;
  }
  return `
    <div class="diagram-relationship-list">
      ${edges.map((edge) => {
        const evidence = Array.isArray(edge.evidence) ? edge.evidence : [];
        const status = diagramRelationshipStatusMarkup(edge.status);
        const confidence = edge.confidence !== null && edge.confidence !== undefined
          ? `<span class="muted small">confidence ${esc(edge.confidence)}</span>`
          : "";
        return `
          <div class="diagram-relationship-card" data-diagram-rel="${esc(edge.id)}" tabindex="0" role="button" aria-label="Inspect relationship ${esc(lcTruncate(String(edge.note || relationshipKindLabel(edge.kind)), 60))} between ${esc(edge.source_name || edge.source_id)} and ${esc(edge.target_name || edge.target_id)}">
            <div class="diagram-rel-head">
              <span class="diagram-rel-nodes">${esc(edge.source_name || edge.source_id)} <span class="muted">to</span> ${esc(edge.target_name || edge.target_id)}</span>
              <span class="muted small">${esc(relationshipKindLabel(edge.kind))}</span>
              ${status}${confidence}
            </div>
            ${edge.note ? `<div class="muted small diagram-rel-note">${esc(edge.note)}</div>` : ""}
            ${evidence.length ? `
              <div class="row wrap gap-sm diagram-rel-evidence">
                ${evidence.map((ev) => `<button type="button" class="chip-link" data-diagram-evidence="${esc(ev.id)}">${esc(ev.id)}</button>`).join("")}
              </div>` : ""}
            <div class="mono small muted">${esc(edge.id)}</div>
          </div>
        `;
      }).join("")}
    </div>
  `;
}

function diagramIdentityAvatarMarkup(node, sizeClass = "") {
  const name = node?.name || node?.label || node?.id || "?";
  const photoUrl = diagramPhotoUrl(node);
  return `
    <div class="identity-avatar ${esc(sizeClass)}" aria-hidden="true">
      <span class="identity-avatar-initials">${esc(diagramInitials(name))}</span>
      ${photoUrl ? `<img data-identity-photo data-photo-url="${esc(photoUrl)}" alt="" loading="lazy" hidden>` : ""}
    </div>
  `;
}

function bindIdentityPhotoFallbacks(root) {
  if (!root) return;
  hydrateProxiedPhotos(root);
}

function diagramEvidenceItemMarkup(item, evidenceId) {
  const sourceUrl = String(item?.source_url || "");
  const href = safeUrl(sourceUrl);
  const metaBits = [];
  if (item?.parser_version) metaBits.push(String(item.parser_version));
  if (item?.retrieved_at) metaBits.push(fmtTime(item.retrieved_at));
  return `
    <div class="identity-evidence-item">
      <div class="row wrap gap-sm identity-evidence-head">
        <span class="mono small">${esc(evidenceId)}</span>
        <button type="button" class="chip-link" data-inspector-evidence="${esc(evidenceId)}">Open evidence</button>
      </div>
      ${sourceUrl ? `<div class="muted small identity-evidence-source">${href ? externalAnchor(href, lcTruncate(sourceUrl, 54), "identity-evidence-link") : esc(lcTruncate(sourceUrl, 60))}</div>` : ""}
      ${metaBits.length ? `<div class="mono muted small identity-evidence-meta">${esc(metaBits.join(", "))}</div>` : ""}
    </div>
  `;
}

function renderDiagramInspector() {
  const container = document.getElementById("diagram-inspector");
  if (!container) return;
  const chart = state.diagram;
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  const nodeById = new Map(nodes.map((node) => [String(node.id), node]));
  const edgeById = new Map(edges.map((edge) => [String(edge.id), edge]));
  let html = "";
  if (diagramUi.selectedNodeId && nodeById.has(String(diagramUi.selectedNodeId))) {
    const node = nodeById.get(String(diagramUi.selectedNodeId));
    const type = diagramEntityType(node);
    const family = diagramMarkFamily(type);
    const shapeSvg = diagramShapeSvg(diagramMarkShape(type), diagramEntityColor(type), 12);
    const status = diagramStatus(node);
    const pairs = diagramIdentityPairs(node);
    const identifiers = Array.isArray(node.identifiers) ? node.identifiers.filter(Boolean) : [];
    const evidenceIds = Array.isArray(node.evidence_ids) ? node.evidence_ids.filter(Boolean) : [];
    const evidenceItems = Array.isArray(node.evidence) ? node.evidence : [];
    const relationships = edges.filter(
      (edge) => String(edge.source_id) === String(node.id) || String(edge.target_id) === String(node.id)
    );
    const profileUrl = safeUrl(node.profile_url);
    const photoUrl = diagramPhotoUrl(node);
    const tallPhoto = ["person", "profile", "photo"].includes(type);
    const hero = photoUrl
      ? `<div class="identity-inspector-hero ${tallPhoto ? "is-portrait" : ""}"><img data-identity-photo data-photo-url="${esc(photoUrl)}" alt="" loading="lazy" hidden></div>`
      : "";
    html = `
      <div class="identity-inspector-head">
        ${diagramIdentityAvatarMarkup(node, "identity-avatar-lg")}
        <div class="identity-inspector-title">
          <div class="identity-inspector-family">${shapeSvg}<span>${esc(family.label)}, ${esc(diagramEntityLabel(type))}</span></div>
          <h3>${esc(node.name || node.label || node.id)}</h3>
          <div class="row wrap gap-sm">
            ${diagramIdentityStatusMarkup(node)}
            ${node.confidence !== null && node.confidence !== undefined ? `<span class="muted small">confidence ${esc(node.confidence)}</span>` : ""}
            ${node.degree ? `<span class="muted small">${esc(node.degree)} link${Number(node.degree) === 1 ? "" : "s"}</span>` : ""}
          </div>
        </div>
      </div>
      ${hero}
      ${profileUrl ? `<div class="identity-inspector-link">${externalAnchor(profileUrl, diagramUrlHost(profileUrl) || profileUrl, "identity-profile-link")}</div>` : ""}
      <div class="identity-inspector-actions">
        ${canWrite() ? `
        <button type="button" class="btn btn-ghost btn-sm" data-inspector-edit-entity="${esc(node.id)}">Edit</button>
        <button type="button" class="btn btn-ghost btn-sm" data-inspector-merge-entity="${esc(node.id)}">Merge duplicate</button>
        <button type="button" class="btn btn-danger btn-sm" data-inspector-delete-entity="${esc(node.id)}">Delete</button>
        ` : ""}
        <button type="button" class="btn btn-ghost btn-sm" data-inspector-copy-brief>Copy AI brief</button>
        <button type="button" class="btn btn-ghost btn-sm" data-inspector-dossier>Open dossier</button>
      </div>
      ${pairs.length ? `
        <div class="identity-facts">
          ${pairs.map((pair) => {
            const isUrl = pair.label === "Profile URL" || pair.label === "Photo URL";
            const valueHtml = isUrl
              ? externalAnchor(pair.value, lcTruncate(pair.value, 38), "identity-fact-link")
              : esc(pair.value);
            return `<div class="identity-fact"><span class="lbl">${esc(pair.label)}</span><span class="val">${valueHtml}</span></div>`;
          }).join("")}
        </div>
      ` : `<div class="empty-note">No identity fields yet.</div>`}
      ${identifiers.length ? `
        <div class="identity-inspector-section">
          <div class="identity-section-title">Identifiers</div>
          <div class="row wrap gap-sm">${identifiers.map((item) => `<span class="mono small">${esc(item)}</span>`).join("")}</div>
        </div>
      ` : ""}
      ${node.notes ? `
        <div class="identity-inspector-section">
          <div class="identity-section-title">Notes</div>
          <p class="muted small identity-notes">${esc(node.notes)}</p>
        </div>
      ` : ""}
      <div class="identity-inspector-section">
        <div class="identity-section-title">Evidence <span class="count">${evidenceIds.length}</span></div>
        ${evidenceIds.length ? `
          <div class="stack">
            ${evidenceIds.map((evidenceId) => {
              const item = evidenceItems.find((ev) => String(ev.id) === String(evidenceId)) || { id: evidenceId };
              return diagramEvidenceItemMarkup(item, evidenceId);
            }).join("")}
          </div>
        ` : `<div class="empty-note">No evidence linked to this identity yet.</div>`}
      </div>
      <div class="identity-inspector-section">
        <div class="identity-section-title">Relationships <span class="count">${relationships.length}</span></div>
        ${relationships.length ? `
          <div class="stack">
            ${relationships.map((edge) => `
              <button type="button" class="identity-rel-item" data-inspector-edge="${esc(edge.id)}">
                <span class="identity-rel-endpoints">${esc(edge.source_name || edge.source_id)} <span class="muted">to</span> ${esc(edge.target_name || edge.target_id)}</span>
                <span class="identity-rel-meta">${esc(relationshipKindLabel(edge.kind))}${edge.status ? `, ${esc(humanizeStatusLabel(edge.status))}` : ""}${edge.confidence !== null && edge.confidence !== undefined ? `, ${esc(edge.confidence)}` : ""}</span>
              </button>
            `).join("")}
          </div>
        ` : `<div class="empty-note">No relationships yet.</div>`}
      </div>
      <div class="mono muted small identity-node-id">${esc(node.id)}</div>
    `;
  } else if (diagramUi.selectedEdgeId && edgeById.has(String(diagramUi.selectedEdgeId))) {
    const edge = edgeById.get(String(diagramUi.selectedEdgeId));
    const source = nodeById.get(String(edge.source_id));
    const target = nodeById.get(String(edge.target_id));
    const evidenceItems = Array.isArray(edge.evidence) ? edge.evidence : [];
    const evidenceIds = Array.isArray(edge.evidence_ids) ? edge.evidence_ids : [];
    html = `
      <div class="identity-inspector-head identity-inspector-head-edge">
        <div class="identity-inspector-title">
          <h3>${esc(relationshipKindLabel(edge.kind))}</h3>
          <div class="row wrap gap-sm">
            ${diagramRelationshipStatusMarkup(edge.status)}
            ${edge.confidence !== null && edge.confidence !== undefined ? `<span class="muted small">confidence ${esc(edge.confidence)}</span>` : ""}
          </div>
        </div>
      </div>
      <div class="identity-inspector-actions">
        <button type="button" class="btn btn-ghost btn-sm" data-inspector-copy-brief>Copy AI brief</button>
        <button type="button" class="btn btn-ghost btn-sm" data-inspector-dossier>Open dossier</button>
      </div>
      <div class="identity-edge-endpoints">
        <button type="button" class="identity-endpoint-btn" data-inspector-node="${esc(edge.source_id)}">
          ${diagramIdentityAvatarMarkup(source, "identity-avatar-sm")}
          <span><span class="lbl">Source</span><span class="val">${esc(edge.source_name || edge.source_id)}</span></span>
        </button>
        <div class="identity-edge-arrow muted">to</div>
        <button type="button" class="identity-endpoint-btn" data-inspector-node="${esc(edge.target_id)}">
          ${diagramIdentityAvatarMarkup(target, "identity-avatar-sm")}
          <span><span class="lbl">Target</span><span class="val">${esc(edge.target_name || edge.target_id)}</span></span>
        </button>
      </div>
      ${edge.note ? `
        <div class="identity-inspector-section">
          <div class="identity-section-title">Analyst note</div>
          <p class="muted small identity-notes">${esc(edge.note)}</p>
        </div>
      ` : ""}
      <div class="identity-inspector-section">
        <div class="identity-section-title">Evidence <span class="count">${evidenceIds.length}</span></div>
        ${evidenceIds.length ? `
          <div class="stack">
            ${evidenceIds.map((evidenceId) => {
              const item = evidenceItems.find((ev) => String(ev.id) === String(evidenceId)) || { id: evidenceId };
              return diagramEvidenceItemMarkup(item, evidenceId);
            }).join("")}
          </div>
        ` : `<div class="empty-note">No evidence linked to this relationship.</div>`}
      </div>
      <div class="mono muted small identity-node-id">${esc(edge.id)}</div>
    `;
  } else {
    const identityList = nodes.slice(0, 10).map((node) => `
      <button type="button" class="identity-mini-item" data-inspector-node="${esc(node.id)}">
        ${diagramIdentityAvatarMarkup(node, "identity-avatar-sm")}
        <span class="identity-mini-text">
          <span class="identity-mini-name">${esc(node.name || node.label || node.id)}</span>
          <span class="muted small">${esc(diagramEntityLabel(diagramEntityType(node)))}${node.status ? `, ${esc(diagramStatusLabel(node))}` : ""}</span>
        </span>
      </button>
    `).join("");
    html = `
      <div class="identity-inspector-head">
        <div class="identity-inspector-title">
          <h3>${esc(chart?.title || "Link chart")}</h3>
        </div>
      </div>
      <div class="identity-inspector-actions">
        <button type="button" class="btn btn-ghost btn-sm" data-inspector-copy-brief>Copy AI brief</button>
        <button type="button" class="btn btn-ghost btn-sm" data-inspector-dossier>Open dossier</button>
      </div>
      <div class="identity-overview-stats">
        <div><span class="identity-overview-value">${esc(nodes.length)}</span><span class="lbl">identities</span></div>
        <div><span class="identity-overview-value">${esc(edges.length)}</span><span class="lbl">relationships</span></div>
        <div><span class="identity-overview-value">${esc(nodes.reduce((sum, node) => sum + (Array.isArray(node.evidence_ids) ? node.evidence_ids.length : 0), 0) + edges.reduce((sum, edge) => sum + (Array.isArray(edge.evidence_ids) ? edge.evidence_ids.length : 0), 0))}</span><span class="lbl">evidence links</span></div>
      </div>
      <div class="empty-note">Select an identity or relationship to inspect it.</div>
      ${identityList ? `
        <div class="identity-inspector-section">
          <div class="identity-section-title">Identities <span class="count">${esc(nodes.length)}</span></div>
          <div class="identity-mini-list">${identityList}</div>
          ${nodes.length > 10 ? `<div class="muted small">+${esc(nodes.length - 10)} more in the chart</div>` : ""}
        </div>
      ` : ""}
    `;
  }
  container.innerHTML = html;
  bindIdentityPhotoFallbacks(container);
  container.querySelectorAll("[data-inspector-evidence]").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab("evidence");
      selectEvidence(btn.dataset.inspectorEvidence);
    });
  });
  container.querySelectorAll("[data-inspector-node]").forEach((btn) => {
    btn.addEventListener("click", () => openDiagramNode(btn.dataset.inspectorNode));
  });
  container.querySelectorAll("[data-inspector-edge]").forEach((btn) => {
    btn.addEventListener("click", () => openDiagramEdge(btn.dataset.inspectorEdge));
  });
  container.querySelectorAll("[data-inspector-dossier]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab("dossier"));
  });
  container.querySelectorAll("[data-inspector-copy-brief]").forEach((btn) => {
    btn.addEventListener("click", copyDiagramAiBrief);
  });
  container.querySelectorAll("[data-inspector-edit-entity]").forEach((btn) => {
    btn.addEventListener("click", () => openEditEntityModal(btn.dataset.inspectorEditEntity));
  });
  container.querySelectorAll("[data-inspector-merge-entity]").forEach((btn) => {
    btn.addEventListener("click", () => openMergeEntityModal(btn.dataset.inspectorMergeEntity));
  });
  container.querySelectorAll("[data-inspector-delete-entity]").forEach((btn) => {
    btn.addEventListener("click", () => openDeleteEntityModal(btn.dataset.inspectorDeleteEntity));
  });
}

function applyDiagramSelection() {
  const svg = document.querySelector("#diagram-body .link-chart-svg");
  if (!svg) return;
  const selectedNode = diagramUi.selectedNodeId ? String(diagramUi.selectedNodeId) : "";
  const selectedEdge = diagramUi.selectedEdgeId ? String(diagramUi.selectedEdgeId) : "";
  const relatedNodes = new Set();
  const relatedEdges = new Set();
  if (selectedNode) {
    relatedNodes.add(selectedNode);
    svg.querySelectorAll(".lc-edge").forEach((edge) => {
      if (edge.dataset.sourceId === selectedNode || edge.dataset.targetId === selectedNode) {
        relatedEdges.add(edge.dataset.edgeId);
        relatedNodes.add(edge.dataset.sourceId);
        relatedNodes.add(edge.dataset.targetId);
      }
    });
  } else if (selectedEdge) {
    const edge = svg.querySelector(`.lc-edge[data-edge-id="${CSS.escape(selectedEdge)}"]`);
    if (edge) {
      relatedEdges.add(selectedEdge);
      relatedNodes.add(edge.dataset.sourceId);
      relatedNodes.add(edge.dataset.targetId);
    }
  }
  const hasFocus = Boolean(selectedNode || selectedEdge);
  svg.classList.toggle("has-focus", hasFocus);
  svg.querySelectorAll(".lc-node").forEach((node) => {
    const id = node.dataset.nodeId;
    node.classList.toggle("is-selected", Boolean(selectedNode) && id === selectedNode);
    node.classList.toggle("is-connected", relatedNodes.has(id) && id !== selectedNode);
    node.classList.toggle("is-focus-dim", hasFocus && !relatedNodes.has(id));
  });
  svg.querySelectorAll(".lc-edge").forEach((edge) => {
    const id = edge.dataset.edgeId;
    edge.classList.toggle("is-selected", Boolean(selectedEdge) && id === selectedEdge);
    edge.classList.toggle("is-connected", relatedEdges.has(id) && id !== selectedEdge);
    edge.classList.toggle("is-focus-dim", hasFocus && !relatedEdges.has(id));
  });
  updateDiagramFocusOverlay(svg);
}

function applyDiagramFilters() {
  const svg = document.querySelector("#diagram-body .link-chart-svg");
  const chart = state.diagram;
  if (!svg || !chart) return;
  const query = String(diagramUi.search || "").trim().toLowerCase();
  const typeFilter = diagramUi.typeFilter || "all";
  const statusFilter = diagramUi.statusFilter || "all";
  const active = Boolean(query) || typeFilter !== "all" || statusFilter !== "all";
  const visibleIds = new Set();
  svg.querySelectorAll(".lc-node").forEach((nodeEl) => {
    const id = nodeEl.dataset.nodeId;
    const node = (chart.nodes || []).find((item) => String(item.id) === String(id));
    const matches = Boolean(node)
      && (!query || diagramSearchText(node).includes(query))
      && (typeFilter === "all" || diagramEntityType(node) === typeFilter)
      && (statusFilter === "all" || diagramStatus(node) === statusFilter);
    if (matches) visibleIds.add(String(id));
    nodeEl.classList.toggle("is-filter-hidden", active && !matches);
  });
  svg.querySelectorAll(".lc-edge").forEach((edgeEl) => {
    const sourceVisible = visibleIds.has(String(edgeEl.dataset.sourceId));
    const targetVisible = visibleIds.has(String(edgeEl.dataset.targetId));
    edgeEl.classList.toggle("is-filter-hidden", active && !(sourceVisible && targetVisible));
  });
  const emptyNote = document.getElementById("diagram-filter-empty");
  if (emptyNote) emptyNote.classList.toggle("hidden", !active || visibleIds.size > 0);
  const stats = document.getElementById("diagram-stats");
  if (stats) {
    const nodes = Array.isArray(chart.nodes) ? chart.nodes : [];
    const edges = Array.isArray(chart.edges) ? chart.edges : [];
    stats.textContent = active
      ? `${visibleIds.size} of ${nodes.length} identities shown, ${edges.length} relationships`
      : `${nodes.length} identities, ${edges.length} relationships`;
  }
}

function applyDiagramZoom() {
  const svg = document.querySelector("#diagram-body .link-chart-svg");
  if (!svg) return;
  const baseWidth = Number(svg.dataset.baseWidth) || diagramUi.baseWidth;
  const baseHeight = Number(svg.dataset.baseHeight) || diagramUi.baseHeight;
  diagramUi.baseWidth = baseWidth;
  diagramUi.baseHeight = baseHeight;
  const zoom = Math.min(2.4, Math.max(0.4, Number(diagramUi.zoom) || 1));
  diagramUi.zoom = zoom;
  svg.style.width = `${Math.round(baseWidth * zoom)}px`;
  svg.style.height = `${Math.round(baseHeight * zoom)}px`;
  const label = document.getElementById("diagram-zoom-label");
  if (label) label.textContent = `${Math.round(zoom * 100)}%`;
  const zoomIn = document.getElementById("diagram-zoom-in-btn");
  if (zoomIn) zoomIn.disabled = zoom >= 2.4 - 1e-6;
  const zoomOut = document.getElementById("diagram-zoom-out-btn");
  if (zoomOut) zoomOut.disabled = zoom <= 0.4 + 1e-6;
}

function fitDiagramToView() {
  const wrap = document.querySelector("#diagram-body .link-chart-wrap");
  const svg = document.querySelector("#diagram-body .link-chart-svg");
  if (!wrap || !svg) return false;
  if (!wrap.clientWidth || !wrap.clientHeight) return false;
  const baseWidth = Number(svg.dataset.baseWidth) || diagramUi.baseWidth || 760;
  const baseHeight = Number(svg.dataset.baseHeight) || diagramUi.baseHeight || 430;
  const availableWidth = Math.max(220, wrap.clientWidth - 22);
  const availableHeight = Math.max(200, wrap.clientHeight - 22);
  diagramUi.zoom = Math.min(
    1.15,
    Math.max(0.35, Math.min(availableWidth / baseWidth, availableHeight / baseHeight))
  );
  applyDiagramZoom();
  const maxScrollX = Math.max(0, wrap.scrollWidth - wrap.clientWidth);
  const maxScrollY = Math.max(0, wrap.scrollHeight - wrap.clientHeight);
  wrap.scrollLeft = maxScrollX / 2;
  wrap.scrollTop = maxScrollY / 2;
  return true;
}

function fitDiagramToWidth() {
  return fitDiagramToView();
}

function syncDiagramControls() {
  const search = document.getElementById("diagram-search-input");
  if (search && search.value !== diagramUi.search) search.value = diagramUi.search;
  const typeFilter = document.getElementById("diagram-type-filter");
  if (typeFilter) typeFilter.value = diagramUi.typeFilter;
  const statusFilter = document.getElementById("diagram-status-filter");
  if (statusFilter) statusFilter.value = diagramUi.statusFilter;
  const zoomLabel = document.getElementById("diagram-zoom-label");
  if (zoomLabel) zoomLabel.textContent = `${Math.round((Number(diagramUi.zoom) || 1) * 100)}%`;
}

function populateDiagramFilterControls() {
  const typeFilter = document.getElementById("diagram-type-filter");
  if (typeFilter && !typeFilter.dataset.populated) {
    typeFilter.innerHTML = `<option value="all">All identity types</option>${DIAGRAM_ENTITY_TYPES.map((type) => `<option value="${esc(type)}">${esc(DIAGRAM_ENTITY_LABELS[type] || type)}</option>`).join("")}`;
    typeFilter.dataset.populated = "1";
  }
  const statusFilter = document.getElementById("diagram-status-filter");
  if (statusFilter && !statusFilter.dataset.populated) {
    statusFilter.innerHTML = `<option value="all">All statuses</option>${DIAGRAM_STATUSES.map((status) => `<option value="${esc(status)}">${esc(DIAGRAM_STATUS_LABELS[status])}</option>`).join("")}<option value="unrated">Unrated</option>`;
    statusFilter.dataset.populated = "1";
  }
}

let diagramHoverIndex = null;
let diagramHoverState = {
  svg: null,
  hoveredNodes: new Set(),
  neighborNodes: new Set(),
  hoveredEdges: new Set(),
  edgeFocus: new Set(),
  dimNodes: new Set(),
  dimEdges: new Set(),
};

function buildDiagramHoverIndex(svg) {
  const nodes = new Map();
  const edges = new Map();
  const incident = new Map();
  const addIncident = (nodeId, edgeEl) => {
    const key = String(nodeId || "");
    if (!key) return;
    let list = incident.get(key);
    if (!list) {
      list = [];
      incident.set(key, list);
    }
    if (!list.includes(edgeEl)) list.push(edgeEl);
  };
  svg.querySelectorAll(".lc-node").forEach((nodeEl) => {
    nodes.set(String(nodeEl.dataset.nodeId || ""), nodeEl);
  });
  svg.querySelectorAll(".lc-edge").forEach((edgeEl) => {
    edges.set(String(edgeEl.dataset.edgeId || ""), edgeEl);
    addIncident(edgeEl.dataset.sourceId, edgeEl);
    addIncident(edgeEl.dataset.targetId, edgeEl);
  });
  return { svg, nodes, edges, incident };
}

function getDiagramHoverIndex(svg) {
  if (!diagramHoverIndex || diagramHoverIndex.svg !== svg) {
    diagramHoverIndex = buildDiagramHoverIndex(svg);
  }
  return diagramHoverIndex;
}

function syncHoverClassSet(previous, next, className) {
  previous.forEach((element) => {
    if (!next.has(element)) element.classList.remove(className);
  });
  next.forEach((element) => {
    if (!previous.has(element)) element.classList.add(className);
  });
}

function resetDiagramHoverState(svg) {
  diagramHoverState = {
    svg,
    hoveredNodes: new Set(),
    neighborNodes: new Set(),
    hoveredEdges: new Set(),
    edgeFocus: new Set(),
    dimNodes: new Set(),
    dimEdges: new Set(),
  };
  if (svg) svg.classList.remove("has-hover-focus");
}

function setDiagramHover(target) {
  const svg = document.querySelector("#diagram-body .link-chart-svg");
  if (!svg) return;
  if (diagramHoverState.svg !== svg) resetDiagramHoverState(svg);
  const index = getDiagramHoverIndex(svg);
  const rawEdge = target ? (typeof target.closest === "function" ? target.closest(".lc-edge") : null) : null;
  const rawNode = !rawEdge && target ? (typeof target.closest === "function" ? target.closest(".lc-node") : null) : null;
  const edge = rawEdge ? index.edges.get(String(rawEdge.dataset.edgeId || "")) || null : null;
  const node = rawNode ? index.nodes.get(String(rawNode.dataset.nodeId || "")) || null : null;
  const element = edge || node;
  const previous = diagramHoverState;
  if (element && previous.lastElement === element) return;
  if (!element && !previous.lastElement) return;
  const hoveredNodes = new Set();
  const neighborNodes = new Set();
  const hoveredEdges = new Set();
  const edgeFocus = new Set();
  const dimNodes = new Set();
  const dimEdges = new Set();
  if (element) {
    const focusNodes = new Set();
    const focusEdges = new Set();
    if (edge) {
      hoveredEdges.add(edge);
      const edgeId = String(edge.dataset.edgeId || "");
      focusEdges.add(edgeId);
      focusNodes.add(String(edge.dataset.sourceId || ""));
      focusNodes.add(String(edge.dataset.targetId || ""));
    } else if (node) {
      hoveredNodes.add(node);
      const nodeId = String(node.dataset.nodeId || "");
      focusNodes.add(nodeId);
      (index.incident.get(nodeId) || []).forEach((edgeEl) => {
        const edgeId = String(edgeEl.dataset.edgeId || "");
        focusEdges.add(edgeId);
        focusNodes.add(String(edgeEl.dataset.sourceId || ""));
        focusNodes.add(String(edgeEl.dataset.targetId || ""));
      });
    }
    index.nodes.forEach((nodeEl, id) => {
      if (focusNodes.has(id)) {
        if (!hoveredNodes.has(nodeEl)) neighborNodes.add(nodeEl);
      } else {
        dimNodes.add(nodeEl);
      }
    });
    index.edges.forEach((edgeEl, id) => {
      if (focusEdges.has(id)) {
        if (!hoveredEdges.has(edgeEl)) edgeFocus.add(edgeEl);
      } else {
        dimEdges.add(edgeEl);
      }
    });
  }
  syncHoverClassSet(previous.hoveredNodes, hoveredNodes, "is-hovered");
  syncHoverClassSet(previous.neighborNodes, neighborNodes, "is-hover-neighbor");
  syncHoverClassSet(previous.hoveredEdges, hoveredEdges, "is-hovered");
  syncHoverClassSet(previous.edgeFocus, edgeFocus, "is-hover-edge");
  syncHoverClassSet(previous.dimNodes, dimNodes, "is-hover-dim");
  syncHoverClassSet(previous.dimEdges, dimEdges, "is-hover-dim");
  svg.classList.toggle("has-hover-focus", Boolean(element));
  diagramHoverState = {
    svg,
    lastElement: element,
    hoveredNodes,
    neighborNodes,
    hoveredEdges,
    edgeFocus,
    dimNodes,
    dimEdges,
  };
}

function bindDiagramInteractions(container) {
  const svg = container.querySelector(".link-chart-svg");
  const wrap = container.querySelector(".link-chart-wrap");
  if (!svg || !wrap) return;
  const { positions, width, height } = resolveDiagramPositions(state.diagram);
  let clickSuppressed = false;
  svg.addEventListener("pointerdown", (event) => {
    const node = event.target.closest(".lc-node");
    if (!node || event.button > 0) {
      if (!node && event.button === 0 && !event.target.closest(".lc-edge")) {
        startDiagramPan(event, wrap, svg);
      }
      return;
    }
    const nodeId = node.dataset.nodeId;
    const startPos = positions[nodeId];
    if (!startPos) return;
    event.preventDefault();
    const svgRect = svg.getBoundingClientRect();
    const scale = svgRect.width > 0 ? width / svgRect.width : 1;
    if (event.pointerType === "mouse" && event.button !== 0) return;
    const startX = event.clientX;
    const startY = event.clientY;
    let moved = false;
    let moveFrame = 0;
    const flushGeometry = () => {
      if (moveFrame) {
        cancelAnimationFrame(moveFrame);
        moveFrame = 0;
      }
      updateDiagramGeometry(svg, positions);
    };
    const onMove = (moveEvent) => {
      const dx = (moveEvent.clientX - startX) * scale;
      const dy = (moveEvent.clientY - startY) * scale;
      if (Math.abs(dx) + Math.abs(dy) > 3) moved = true;
      positions[nodeId] = {
        x: Math.min(Math.max(startPos.x + dx, 8), width - DIAGRAM_CARD_W - 8),
        y: Math.min(Math.max(startPos.y + dy, 8), height - DIAGRAM_CARD_H - 8),
      };
      if (moveFrame) return;
      moveFrame = requestAnimationFrame(() => {
        moveFrame = 0;
        updateDiagramGeometry(svg, positions);
      });
    };
    const onUp = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      if (moved) {
        flushGeometry();
        saveDiagramPositions(state.activeCaseId, positions);
        clickSuppressed = true;
        window.setTimeout(() => { clickSuppressed = false; }, 0);
      } else if (moveFrame) {
        cancelAnimationFrame(moveFrame);
        moveFrame = 0;
      }
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    window.addEventListener("pointerup", onUp, { passive: true });
    window.addEventListener("pointercancel", onUp, { passive: true });
  });
  svg.addEventListener("click", (event) => {
    if (clickSuppressed) return;
    const edge = event.target.closest(".lc-edge");
    if (edge) {
      openDiagramEdge(edge.dataset.edgeId);
      return;
    }
    const node = event.target.closest(".lc-node");
    if (node) openDiagramNode(node.dataset.nodeId);
  });
  svg.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      if (!diagramUi.selectedNodeId && !diagramUi.selectedEdgeId) return;
      event.preventDefault();
      diagramUi.selectedNodeId = null;
      diagramUi.selectedEdgeId = null;
      applyDiagramSelection();
      renderDiagramInspector();
      return;
    }
    if (event.key !== "Enter" && event.key !== " ") return;
    const edge = event.target.closest(".lc-edge");
    if (edge) {
      event.preventDefault();
      openDiagramEdge(edge.dataset.edgeId);
      return;
    }
    const node = event.target.closest(".lc-node");
    if (!node) return;
    event.preventDefault();
    openDiagramNode(node.dataset.nodeId);
  });
  let hoverFrame = 0;
  let pendingHoverTarget = null;
  const queueHover = (target) => {
    pendingHoverTarget = target;
    if (hoverFrame) return;
    hoverFrame = requestAnimationFrame(() => {
      hoverFrame = 0;
      const next = pendingHoverTarget;
      pendingHoverTarget = null;
      setDiagramHover(next);
    });
  };
  svg.addEventListener("pointerover", (event) => queueHover(event.target));
  svg.addEventListener("pointerleave", () => {
    if (hoverFrame) {
      cancelAnimationFrame(hoverFrame);
      hoverFrame = 0;
    }
    pendingHoverTarget = null;
    setDiagramHover(null);
  });
  wrap.addEventListener("wheel", (event) => {
    if (event.shiftKey && !event.ctrlKey && !event.metaKey) return;
    event.preventDefault();
    const rect = wrap.getBoundingClientRect();
    const mx = event.clientX - rect.left;
    const my = event.clientY - rect.top;
    const oldZoom = Number(diagramUi.zoom) || 1;
    const factor = event.deltaY < 0 ? 1.1 : 1 / 1.1;
    const newZoom = Math.min(2.4, Math.max(0.4, oldZoom * factor));
    if (newZoom === oldZoom) return;
    const worldX = (wrap.scrollLeft + mx) / oldZoom;
    const worldY = (wrap.scrollTop + my) / oldZoom;
    diagramUi.zoom = newZoom;
    applyDiagramZoom();
    wrap.scrollLeft = worldX * newZoom - mx;
    wrap.scrollTop = worldY * newZoom - my;
  }, { passive: false });
  bindIdentityPhotoFallbacks(container);
  bindIdentityPhotoFallbacks(svg);
}

function startDiagramPan(event, wrap, svg) {
  event.preventDefault();
  const startX = event.clientX;
  const startY = event.clientY;
  const startLeft = wrap.scrollLeft;
  const startTop = wrap.scrollTop;
  let moved = false;
  wrap.classList.add("is-panning");
  const onMove = (moveEvent) => {
    const dx = moveEvent.clientX - startX;
    const dy = moveEvent.clientY - startY;
    if (Math.abs(dx) + Math.abs(dy) > 2) moved = true;
    wrap.scrollLeft = startLeft - dx;
    wrap.scrollTop = startTop - dy;
  };
  const onUp = () => {
    wrap.classList.remove("is-panning");
    window.removeEventListener("pointermove", onMove);
    window.removeEventListener("pointerup", onUp);
    window.removeEventListener("pointercancel", onUp);
    if (moved) {
      svg.dispatchEvent(new CustomEvent("diagram-panned"));
    }
  };
  window.addEventListener("pointermove", onMove, { passive: true });
  window.addEventListener("pointerup", onUp, { passive: true });
  window.addEventListener("pointercancel", onUp, { passive: true });
}

function renderDiagram() {
  const container = document.getElementById("diagram-body");
  const stats = document.getElementById("diagram-stats");
  const legend = document.getElementById("diagram-legend");
  if (!container) return;
  const chart = state.diagram;
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  const theme = document.documentElement.getAttribute("data-theme") || "dark";
  if (isRenderUnchanged("diagram", renderSignature([theme, chart, state.diagramError || ""]))) return;
  if (diagramUi.caseId !== state.activeCaseId) {
    diagramUi.caseId = state.activeCaseId;
    diagramUi.search = "";
    diagramUi.typeFilter = "all";
    diagramUi.statusFilter = "all";
    diagramUi.zoom = 1;
    diagramUi.selectedNodeId = null;
    diagramUi.selectedEdgeId = null;
    diagramUi.positions = null;
    diagramUi.autoFitPending = true;
  }
  if (diagramUi.selectedNodeId && !nodes.some((node) => String(node.id) === String(diagramUi.selectedNodeId))) {
    diagramUi.selectedNodeId = null;
  }
  if (diagramUi.selectedEdgeId && !edges.some((edge) => String(edge.id) === String(diagramUi.selectedEdgeId))) {
    diagramUi.selectedEdgeId = null;
  }
  populateDiagramFilterControls();
  syncDiagramControls();
  if (stats) stats.textContent = `${nodes.length} identities, ${edges.length} relationships`;
  if (legend) legend.innerHTML = diagramLegendMarkup(chart);
  const errorBlock = state.diagramError
    ? `<div class="empty-note" role="alert">
        Could not load link chart: ${esc(state.diagramError)}
        <br><button type="button" class="btn btn-ghost btn-sm" id="diagram-retry-btn">Retry</button>
      </div>`
    : "";
  const bindRetry = () => {
    const retry = container.querySelector("#diagram-retry-btn");
    if (!retry) return;
    retry.addEventListener("click", () => {
      void refreshCaseData(false);
    });
  };
  if (!chart || !nodes.length) {
    container.innerHTML = errorBlock || `
      <div class="empty-note diagram-empty identity-empty">
        <div class="identity-empty-title">No identities in this link chart yet</div>
        <p class="muted small">Add an identity to start the chart.</p>
      </div>
    `;
    bindRetry();
    if (stats) stats.textContent = "0 identities, 0 relationships";
    return;
  }
  const { positions, width, height } = resolveDiagramPositions(chart);
  const svgMarkup = diagramSvgMarkup(chart, positions, width, height);
  container.innerHTML = `
    ${errorBlock}
    <div class="identity-graph-container">
      <div class="identity-graph-layout">
        <div class="identity-graph-main">
          <div id="diagram-filter-empty" class="empty-note hidden">No identities match the current search or filters.</div>
          <div class="link-chart-wrap" tabindex="0" role="region" aria-label="Scrollable link chart">${svgMarkup}</div>
        </div>
        <aside class="identity-inspector" id="diagram-inspector" aria-live="polite"></aside>
      </div>
    </div>
    ${diagramRelationshipCards(chart)}
  `;
  bindRetry();
  bindDiagramInteractions(container);
  container.querySelectorAll("[data-diagram-rel]").forEach((card) => {
    card.addEventListener("click", (event) => {
      if (event.target.closest("[data-diagram-evidence]")) return;
      openDiagramEdge(card.dataset.diagramRel);
    });
    card.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      openDiagramEdge(card.dataset.diagramRel);
    });
  });
  container.querySelectorAll("[data-diagram-evidence]").forEach((btn) => {
    btn.addEventListener("click", (event) => {
      event.stopPropagation();
      switchTab("evidence");
      selectEvidence(btn.dataset.diagramEvidence);
    });
  });
  applyDiagramSelection();
  applyDiagramFilters();
  applyDiagramZoom();
  if (diagramUi.autoFitPending && fitDiagramToView()) {
    diagramUi.autoFitPending = false;
  }
  renderDiagramInspector();
  bindIdentityPhotoFallbacks(container);
}

function openDiagramNode(nodeId) {
  diagramUi.selectedNodeId = nodeId ? String(nodeId) : null;
  diagramUi.selectedEdgeId = null;
  applyDiagramSelection();
  renderDiagramInspector();
}

function openDiagramEdge(edgeId) {
  diagramUi.selectedEdgeId = edgeId ? String(edgeId) : null;
  diagramUi.selectedNodeId = null;
  applyDiagramSelection();
  renderDiagramInspector();
}

function openAddEntityModal() {
  if (!state.activeCaseId) return;
  if (!requireWrite()) return;
  const evidenceOptions = (state.evidence || []).slice(0, 40).map((item) => `
    <label class="diagram-evidence-option">
      <input type="checkbox" name="diagram-entity-evidence-id" value="${esc(item.id)}">
      <span class="mono small">${esc(item.id)}</span>
      <span class="muted small">${esc(lcTruncate(item.source_url || "evidence", 54))}</span>
    </label>
  `).join("");
  openModal("Add identity", `
    <form id="diagram-entity-form" class="form-grid identity-form">
      <div class="field-row">
        <div class="field">
          <label for="diagram-entity-name">Name</label>
          <input id="diagram-entity-name" required placeholder="e.g. Albert, @abeb021, abeb.tech">
        </div>
        <div class="field">
          <label for="diagram-entity-type">Identity type</label>
          <select id="diagram-entity-type">
            ${DIAGRAM_ENTITY_TYPES.map((type) => `<option value="${esc(type)}">${esc(DIAGRAM_ENTITY_LABELS[type] || type)}</option>`).join("")}
          </select>
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-entity-username">Username</label>
          <input id="diagram-entity-username" placeholder="@handle">
        </div>
        <div class="field">
          <label for="diagram-entity-email">Email</label>
          <input id="diagram-entity-email" type="email" placeholder="name@example.org">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-entity-phone">Phone</label>
          <input id="diagram-entity-phone" placeholder="+1 ...">
        </div>
        <div class="field">
          <label for="diagram-entity-organization">Organization</label>
          <input id="diagram-entity-organization" placeholder="Company or group">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-entity-location">Location</label>
          <input id="diagram-entity-location" placeholder="City, region, or country">
        </div>
        <div class="field">
          <label for="diagram-entity-platforms">Platforms</label>
          <input id="diagram-entity-platforms" placeholder="GitHub, Telegram, X" title="Comma separated values">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-entity-profile-url">Profile URL</label>
          <input id="diagram-entity-profile-url" type="url" placeholder="https://...">
        </div>
        <div class="field">
          <label for="diagram-entity-photo-url">Photo URL</label>
          <input id="diagram-entity-photo-url" type="url" placeholder="https://...">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-entity-status">Status</label>
          <select id="diagram-entity-status">
            <option value="">Unspecified</option>
            ${DIAGRAM_STATUSES.map((status) => `<option value="${esc(status)}">${esc(DIAGRAM_STATUS_LABELS[status])}</option>`).join("")}
          </select>
        </div>
        <div class="field">
          <label for="diagram-entity-confidence">Confidence</label>
          <input id="diagram-entity-confidence" type="number" min="0" max="1" step="0.05" placeholder="e.g. 0.8" title="Optional value between 0 and 1">
        </div>
      </div>
      <div class="field">
        <label for="diagram-entity-identifiers">Identifiers</label>
        <input id="diagram-entity-identifiers" placeholder="@handle, email, domain, url..." title="Comma separated values">
      </div>
      <div class="field">
        <label>Link retained evidence</label>
        <div class="diagram-evidence-options">${evidenceOptions || `<div class="muted small">No retained evidence yet.</div>`}</div>
      </div>
      <div class="field">
        <label for="diagram-entity-notes">Notes</label>
        <textarea id="diagram-entity-notes" rows="2" placeholder="Why is this identity relevant?"></textarea>
      </div>
      <div class="form-error hidden" role="alert" tabindex="-1"></div>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="diagram-cancel-entity-btn">Cancel</button>
        <button type="submit" class="btn btn-primary">Add identity</button>
      </div>
    </form>
  `);
  document.getElementById("diagram-cancel-entity-btn").addEventListener("click", closeModal);
  const addEntityForm = document.getElementById("diagram-entity-form");
  bindDiagramFormErrorReset(addEntityForm);
  addEntityForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.submitter;
    if (submit) submit.disabled = true;
    clearDiagramFormInvalid(addEntityForm);
    setDiagramFormError(addEntityForm, "");
    try {
      const valueOf = (id) => {
        const element = document.getElementById(id);
        return element ? element.value.trim() : "";
      };
      const httpUrl = (raw, label) => {
        if (!raw) return null;
        const href = safeUrl(raw);
        if (!href) throw new Error(`${label} must be a valid http(s) URL`);
        return href;
      };
      const identifiers = valueOf("diagram-entity-identifiers")
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      const platforms = valueOf("diagram-entity-platforms")
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      const evidenceIds = [...document.querySelectorAll('input[name="diagram-entity-evidence-id"]:checked')]
        .map((input) => input.value);
      const confidenceRaw = valueOf("diagram-entity-confidence");
      let confidence = null;
      if (confidenceRaw !== "") {
        confidence = Number(confidenceRaw);
        if (!Number.isFinite(confidence) || confidence < 0 || confidence > 1) {
          throw new Error("Confidence must be between 0 and 1");
        }
      }
      const body = {
        name: valueOf("diagram-entity-name"),
        entity_type: valueOf("diagram-entity-type"),
        identifiers,
        notes: valueOf("diagram-entity-notes") || null,
        evidence_ids: evidenceIds,
      };
      const optionalText = {
        username: "diagram-entity-username",
        email: "diagram-entity-email",
        phone: "diagram-entity-phone",
        organization: "diagram-entity-organization",
        location: "diagram-entity-location",
      };
      for (const [key, id] of Object.entries(optionalText)) {
        const value = valueOf(id);
        if (value) body[key] = value;
      }
      const profileUrl = httpUrl(valueOf("diagram-entity-profile-url"), "Profile URL");
      if (profileUrl) body.profile_url = profileUrl;
      const photoUrl = httpUrl(valueOf("diagram-entity-photo-url"), "Photo URL");
      if (photoUrl) body.photo_url = photoUrl;
      if (platforms.length) body.platforms = platforms;
      const status = valueOf("diagram-entity-status");
      if (status) body.status = status;
      if (confidence !== null) body.confidence = confidence;
      const result = await api(`/api/cases/${state.activeCaseId}/entities`, {
        method: "POST",
        body,
      });
      closeModal();
      diagramUi.selectedNodeId = result?.node?.id || null;
      diagramUi.selectedEdgeId = null;
      await refreshCaseData(false);
      switchTab("diagram");
      if (diagramUi.selectedNodeId) openDiagramNode(diagramUi.selectedNodeId);
      toast("Identity added");
    } catch (error) {
      const focusId = /Confidence/i.test(error.message)
        ? "diagram-entity-confidence"
        : /Profile URL/i.test(error.message)
          ? "diagram-entity-profile-url"
          : /Photo URL/i.test(error.message)
            ? "diagram-entity-photo-url"
            : "";
      setDiagramFormError(addEntityForm, error.message, focusId);
      toast(error.message, true);
      if (submit) submit.disabled = false;
    }
  });
}

function diagramFindEntity(nodeId) {
  const id = String(nodeId || "");
  const diagramNodes = Array.isArray(state.diagram?.nodes) ? state.diagram.nodes : [];
  const found = diagramNodes.find((node) => String(node.id) === id);
  if (found) return found;
  const mapNodes = Array.isArray(state.map?.nodes) ? state.map.nodes : [];
  return mapNodes.find((node) => node.kind === "entity" && String(node.id) === id) || null;
}

function diagramEntityRelationships(nodeId) {
  const id = String(nodeId || "");
  const diagramEdges = Array.isArray(state.diagram?.edges) ? state.diagram.edges : null;
  if (diagramEdges) {
    return diagramEdges.filter((edge) => String(edge.source_id) === id || String(edge.target_id) === id);
  }
  const mapEdges = Array.isArray(state.map?.edges) ? state.map.edges : [];
  return mapEdges.filter((edge) => String(edge.source_id) === id || String(edge.target_id) === id);
}

function openEditEntityModal(nodeId) {
  if (!state.activeCaseId) return;
  if (!requireWrite()) return;
  const node = diagramFindEntity(nodeId);
  if (!node) {
    toast("Identity not found", true);
    return;
  }
  const type = diagramEntityType(node);
  const statusValue = String(node.status || "");
  const selectedEvidence = new Set(
    (Array.isArray(node.evidence_ids) ? node.evidence_ids : []).map((item) => String(item))
  );
  const evidenceOptions = (state.evidence || []).map((item) => `
    <label class="diagram-evidence-option">
      <input type="checkbox" name="diagram-edit-entity-evidence-id" value="${esc(item.id)}"${selectedEvidence.has(String(item.id)) ? " checked" : ""}>
      <span class="mono small">${esc(item.id)}</span>
      <span class="muted small">${esc(lcTruncate(item.source_url || "evidence", 54))}</span>
    </label>
  `).join("");
  const attrsText = JSON.stringify(
    node.attributes && typeof node.attributes === "object" ? node.attributes : {},
    null,
    2
  );
  const confidenceValue = node.confidence !== null && node.confidence !== undefined
    ? String(node.confidence)
    : "";
  openModal("Edit identity", `
    <form id="diagram-edit-entity-form" class="form-grid identity-form">
      <div class="field-row">
        <div class="field">
          <label for="diagram-edit-entity-name">Name</label>
          <input id="diagram-edit-entity-name" required value="${esc(node.name || "")}">
        </div>
        <div class="field">
          <label for="diagram-edit-entity-type">Identity type</label>
          <select id="diagram-edit-entity-type">
            ${DIAGRAM_ENTITY_TYPES.map((item) => `<option value="${esc(item)}"${item === type ? " selected" : ""}>${esc(DIAGRAM_ENTITY_LABELS[item] || item)}</option>`).join("")}
          </select>
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-edit-entity-username">Username</label>
          <input id="diagram-edit-entity-username" value="${esc(node.username || "")}" placeholder="@handle">
        </div>
        <div class="field">
          <label for="diagram-edit-entity-email">Email</label>
          <input id="diagram-edit-entity-email" type="email" value="${esc(node.email || "")}">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-edit-entity-phone">Phone</label>
          <input id="diagram-edit-entity-phone" value="${esc(node.phone || "")}">
        </div>
        <div class="field">
          <label for="diagram-edit-entity-organization">Organization</label>
          <input id="diagram-edit-entity-organization" value="${esc(node.organization || "")}">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-edit-entity-location">Location</label>
          <input id="diagram-edit-entity-location" value="${esc(node.location || "")}">
        </div>
        <div class="field">
          <label for="diagram-edit-entity-platforms">Platforms</label>
          <input id="diagram-edit-entity-platforms" value="${esc((node.platforms || []).join(", "))}" placeholder="GitHub, Telegram, X" title="Comma separated values">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-edit-entity-profile-url">Profile URL</label>
          <input id="diagram-edit-entity-profile-url" type="url" value="${esc(node.profile_url || "")}" placeholder="https://...">
        </div>
        <div class="field">
          <label for="diagram-edit-entity-photo-url">Photo URL</label>
          <input id="diagram-edit-entity-photo-url" type="url" value="${esc(node.photo_url || "")}" placeholder="https://...">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-edit-entity-status">Status</label>
          <select id="diagram-edit-entity-status">
            <option value="">Unspecified</option>
            ${DIAGRAM_STATUSES.map((item) => `<option value="${esc(item)}"${item === statusValue ? " selected" : ""}>${esc(DIAGRAM_STATUS_LABELS[item])}</option>`).join("")}
          </select>
        </div>
        <div class="field">
          <label for="diagram-edit-entity-confidence">Confidence</label>
          <input id="diagram-edit-entity-confidence" type="number" min="0" max="1" step="0.05" value="${esc(confidenceValue)}" placeholder="e.g. 0.8" title="Optional value between 0 and 1">
        </div>
      </div>
      <div class="field">
        <label for="diagram-edit-entity-identifiers">Identifiers</label>
        <input id="diagram-edit-entity-identifiers" value="${esc((node.identifiers || []).join(", "))}" placeholder="@handle, email, domain, url..." title="Comma separated values">
      </div>
      <div class="field">
        <label for="diagram-edit-entity-attributes">Attributes</label>
        <textarea id="diagram-edit-entity-attributes" rows="3" class="mono small" title="JSON object">${esc(attrsText)}</textarea>
      </div>
      <div class="field">
        <label>Link retained evidence</label>
        <div class="diagram-evidence-options">${evidenceOptions || `<div class="muted small">No retained evidence yet.</div>`}</div>
      </div>
      <div class="field">
        <label for="diagram-edit-entity-notes">Notes</label>
        <textarea id="diagram-edit-entity-notes" rows="2">${esc(node.notes || "")}</textarea>
      </div>
      <div class="form-error hidden" role="alert" tabindex="-1"></div>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="diagram-cancel-edit-entity-btn">Cancel</button>
        <button type="submit" class="btn btn-primary">Save changes</button>
      </div>
    </form>
  `);
  document.getElementById("diagram-cancel-edit-entity-btn").addEventListener("click", closeModal);
  const editEntityForm = document.getElementById("diagram-edit-entity-form");
  bindDiagramFormErrorReset(editEntityForm);
  editEntityForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.submitter;
    if (submit) submit.disabled = true;
    clearDiagramFormInvalid(editEntityForm);
    setDiagramFormError(editEntityForm, "");
    try {
      const valueOf = (id) => {
        const element = document.getElementById(id);
        return element ? element.value.trim() : "";
      };
      const httpUrl = (raw, label) => {
        if (!raw) return null;
        const href = safeUrl(raw);
        if (!href) throw new Error(`${label} must be a valid http(s) URL`);
        return href;
      };
      const name = valueOf("diagram-edit-entity-name");
      if (!name) throw new Error("Name is required");
      const splitList = (raw) => raw.split(",").map((item) => item.trim()).filter(Boolean);
      const attributesRaw = valueOf("diagram-edit-entity-attributes");
      let attributes = {};
      if (attributesRaw) {
        try {
          attributes = JSON.parse(attributesRaw);
        } catch (_) {
          throw new Error("Attributes must be valid JSON");
        }
        if (!attributes || typeof attributes !== "object" || Array.isArray(attributes)) {
          throw new Error("Attributes must be a JSON object");
        }
      }
      const confidenceRaw = valueOf("diagram-edit-entity-confidence");
      let confidence = null;
      if (confidenceRaw !== "") {
        confidence = Number(confidenceRaw);
        if (!Number.isFinite(confidence) || confidence < 0 || confidence > 1) {
          throw new Error("Confidence must be between 0 and 1");
        }
      }
      const evidenceIds = [...document.querySelectorAll('input[name="diagram-edit-entity-evidence-id"]:checked')]
        .map((input) => input.value);
      const body = {
        name,
        entity_type: valueOf("diagram-edit-entity-type"),
        identifiers: splitList(valueOf("diagram-edit-entity-identifiers")),
        platforms: splitList(valueOf("diagram-edit-entity-platforms")),
        attributes,
        notes: valueOf("diagram-edit-entity-notes") || null,
        username: valueOf("diagram-edit-entity-username") || null,
        email: valueOf("diagram-edit-entity-email") || null,
        phone: valueOf("diagram-edit-entity-phone") || null,
        organization: valueOf("diagram-edit-entity-organization") || null,
        location: valueOf("diagram-edit-entity-location") || null,
        profile_url: httpUrl(valueOf("diagram-edit-entity-profile-url"), "Profile URL"),
        photo_url: httpUrl(valueOf("diagram-edit-entity-photo-url"), "Photo URL"),
        status: valueOf("diagram-edit-entity-status") || null,
        confidence,
        evidence_ids: evidenceIds,
      };
      const result = await api(`/api/cases/${state.activeCaseId}/entities/${encodeURIComponent(node.id)}`, {
        method: "PATCH",
        body,
      });
      closeModal();
      diagramUi.selectedNodeId = result?.node?.id || node.id;
      diagramUi.selectedEdgeId = null;
      await refreshCaseData(false);
      switchTab("diagram");
      if (diagramUi.selectedNodeId) openDiagramNode(diagramUi.selectedNodeId);
      toast("Identity updated");
    } catch (error) {
      const focusId = /Name is required/i.test(error.message)
        ? "diagram-edit-entity-name"
        : /Attributes must/i.test(error.message)
          ? "diagram-edit-entity-attributes"
          : /Confidence/i.test(error.message)
            ? "diagram-edit-entity-confidence"
            : /Profile URL/i.test(error.message)
              ? "diagram-edit-entity-profile-url"
              : /Photo URL/i.test(error.message)
                ? "diagram-edit-entity-photo-url"
                : "";
      setDiagramFormError(editEntityForm, error.message, focusId);
      toast(error.message, true);
      if (submit) submit.disabled = false;
    }
  });
}

function openDeleteEntityModal(nodeId) {
  if (!state.activeCaseId) return;
  if (!requireWrite()) return;
  const node = diagramFindEntity(nodeId);
  if (!node) {
    toast("Identity not found", true);
    return;
  }
  const relationships = diagramEntityRelationships(node.id);
  openModal("Delete identity", `
    <div class="entity-confirm">
      <p>Delete identity <strong>${esc(node.name || node.id)}</strong>?</p>
      <p class="muted small">${relationships.length
        ? `This also removes ${relationships.length} relationship${relationships.length === 1 ? "" : "s"}. The deletion is recorded in the audit log.`
        : "The deletion is recorded in the audit log."}</p>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="diagram-cancel-delete-entity-btn">Cancel</button>
        <button type="button" class="btn btn-danger" id="diagram-confirm-delete-entity-btn">Delete identity</button>
      </div>
    </div>
  `);
  document.getElementById("diagram-cancel-delete-entity-btn").addEventListener("click", closeModal);
  const confirmBtn = document.getElementById("diagram-confirm-delete-entity-btn");
  confirmBtn.addEventListener("click", async () => {
    confirmBtn.disabled = true;
    confirmBtn.setAttribute("aria-busy", "true");
    confirmBtn.textContent = "Deleting…";
    try {
      await api(`/api/cases/${state.activeCaseId}/entities/${encodeURIComponent(node.id)}`, {
        method: "DELETE",
      });
      closeModal();
      if (String(diagramUi.selectedNodeId) === String(node.id)) {
        diagramUi.selectedNodeId = null;
      }
      const selectedEdge = diagramUi.selectedEdgeId
        ? diagramEntityRelationships(node.id).find((edge) => String(edge.id) === String(diagramUi.selectedEdgeId))
        : null;
      if (selectedEdge) diagramUi.selectedEdgeId = null;
      await refreshCaseData(false);
      if (state.activeTab === "diagram" && typeof renderDiagram === "function") renderDiagram();
      toast("Identity deleted");
    } catch (error) {
      toast(error.message, true);
      confirmBtn.disabled = false;
      confirmBtn.removeAttribute("aria-busy");
      confirmBtn.textContent = "Delete identity";
    }
  });
}

function openMergeEntityModal(targetId = null) {
  if (!state.activeCaseId) return;
  if (!requireWrite()) return;
  const diagramNodes = Array.isArray(state.diagram?.nodes) ? state.diagram.nodes : [];
  const mapNodes = (Array.isArray(state.map?.nodes) ? state.map.nodes : [])
    .filter((node) => node.kind === "entity");
  const nodes = (diagramNodes.length ? diagramNodes : mapNodes).filter((node) => node && node.id);
  if (nodes.length < 2) {
    toast("Add at least two identities to merge duplicates", true);
    return;
  }
  const initialTarget = targetId && nodes.some((node) => String(node.id) === String(targetId))
    ? String(targetId)
    : String(nodes[0].id);
  const targetOptions = nodes.map((node) => `
    <option value="${esc(node.id)}"${String(node.id) === initialTarget ? " selected" : ""}>${esc(node.name || node.label || node.id)} (${esc(diagramEntityLabel(diagramEntityType(node)))})</option>
  `).join("");
  const sourceOptions = nodes.map((node) => `
    <label class="diagram-evidence-option">
      <input type="checkbox" name="diagram-merge-source-id" value="${esc(node.id)}">
      <span class="mono small">${esc(node.id)}</span>
      <span class="muted small">${esc(node.name || node.label || node.id)}, ${esc(diagramEntityLabel(diagramEntityType(node)))}</span>
    </label>
  `).join("");
  openModal("Merge duplicate identities", `
    <form id="diagram-merge-form" class="form-grid identity-form">
      <div class="field">
        <label for="diagram-merge-target">Target identity (kept)</label>
        <select id="diagram-merge-target">${targetOptions}</select>
      </div>
      <div class="field">
        <label>Duplicate source identities (removed after merge)</label>
        <div class="diagram-evidence-options">${sourceOptions}</div>
      </div>
      <div class="empty-note">Fields and evidence move to the target. The merge is recorded in the audit log.</div>
      <div class="form-error hidden" role="alert" tabindex="-1"></div>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="diagram-cancel-merge-btn">Cancel</button>
        <button type="submit" class="btn btn-primary">Merge identities</button>
      </div>
    </form>
  `);
  document.getElementById("diagram-cancel-merge-btn").addEventListener("click", closeModal);
  const mergeForm = document.getElementById("diagram-merge-form");
  bindDiagramFormErrorReset(mergeForm);
  const targetSelect = document.getElementById("diagram-merge-target");
  const syncSourceBoxes = () => {
    const currentTarget = targetSelect.value;
    document.querySelectorAll('input[name="diagram-merge-source-id"]').forEach((input) => {
      const isTarget = input.value === currentTarget;
      input.disabled = isTarget;
      if (isTarget) input.checked = false;
    });
  };
  targetSelect.addEventListener("change", syncSourceBoxes);
  syncSourceBoxes();
  mergeForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.submitter;
    if (submit) submit.disabled = true;
    setDiagramFormError(mergeForm, "");
    try {
      const target = targetSelect.value;
      const sourceIds = [...document.querySelectorAll('input[name="diagram-merge-source-id"]:checked')]
        .map((input) => input.value)
        .filter((id) => id !== target);
      if (!sourceIds.length) {
        const firstSource = mergeForm.querySelector('input[name="diagram-merge-source-id"]:not(:disabled)');
        setDiagramFormError(mergeForm, "Select at least one duplicate source identity", firstSource ? firstSource.id : "");
        if (firstSource) firstSource.focus({ preventScroll: true });
        throw new Error("Select at least one duplicate source identity");
      }
      const result = await api(`/api/cases/${state.activeCaseId}/entities/merge`, {
        method: "POST",
        body: { target_id: target, source_ids: sourceIds },
      });
      closeModal();
      diagramUi.selectedNodeId = result?.node?.id || target;
      diagramUi.selectedEdgeId = null;
      await refreshCaseData(false);
      switchTab("diagram");
      if (diagramUi.selectedNodeId) openDiagramNode(diagramUi.selectedNodeId);
      toast("Identities merged");
    } catch (error) {
      if (error.message !== "Select at least one duplicate source identity") {
        setDiagramFormError(mergeForm, error.message);
      }
      toast(error.message, true);
      if (submit) submit.disabled = false;
    }
  });
}

function openAddRelationshipModal() {
  if (!state.activeCaseId) return;
  if (!requireWrite()) return;
  const nodes = (state.diagram?.nodes || []).filter((node) => node && node.id);
  if (nodes.length < 2) {
    toast("Add at least two identities first", true);
    return;
  }
  const optionFor = (node, selected = false) =>
    `<option value="${esc(node.id)}"${selected ? " selected" : ""}>${esc(node.name || node.label || node.id)} (${esc(diagramEntityLabel(diagramEntityType(node)))})</option>`;
  const options = nodes.map((node) => optionFor(node)).join("");
  const targetOptions = nodes.map((node, index) => optionFor(node, index === 1)).join("");
  const evidenceOptions = (state.evidence || []).slice(0, 40).map((item) => `
    <label class="diagram-evidence-option">
      <input type="checkbox" name="diagram-evidence-id" value="${esc(item.id)}">
      <span class="mono small">${esc(item.id)}</span>
      <span class="muted small">${esc(lcTruncate(item.source_url || "evidence", 58))}</span>
    </label>
  `).join("");
  openModal("Add relationship", `
    <form id="diagram-relationship-form" class="form-grid">
      <div class="field-row">
        <div class="field">
          <label for="diagram-rel-source">Source identity</label>
          <select id="diagram-rel-source">${options}</select>
        </div>
        <div class="field">
          <label for="diagram-rel-target">Target identity</label>
          <select id="diagram-rel-target">${targetOptions}</select>
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-rel-kind">Relationship type</label>
          <select id="diagram-rel-kind">
            ${DIAGRAM_RELATIONSHIP_KINDS.map((kind) => `<option value="${esc(kind)}">${esc(relationshipKindLabel(kind))}</option>`).join("")}
          </select>
        </div>
        <div class="field">
          <label for="diagram-rel-confidence">Confidence</label>
          <input id="diagram-rel-confidence" type="number" min="0" max="1" step="0.05" placeholder="e.g. 0.8" title="Optional value between 0 and 1">
        </div>
      </div>
      <div class="field">
        <label for="diagram-rel-note">Note</label>
        <input id="diagram-rel-note" placeholder="e.g. Same person: Telegram bio matches GitHub name" title="Optional evidence summary">
      </div>
      <div class="field">
        <label>Link retained evidence</label>
        <div class="diagram-evidence-options">${evidenceOptions || `<div class="muted small">No retained evidence yet.</div>`}</div>
      </div>
      <div class="form-error hidden" role="alert" tabindex="-1"></div>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="diagram-cancel-rel-btn">Cancel</button>
        <button type="submit" class="btn btn-primary">Add relationship</button>
      </div>
    </form>
  `);
  document.getElementById("diagram-cancel-rel-btn").addEventListener("click", closeModal);
  const relForm = document.getElementById("diagram-relationship-form");
  bindDiagramFormErrorReset(relForm);
  relForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.submitter;
    if (submit) submit.disabled = true;
    clearDiagramFormInvalid(relForm);
    setDiagramFormError(relForm, "");
    try {
      const sourceId = document.getElementById("diagram-rel-source").value;
      const targetId = document.getElementById("diagram-rel-target").value;
      if (sourceId === targetId) {
        document.getElementById("diagram-rel-target").setAttribute("aria-invalid", "true");
        throw new Error("Source and target identities must be different");
      }
      const evidenceIds = [...document.querySelectorAll('input[name="diagram-evidence-id"]:checked')]
        .map((input) => input.value);
      const confidenceRaw = document.getElementById("diagram-rel-confidence").value.trim();
      let confidence = null;
      if (confidenceRaw !== "") {
        confidence = Number(confidenceRaw);
        if (!Number.isFinite(confidence) || confidence < 0 || confidence > 1) {
          throw new Error("Confidence must be between 0 and 1");
        }
      }
      const body = {
        source_id: sourceId,
        target_id: targetId,
        kind: document.getElementById("diagram-rel-kind").value,
        note: document.getElementById("diagram-rel-note").value.trim() || null,
        evidence_ids: evidenceIds,
        confidence,
      };
      const result = await api(`/api/cases/${state.activeCaseId}/relationships`, { method: "POST", body });
      closeModal();
      diagramUi.selectedEdgeId = result?.edge?.id || null;
      diagramUi.selectedNodeId = null;
      await refreshCaseData(false);
      switchTab("diagram");
      if (diagramUi.selectedEdgeId) openDiagramEdge(diagramUi.selectedEdgeId);
      toast("Relationship added");
    } catch (error) {
      const focusId = /Confidence/i.test(error.message)
        ? "diagram-rel-confidence"
        : /Source and target/i.test(error.message)
          ? "diagram-rel-target"
          : "";
      setDiagramFormError(relForm, error.message, focusId);
      toast(error.message, true);
      if (submit) submit.disabled = false;
    }
  });
}

async function copyTextForAi(text, message) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    toast(message);
  } catch (error) {
    toast(error.message || "Copy failed", true);
  }
}

function downloadTextFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType || "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

async function copyDiagramAiBrief() {
  if (!state.activeCaseId) return;
  try {
    const markdown = await api(`/api/cases/${state.activeCaseId}/diagram?format=markdown`);
    await copyTextForAi(markdown, "Relationship brief copied (AI-ready Markdown)");
  } catch (error) {
    toast(error.message, true);
  }
}

async function downloadDiagramFormat(format) {
  if (!state.activeCaseId) return;
  try {
    const content = await api(`/api/cases/${state.activeCaseId}/diagram?format=${encodeURIComponent(format)}`);
    const ext = { markdown: "md", mermaid: "mmd", json: "json", svg: "svg" }[format] || format;
    const mime = format === "svg"
      ? "image/svg+xml;charset=utf-8"
      : format === "json"
        ? "application/json;charset=utf-8"
        : format === "markdown"
          ? "text/markdown;charset=utf-8"
          : "text/plain;charset=utf-8";
    downloadTextFile(`${state.activeCaseId}-link-chart.${ext}`, content, mime);
    toast(`Downloaded link chart (${format})`);
  } catch (error) {
    toast(error.message, true);
  }
}

async function copyDossierAiBrief() {
  if (!state.activeCaseId) return;
  try {
    const markdown = await api(`/api/cases/${state.activeCaseId}/dossier?format=markdown`);
    await copyTextForAi(markdown, "Dossier copied (AI-ready Markdown)");
  } catch (error) {
    toast(error.message, true);
  }
}

async function copyReportAiBrief() {
  if (!state.activeCaseId) return;
  try {
    const markdown = await api(`/api/cases/${state.activeCaseId}/report?format=markdown`);
    await copyTextForAi(markdown, "Report copied (AI-ready Markdown)");
  } catch (error) {
    toast(error.message, true);
  }
}

function initDiagramControls() {
  populateDiagramFilterControls();
  const bind = (id, handler) => {
    const element = document.getElementById(id);
    if (element) element.addEventListener("click", handler);
  };
  bind("diagram-add-entity-btn", openAddEntityModal);
  bind("diagram-add-relationship-btn", openAddRelationshipModal);
  bind("diagram-copy-ai-btn", copyDiagramAiBrief);
  bind("diagram-download-svg-btn", () => downloadDiagramFormat("svg"));
  bind("diagram-download-mermaid-btn", () => downloadDiagramFormat("mermaid"));
  bind("diagram-download-json-btn", () => downloadDiagramFormat("json"));
  bind("diagram-download-markdown-btn", () => downloadDiagramFormat("markdown"));
  bind("diagram-fit-btn", fitDiagramToView);
  bind("diagram-zoom-in-btn", () => {
    diagramUi.zoom = Math.min(2.4, (Number(diagramUi.zoom) || 1) * 1.15);
    applyDiagramZoom();
  });
  bind("diagram-zoom-out-btn", () => {
    diagramUi.zoom = Math.max(0.4, (Number(diagramUi.zoom) || 1) / 1.15);
    applyDiagramZoom();
  });
  bind("diagram-layout-btn", () => {
    if (!state.activeCaseId || !state.diagram) return;
    const layout = diagramDefaultLayout(state.diagram);
    saveDiagramPositions(state.activeCaseId, layout.positions);
    diagramUi.positions = null;
    diagramUi.autoFitPending = true;
    resetRenderCache("diagram");
    renderDiagram();
    toast("Columns layout applied");
  });
  bind("diagram-force-btn", () => {
    if (!state.activeCaseId || !state.diagram) return;
    const layout = diagramForceLayout(state.diagram);
    saveDiagramPositions(state.activeCaseId, layout.positions);
    diagramUi.positions = null;
    diagramUi.autoFitPending = true;
    resetRenderCache("diagram");
    renderDiagram();
    toast("Force layout applied");
  });
  const search = document.getElementById("diagram-search-input");
  if (search) {
    search.addEventListener("input", () => {
      diagramUi.search = search.value || "";
      applyDiagramFilters();
    });
  }
  const typeFilter = document.getElementById("diagram-type-filter");
  if (typeFilter) {
    typeFilter.addEventListener("change", () => {
      diagramUi.typeFilter = typeFilter.value || "all";
      applyDiagramFilters();
    });
  }
  const statusFilter = document.getElementById("diagram-status-filter");
  if (statusFilter) {
    statusFilter.addEventListener("change", () => {
      diagramUi.statusFilter = statusFilter.value || "all";
      applyDiagramFilters();
    });
  }
  bind("dossier-copy-ai-btn", copyDossierAiBrief);
  bind("report-copy-ai-btn", copyReportAiBrief);
}

export { DIAGRAM_ENTITY_TYPES, DIAGRAM_ENTITY_LABELS, DIAGRAM_ENTITY_COLORS, DIAGRAM_RELATIONSHIP_KINDS, DIAGRAM_STATUSES, DIAGRAM_STATUS_LABELS, DIAGRAM_STATUS_COLORS, DIAGRAM_STATUS_DASH, DIAGRAM_MARK_FAMILIES, DIAGRAM_MARK_SHAPE_BY_TYPE, DIAGRAM_MARK_FAMILY_BY_TYPE, DIAGRAM_CARD_W, DIAGRAM_CARD_H, DIAGRAM_COL_GAP, DIAGRAM_ROW_GAP, DIAGRAM_MARGIN_X, DIAGRAM_MARGIN_TOP, DIAGRAM_MARGIN_BOTTOM, diagramUi, relationshipKindLabel, setDiagramFormError, clearDiagramFormInvalid, bindDiagramFormErrorReset, diagramEntityType, diagramEntityLabel, diagramEntityColor, diagramStatusColor, diagramMarkShape, diagramMarkFamily, diagramCardShapeMarkup, diagramShapeSvg, lcRoundedRectPath, lcStatusRingAttrs, diagramAvatarGeometry, diagramStatus, diagramStatusLabel, diagramIdentityStatusMarkup, diagramInitials, diagramPhotoUrl, lcTruncate, lcEscape, diagramUrlHost, diagramIdentityPairs, diagramSearchText, diagramCardFieldLines, diagramPositionsKey, loadDiagramPositions, saveDiagramPositions, clearDiagramPositions, diagramDefaultLayout, diagramForceLayout, diagramAutoLayout, resolveDiagramPositions, lcEdgeGeometry, diagramEdgeLabel, diagramSvgMarkup, updateDiagramGeometry, updateDiagramFocusOverlay, diagramStatusSwatchSvg, diagramLegendMarkup, diagramRelationshipCards, diagramIdentityAvatarMarkup, bindIdentityPhotoFallbacks, diagramEvidenceItemMarkup, renderDiagramInspector, applyDiagramSelection, applyDiagramFilters, applyDiagramZoom, fitDiagramToView, fitDiagramToWidth, syncDiagramControls, populateDiagramFilterControls, setDiagramHover, bindDiagramInteractions, startDiagramPan, renderDiagram, openDiagramNode, openDiagramEdge, openAddEntityModal, diagramFindEntity, diagramEntityRelationships, openEditEntityModal, openDeleteEntityModal, openMergeEntityModal, openAddRelationshipModal, copyTextForAi, downloadTextFile, copyDiagramAiBrief, downloadDiagramFormat, copyDossierAiBrief, copyReportAiBrief, initDiagramControls };
