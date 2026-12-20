/* Identity link chart: interactive identity cards, typed relationships, inspector and exports. */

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
  username: "Username / handle",
  profile: "Profile / account",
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
};

function relationshipKindLabel(kind) {
  return String(kind || "related_to").replace(/_/g, " ");
}

function diagramEntityType(node) {
  return String(node?.entity_type || node?.type || "other");
}

function diagramEntityLabel(type) {
  return DIAGRAM_ENTITY_LABELS[type] || String(type || "other");
}

function diagramEntityColor(type) {
  return DIAGRAM_ENTITY_COLORS[type] || DIAGRAM_ENTITY_COLORS.other;
}

function diagramStatus(node) {
  const value = String(node?.status || "").toLowerCase();
  return DIAGRAM_STATUSES.includes(value) ? value : "unrated";
}

function diagramStatusLabel(node) {
  return DIAGRAM_STATUS_LABELS[diagramStatus(node)] || "Unrated";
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
  if (platforms.length) add("Platforms", platforms.join(" · "));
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
  if (platforms.length) items.push(platforms.join(" · "));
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

function resolveDiagramPositions(chart) {
  const layout = diagramDefaultLayout(chart);
  const saved = loadDiagramPositions(state.activeCaseId);
  const positions = {};
  let width = layout.width;
  let height = layout.height;
  for (const node of chart?.nodes || []) {
    const id = String(node.id);
    const base = layout.positions[id] || { x: DIAGRAM_MARGIN_X, y: DIAGRAM_MARGIN_TOP };
    const candidate = saved && saved[id] && typeof saved[id] === "object" ? saved[id] : base;
    const x = Number.isFinite(Number(candidate.x)) ? Number(candidate.x) : base.x;
    const y = Number.isFinite(Number(candidate.y)) ? Number(candidate.y) : base.y;
    positions[id] = { x, y };
    width = Math.max(width, x + DIAGRAM_CARD_W + DIAGRAM_MARGIN_X);
    height = Math.max(height, y + DIAGRAM_CARD_H + DIAGRAM_MARGIN_BOTTOM);
  }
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
  if (evidenceCount) parts.push(`${evidenceCount} ev`);
  return lcTruncate(parts.join(" · "), 46);
}

function diagramSvgMarkup(chart, positions, width, height) {
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  const clipDefs = nodes.map((node, index) => {
    if (!diagramPhotoUrl(node)) return "";
    const cx = DIAGRAM_CARD_W - 30;
    const cy = 31;
    return `<clipPath id="lc-photo-clip-${index}"><circle cx="${cx}" cy="${cy}" r="17"></circle></clipPath>`;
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
      `${edge.source_name || edge.source_id} → ${edge.target_name || edge.target_id}`,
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
      <g class="lc-edge" data-edge-id="${esc(edge.id)}" data-source-id="${esc(edge.source_id)}" data-target-id="${esc(edge.target_id)}" data-bend="${index}" role="button" tabindex="0">
        <title>${esc(titleBits.join(" · "))}</title>
        <path class="lc-edge-path" d="M ${geometry.sx.toFixed(1)} ${geometry.sy.toFixed(1)} Q ${geometry.cx.toFixed(1)} ${geometry.cy.toFixed(1)} ${geometry.tx.toFixed(1)} ${geometry.ty.toFixed(1)}" fill="none" stroke="#737986" stroke-width="1.7"${dashed} marker-end="url(#lc-arrow)"></path>
        <rect class="lc-edge-label-bg" x="${(geometry.mx - labelWidth / 2).toFixed(1)}" y="${(geometry.my - 18).toFixed(1)}" width="${labelWidth.toFixed(1)}" height="17" rx="5" fill="#0f1011" fill-opacity="0.92"></rect>
        <text class="lc-edge-label" x="${geometry.mx.toFixed(1)}" y="${(geometry.my - 6).toFixed(1)}" text-anchor="middle" fill="#b6bbc4" font-family="monospace" font-size="9">${esc(label)}</text>
      </g>
    `;
  }).join("");

  const nodeParts = nodes.map((node, index) => {
    const id = String(node.id);
    const position = positions[id] || { x: DIAGRAM_MARGIN_X, y: DIAGRAM_MARGIN_TOP };
    const type = diagramEntityType(node);
    const label = diagramEntityLabel(type);
    const color = diagramEntityColor(type);
    const name = String(node.name || node.label || id);
    const status = diagramStatus(node);
    const statusColor = DIAGRAM_STATUS_COLORS[status] || color;
    const dash = DIAGRAM_STATUS_DASH[status];
    const dashAttr = dash ? ` stroke-dasharray="${dash}"` : "";
    const photoUrl = diagramPhotoUrl(node);
    const initials = diagramInitials(name);
    const fields = diagramCardFieldLines(node);
    const evidenceIds = Array.isArray(node.evidence_ids) ? node.evidence_ids.filter(Boolean) : [];
    const footerLeftBits = [diagramStatusLabel(node)];
    if (node.confidence !== null && node.confidence !== undefined) {
      footerLeftBits.push(String(node.confidence));
    }
    const footerRight = evidenceIds.length ? `${evidenceIds.length} ev` : "no ev";
    const titleBits = [`${name} (${label})`];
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
    if (evidenceIds.length) titleBits.push(`evidence ${evidenceIds.join(", ")}`);
    if (node.notes) titleBits.push(String(node.notes));
    const avatarCx = DIAGRAM_CARD_W - 30;
    const avatarCy = 31;
    const photoMarkup = photoUrl
      ? `<image class="lc-avatar-photo" data-lc-avatar="1" x="${avatarCx - 17}" y="${avatarCy - 17}" width="34" height="34" href="${esc(photoUrl)}" preserveAspectRatio="xMidYMid slice" clip-path="url(#lc-photo-clip-${index})" referrerpolicy="no-referrer"></image>`
      : "";
    const excludedSlash = status === "excluded"
      ? `<line class="lc-excluded-slash" x1="14" y1="20" x2="${DIAGRAM_CARD_W - 14}" y2="${DIAGRAM_CARD_H - 16}" stroke="#f08989" stroke-width="1.2" stroke-opacity="0.65"></line>`
      : "";
    const fieldMarkup = fields.map((field, lineIndex) => `
      <text class="lc-field" x="14" y="${57 + lineIndex * 14}" fill="#a3a8b1" font-family="monospace" font-size="9">${esc(field)}</text>
    `).join("");
    return `
      <g class="lc-node lc-status-${esc(status)}" data-node-id="${esc(id)}" data-entity-type="${esc(type)}" data-status="${esc(status)}" transform="translate(${position.x} ${position.y})" tabindex="0" role="button" aria-label="${esc(name)} (${esc(label)})">
        <title>${esc(titleBits.join(" · "))}</title>
        <rect class="lc-card" width="${DIAGRAM_CARD_W}" height="${DIAGRAM_CARD_H}" rx="11" fill="#16171a" stroke="${color}" stroke-width="1.4"></rect>
        <rect class="lc-accent" width="5" height="${DIAGRAM_CARD_H}" rx="2" fill="${color}"></rect>
        <text class="lc-type" x="14" y="19" fill="${color}" font-family="monospace" font-size="9" letter-spacing="0.06em">${esc(type.toUpperCase())}</text>
        <text class="lc-name" x="14" y="40" fill="#eef0f2" font-family="sans-serif" font-size="13" font-weight="600">${esc(lcTruncate(name, 25))}</text>
        ${fieldMarkup}
        <line x1="14" y1="80" x2="${DIAGRAM_CARD_W - 14}" y2="80" stroke="#2b2e34" stroke-width="1"></line>
        <text class="lc-footer" x="14" y="95" fill="#8f939c" font-family="monospace" font-size="8.5">${esc(lcTruncate(footerLeftBits.join(" · "), 24))}</text>
        <text class="lc-footer" x="${DIAGRAM_CARD_W - 14}" y="95" text-anchor="end" fill="#8f939c" font-family="monospace" font-size="8.5">${esc(footerRight)}</text>
        <circle class="lc-avatar-bg" cx="${avatarCx}" cy="${avatarCy}" r="17" fill="#101114" stroke="#26292f" stroke-width="1"></circle>
        <text class="lc-avatar-initials" x="${avatarCx}" y="${avatarCy + 4}" text-anchor="middle" fill="${color}" font-family="monospace" font-size="10" font-weight="700">${esc(initials)}</text>
        ${photoMarkup}
        <circle class="lc-avatar-ring" cx="${avatarCx}" cy="${avatarCy}" r="21" fill="none" stroke="${statusColor}" stroke-width="2"${dashAttr}></circle>
        ${excludedSlash}
      </g>
    `;
  }).join("");

  const title = chart?.title || chart?.case_id || "Identity link chart";
  const summary = chart?.summary || {};
  return `
    <svg class="link-chart-svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" data-base-width="${width}" data-base-height="${height}" role="img" aria-label="Identity link chart for ${esc(title)}">
      <defs>
        <marker id="lc-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="#737986"></path>
        </marker>
        ${clipDefs}
      </defs>
      <rect width="${width}" height="${height}" rx="14" fill="#121315"></rect>
      <text x="20" y="32" fill="#eef0f2" font-family="sans-serif" font-size="16" font-weight="650">${esc(lcTruncate(title, 72))}</text>
      <text x="20" y="52" fill="#8f939c" font-family="sans-serif" font-size="11">${esc(String(summary.entities || 0))} identities · ${esc(String(summary.relationships || 0))} relationships · ${esc(String((Number(summary.evidence_links) || 0) + (Number(summary.entity_evidence_links) || 0)))} evidence links</text>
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
}

function diagramLegendMarkup(chart) {
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const presentTypes = [...new Set(nodes.map((node) => diagramEntityType(node)))];
  const orderedTypes = [
    ...DIAGRAM_ENTITY_TYPES.filter((type) => presentTypes.includes(type)),
    ...presentTypes.filter((type) => !DIAGRAM_ENTITY_TYPES.includes(type)),
  ];
  const typeItems = orderedTypes.map((type) => `
    <span class="identity-legend-item"><span class="identity-dot" style="background:${diagramEntityColor(type)}"></span>${esc(diagramEntityLabel(type))}</span>
  `).join("");
  const statusItems = DIAGRAM_STATUSES.map((status) => `
    <span class="identity-legend-item"><span class="identity-ring-swatch" style="border-color:${DIAGRAM_STATUS_COLORS[status]};${DIAGRAM_STATUS_DASH[status] ? `border-style:dashed;` : ""}"></span>${esc(DIAGRAM_STATUS_LABELS[status])}</span>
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
    return `<div class="empty-note">No relationships yet. Use <strong>+ Relationship</strong> to connect identities.</div>`;
  }
  return `
    <div class="diagram-relationship-list">
      ${edges.map((edge) => {
        const evidence = Array.isArray(edge.evidence) ? edge.evidence : [];
        const status = edge.status
          ? `<span class="pill">${esc(edge.status)}</span>`
          : "";
        const confidence = edge.confidence !== null && edge.confidence !== undefined
          ? `<span class="pill">confidence ${esc(edge.confidence)}</span>`
          : "";
        return `
          <div class="diagram-relationship-card" data-diagram-rel="${esc(edge.id)}" tabindex="0" role="button">
            <div class="diagram-rel-head">
              <span class="diagram-rel-nodes">${esc(edge.source_name || edge.source_id)} <span class="accent">→</span> ${esc(edge.target_name || edge.target_id)}</span>
              <span class="pill">${esc(relationshipKindLabel(edge.kind))}</span>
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
      ${photoUrl ? `<img data-identity-photo src="${esc(photoUrl)}" alt="" loading="lazy" referrerpolicy="no-referrer">` : ""}
    </div>
  `;
}

function bindIdentityPhotoFallbacks(root) {
  if (!root) return;
  root.querySelectorAll("img[data-identity-photo], image[data-lc-avatar]").forEach((image) => {
    if (image.dataset.fallbackBound === "1") return;
    image.dataset.fallbackBound = "1";
    image.addEventListener("error", () => image.remove());
  });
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
    const status = diagramStatus(node);
    const pairs = diagramIdentityPairs(node);
    const identifiers = Array.isArray(node.identifiers) ? node.identifiers.filter(Boolean) : [];
    const evidenceIds = Array.isArray(node.evidence_ids) ? node.evidence_ids.filter(Boolean) : [];
    const evidenceItems = Array.isArray(node.evidence) ? node.evidence : [];
    const relationships = edges.filter(
      (edge) => String(edge.source_id) === String(node.id) || String(edge.target_id) === String(node.id)
    );
    const profileUrl = safeUrl(node.profile_url);
    html = `
      <div class="identity-inspector-head">
        ${diagramIdentityAvatarMarkup(node, "identity-avatar-lg")}
        <div class="identity-inspector-title">
          <div class="eyebrow accent">${esc(diagramEntityLabel(type))}</div>
          <h3>${esc(node.name || node.label || node.id)}</h3>
          <div class="row wrap gap-sm">
            <span class="pill identity-status-pill status-${esc(status)}">${esc(diagramStatusLabel(node))}</span>
            ${node.confidence !== null && node.confidence !== undefined ? `<span class="pill">confidence ${esc(node.confidence)}</span>` : ""}
            ${node.degree ? `<span class="pill">${esc(node.degree)} link${Number(node.degree) === 1 ? "" : "s"}</span>` : ""}
          </div>
        </div>
      </div>
      ${profileUrl ? `<div class="identity-inspector-link">${externalAnchor(profileUrl, diagramUrlHost(profileUrl) || profileUrl, "identity-profile-link")}</div>` : ""}
      <div class="identity-inspector-actions">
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
      ` : `<div class="empty-note">No typed identity fields yet. Add a username, email, phone, organization, location or profile URL.</div>`}
      ${identifiers.length ? `
        <div class="identity-inspector-section">
          <div class="identity-section-title">Identifiers</div>
          <div class="row wrap gap-sm">${identifiers.map((item) => `<span class="pill">${esc(item)}</span>`).join("")}</div>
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
              return `
                <div class="identity-evidence-item">
                  <div class="mono small">${esc(evidenceId)}</div>
                  ${item.source_url ? `<div class="muted small identity-evidence-url">${esc(item.source_url)}</div>` : ""}
                  <button type="button" class="chip-link" data-inspector-evidence="${esc(evidenceId)}">Open evidence</button>
                </div>
              `;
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
                <span class="identity-rel-endpoints">${esc(edge.source_name || edge.source_id)} <span class="accent">→</span> ${esc(edge.target_name || edge.target_id)}</span>
                <span class="identity-rel-meta">${esc(relationshipKindLabel(edge.kind))}${edge.status ? ` · ${esc(edge.status)}` : ""}${edge.confidence !== null && edge.confidence !== undefined ? ` · ${esc(edge.confidence)}` : ""}</span>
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
          <div class="eyebrow accent">RELATIONSHIP</div>
          <h3>${esc(relationshipKindLabel(edge.kind))}</h3>
          <div class="row wrap gap-sm">
            ${edge.status ? `<span class="pill">${esc(edge.status)}</span>` : ""}
            ${edge.confidence !== null && edge.confidence !== undefined ? `<span class="pill">confidence ${esc(edge.confidence)}</span>` : ""}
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
        <div class="identity-edge-arrow accent">→</div>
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
              return `
                <div class="identity-evidence-item">
                  <div class="mono small">${esc(evidenceId)}</div>
                  ${item.source_url ? `<div class="muted small identity-evidence-url">${esc(item.source_url)}</div>` : ""}
                  <button type="button" class="chip-link" data-inspector-evidence="${esc(evidenceId)}">Open evidence</button>
                </div>
              `;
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
          <span class="muted small">${esc(diagramEntityLabel(diagramEntityType(node)))}${node.status ? ` · ${esc(node.status)}` : ""}</span>
        </span>
      </button>
    `).join("");
    html = `
      <div class="identity-inspector-head">
        <div class="identity-inspector-title">
          <div class="eyebrow accent">IDENTITY INSPECTOR</div>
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
      <div class="empty-note">Select an identity card or relationship line to inspect its typed fields, evidence and provenance links.</div>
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
  svg.querySelectorAll(".lc-node").forEach((node) => {
    const id = node.dataset.nodeId;
    node.classList.toggle("is-selected", Boolean(selectedNode) && id === selectedNode);
    node.classList.toggle("is-connected", relatedNodes.has(id) && id !== selectedNode);
  });
  svg.querySelectorAll(".lc-edge").forEach((edge) => {
    const id = edge.dataset.edgeId;
    edge.classList.toggle("is-selected", Boolean(selectedEdge) && id === selectedEdge);
    edge.classList.toggle("is-connected", relatedEdges.has(id) && id !== selectedEdge);
  });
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
      ? `${visibleIds.size} of ${nodes.length} identities shown · ${edges.length} relationships`
      : `${nodes.length} identities · ${edges.length} relationships`;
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
}

function fitDiagramToWidth() {
  const wrap = document.querySelector("#diagram-body .link-chart-wrap");
  const svg = document.querySelector("#diagram-body .link-chart-svg");
  if (!wrap || !svg) return;
  const baseWidth = Number(svg.dataset.baseWidth) || diagramUi.baseWidth || 760;
  const available = Math.max(280, wrap.clientWidth - 18);
  diagramUi.zoom = Math.min(1.15, Math.max(0.4, available / baseWidth));
  applyDiagramZoom();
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

function setDiagramHover(target) {
  const svg = document.querySelector("#diagram-body .link-chart-svg");
  if (!svg) return;
  svg.querySelectorAll(".is-hovered, .is-hover-neighbor, .is-hover-edge").forEach((el) => {
    el.classList.remove("is-hovered", "is-hover-neighbor", "is-hover-edge");
  });
  if (!target) return;
  const edge = target.closest(".lc-edge");
  if (edge) {
    edge.classList.add("is-hovered");
    svg.querySelectorAll(".lc-node").forEach((nodeEl) => {
      if (nodeEl.dataset.nodeId === edge.dataset.sourceId || nodeEl.dataset.nodeId === edge.dataset.targetId) {
        nodeEl.classList.add("is-hover-neighbor");
      }
    });
    return;
  }
  const node = target.closest(".lc-node");
  if (!node) return;
  node.classList.add("is-hovered");
  svg.querySelectorAll(".lc-edge").forEach((edgeEl) => {
    if (edgeEl.dataset.sourceId === node.dataset.nodeId || edgeEl.dataset.targetId === node.dataset.nodeId) {
      edgeEl.classList.add("is-hover-edge");
      const otherId = edgeEl.dataset.sourceId === node.dataset.nodeId ? edgeEl.dataset.targetId : edgeEl.dataset.sourceId;
      const other = svg.querySelector(`.lc-node[data-node-id="${CSS.escape(otherId || "")}"]`);
      if (other) other.classList.add("is-hover-neighbor");
    }
  });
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
    const startX = event.clientX;
    const startY = event.clientY;
    let moved = false;
    const onMove = (moveEvent) => {
      const dx = (moveEvent.clientX - startX) * scale;
      const dy = (moveEvent.clientY - startY) * scale;
      if (Math.abs(dx) + Math.abs(dy) > 3) moved = true;
      positions[nodeId] = {
        x: Math.min(Math.max(startPos.x + dx, 8), width - DIAGRAM_CARD_W - 8),
        y: Math.min(Math.max(startPos.y + dy, 8), height - DIAGRAM_CARD_H - 8),
      };
      updateDiagramGeometry(svg, positions);
    };
    const onUp = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      if (moved) {
        saveDiagramPositions(state.activeCaseId, positions);
        clickSuppressed = true;
        window.setTimeout(() => { clickSuppressed = false; }, 0);
      }
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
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
  svg.addEventListener("pointerover", (event) => setDiagramHover(event.target));
  svg.addEventListener("pointerleave", () => setDiagramHover(null));
  wrap.addEventListener("wheel", (event) => {
    if (!event.ctrlKey && !event.metaKey) return;
    event.preventDefault();
    const factor = event.deltaY < 0 ? 1.1 : 0.9;
    diagramUi.zoom = Math.min(2.4, Math.max(0.4, (Number(diagramUi.zoom) || 1) * factor));
    applyDiagramZoom();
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
  window.addEventListener("pointermove", onMove);
  window.addEventListener("pointerup", onUp);
  window.addEventListener("pointercancel", onUp);
}

function renderDiagram() {
  const container = document.getElementById("diagram-body");
  const stats = document.getElementById("diagram-stats");
  const legend = document.getElementById("diagram-legend");
  if (!container) return;
  const chart = state.diagram;
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  if (diagramUi.caseId !== state.activeCaseId) {
    diagramUi.caseId = state.activeCaseId;
    diagramUi.search = "";
    diagramUi.typeFilter = "all";
    diagramUi.statusFilter = "all";
    diagramUi.zoom = 1;
    diagramUi.selectedNodeId = null;
    diagramUi.selectedEdgeId = null;
  }
  if (diagramUi.selectedNodeId && !nodes.some((node) => String(node.id) === String(diagramUi.selectedNodeId))) {
    diagramUi.selectedNodeId = null;
  }
  if (diagramUi.selectedEdgeId && !edges.some((edge) => String(edge.id) === String(diagramUi.selectedEdgeId))) {
    diagramUi.selectedEdgeId = null;
  }
  populateDiagramFilterControls();
  syncDiagramControls();
  if (stats) stats.textContent = `${nodes.length} identities · ${edges.length} relationships`;
  if (legend) legend.innerHTML = diagramLegendMarkup(chart);
  if (!chart || !nodes.length) {
    container.innerHTML = `
      <div class="empty-note diagram-empty identity-empty">
        <div class="identity-empty-title">No identities in this link chart yet</div>
        <p class="muted small">Add a person, username, email, phone, profile, domain, organization, photo or location, attach retained evidence, then map typed relationships between identities.</p>
      </div>
    `;
    if (stats) stats.textContent = "0 identities · 0 relationships";
    return;
  }
  const { positions, width, height } = resolveDiagramPositions(chart);
  const svgMarkup = diagramSvgMarkup(chart, positions, width, height);
  container.innerHTML = `
    <div class="diagram-hint muted small">Drag cards to rearrange · drag canvas to pan · Ctrl+scroll to zoom · click an identity or relationship to inspect its evidence.</div>
    <div class="identity-graph-container">
      <div class="identity-graph-layout">
        <div class="identity-graph-main">
          <div id="diagram-filter-empty" class="empty-note hidden">No identities match the current search or filters.</div>
          <div class="link-chart-wrap" tabindex="0" aria-label="Scrollable identity link chart">${svgMarkup}</div>
        </div>
        <aside class="identity-inspector" id="diagram-inspector" aria-live="polite"></aside>
      </div>
    </div>
    ${diagramRelationshipCards(chart)}
  `;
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
  const evidenceOptions = (state.evidence || []).slice(0, 40).map((item) => `
    <label class="diagram-evidence-option">
      <input type="checkbox" name="diagram-entity-evidence-id" value="${esc(item.id)}">
      <span class="mono small">${esc(item.id)}</span>
      <span class="muted small">${esc(lcTruncate(item.source_url || "evidence", 54))}</span>
    </label>
  `).join("");
  openModal("IDENTITY GRAPH", "Add identity", `
    <form id="diagram-entity-form" class="form-grid identity-form">
      <div class="field-row">
        <div class="field">
          <label for="diagram-entity-name">Name / display label</label>
          <input id="diagram-entity-name" required placeholder="e.g. Albert / @abeb021 / abeb.tech">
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
          <label for="diagram-entity-username">Username / handle</label>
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
          <input id="diagram-entity-location" placeholder="City / region / country">
        </div>
        <div class="field">
          <label for="diagram-entity-platforms">Platforms (comma separated)</label>
          <input id="diagram-entity-platforms" placeholder="GitHub, Telegram, X">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-entity-profile-url">Profile URL</label>
          <input id="diagram-entity-profile-url" type="url" placeholder="https://...">
        </div>
        <div class="field">
          <label for="diagram-entity-photo-url">Photo / avatar URL</label>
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
          <label for="diagram-entity-confidence">Confidence (0–1, optional)</label>
          <input id="diagram-entity-confidence" type="number" min="0" max="1" step="0.05" placeholder="e.g. 0.8">
        </div>
      </div>
      <div class="field">
        <label for="diagram-entity-identifiers">Identifiers (comma separated)</label>
        <input id="diagram-entity-identifiers" placeholder="@handle, email, domain, url…">
      </div>
      <div class="field">
        <label>Link retained evidence (optional)</label>
        <div class="diagram-evidence-options">${evidenceOptions || `<div class="muted small">No retained evidence yet.</div>`}</div>
      </div>
      <div class="field">
        <label for="diagram-entity-notes">Notes</label>
        <textarea id="diagram-entity-notes" rows="2" placeholder="Why is this identity relevant?"></textarea>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="diagram-cancel-entity-btn">Cancel</button>
        <button type="submit" class="btn btn-primary">Add identity</button>
      </div>
    </form>
  `);
  document.getElementById("diagram-cancel-entity-btn").addEventListener("click", closeModal);
  document.getElementById("diagram-entity-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.submitter;
    if (submit) submit.disabled = true;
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
      toast(error.message, true);
      if (submit) submit.disabled = false;
    }
  });
}

function openAddRelationshipModal() {
  if (!state.activeCaseId) return;
  const nodes = (state.diagram?.nodes || []).filter((node) => node && node.id);
  if (nodes.length < 2) {
    toast("Add at least two identities first", true);
    return;
  }
  const options = nodes.map((node) =>
    `<option value="${esc(node.id)}">${esc(node.name || node.label || node.id)} (${esc(diagramEntityLabel(diagramEntityType(node)))})</option>`
  ).join("");
  const evidenceOptions = (state.evidence || []).slice(0, 40).map((item) => `
    <label class="diagram-evidence-option">
      <input type="checkbox" name="diagram-evidence-id" value="${esc(item.id)}">
      <span class="mono small">${esc(item.id)}</span>
      <span class="muted small">${esc(lcTruncate(item.source_url || "evidence", 58))}</span>
    </label>
  `).join("");
  openModal("IDENTITY GRAPH", "Add relationship", `
    <form id="diagram-relationship-form" class="form-grid">
      <div class="field-row">
        <div class="field">
          <label for="diagram-rel-source">Source identity</label>
          <select id="diagram-rel-source">${options}</select>
        </div>
        <div class="field">
          <label for="diagram-rel-target">Target identity</label>
          <select id="diagram-rel-target">${options}</select>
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
          <label for="diagram-rel-confidence">Confidence (0–1, optional)</label>
          <input id="diagram-rel-confidence" type="number" min="0" max="1" step="0.05" placeholder="e.g. 0.8">
        </div>
      </div>
      <div class="field">
        <label for="diagram-rel-note">Note / evidence summary</label>
        <input id="diagram-rel-note" placeholder="e.g. Same person: Telegram bio matches GitHub name">
      </div>
      <div class="field">
        <label>Link retained evidence (optional)</label>
        <div class="diagram-evidence-options">${evidenceOptions || `<div class="muted small">No retained evidence yet.</div>`}</div>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="diagram-cancel-rel-btn">Cancel</button>
        <button type="submit" class="btn btn-primary">Add relationship</button>
      </div>
    </form>
  `);
  document.getElementById("diagram-cancel-rel-btn").addEventListener("click", closeModal);
  document.getElementById("diagram-relationship-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.submitter;
    if (submit) submit.disabled = true;
    try {
      const sourceId = document.getElementById("diagram-rel-source").value;
      const targetId = document.getElementById("diagram-rel-target").value;
      if (sourceId === targetId) throw new Error("Source and target identities must be different");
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
  bind("diagram-fit-btn", fitDiagramToWidth);
  bind("diagram-zoom-in-btn", () => {
    diagramUi.zoom = Math.min(2.4, (Number(diagramUi.zoom) || 1) * 1.15);
    applyDiagramZoom();
  });
  bind("diagram-zoom-out-btn", () => {
    diagramUi.zoom = Math.max(0.4, (Number(diagramUi.zoom) || 1) / 1.15);
    applyDiagramZoom();
  });
  bind("diagram-layout-btn", () => {
    if (!state.activeCaseId) return;
    clearDiagramPositions(state.activeCaseId);
    renderDiagram();
    fitDiagramToWidth();
    toast("Layout reset to identity columns");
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
