import { NODE_COLORS, NODE_KINDS, canWrite, esc, externalAnchor, fmtTime, humanizeStatusLabel, hydrateProxiedPhotos, isRenderUnchanged, safeUrl, state, statusMarkup, themeColor } from "./core.js";
import { openDeleteEntityModal, openDiagramNode, openEditEntityModal, openMergeEntityModal, relationshipKindLabel } from "./diagram.js";
import { selectEvidence } from "./evidence.js";
import { closeModal, openModal, switchTab } from "./shell.js";

const MAP_NODE_KIND_LABELS = {
  question: "Question",
  hypothesis: "Hypothesis",
  lead: "Lead",
  entity: "Entity",
  evidence: "Evidence",
  finding: "Finding",
  contradiction: "Contradiction",
  gap: "Gap",
  report: "Report",
};

function mapNodeKindLabel(kind) {
  const key = String(kind || "").toLowerCase();
  return MAP_NODE_KIND_LABELS[key] || (key ? key.replace(/_/g, " ") : "Node");
}

function nodeTitle(node) {
  const id = node?.id || "";
  switch (node?.kind) {
    case "question": return node?.question || id || "Question";
    case "hypothesis": return node?.statement || id || "Hypothesis";
    case "lead": return node?.description || id || "Lead";
    case "entity": {
      const name = node?.name || "Unnamed identity";
      return node?.entity_type ? `${node.entity_type}: ${name}` : name;
    }
    case "evidence": return node?.summary || node?.evidence_id || id || "Evidence";
    case "finding": return node?.claim || id || "Finding";
    case "contradiction": return node?.description || id || "Contradiction";
    case "gap": {
      const question = node?.question || "Untitled gap";
      const reason = node?.reason || "";
      return reason ? `${question}, ${reason}` : question;
    }
    case "report": return node?.title || id || "Report";
    default: return node?.label || id || mapNodeKindLabel(node?.kind);
  }
}

const MAP_ENTITY_COLORS = {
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

const MAP_ENTITY_LABELS = {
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

const MAP_STATUS_COLORS = {
  confirmed: "#78d6a1",
  probable: "#86b1f4",
  candidate: "#e9bb6e",
  open: "#f2a35c",
  excluded: "#f08989",
};

const MAP_STATUS_DASH = {
  candidate: "4 3",
  open: "9 4",
  excluded: "2 3",
};

function mapEntityType(node) {
  return String(node?.entity_type || "other");
}

function mapEntityColor(node) {
  const type = mapEntityType(node);
  return themeColor(`--entity-${type}`, MAP_ENTITY_COLORS[type] || MAP_ENTITY_COLORS.other);
}

function mapStatusColor(status, fallback = "") {
  return themeColor(`--status-${status}`, fallback || MAP_STATUS_COLORS[status] || MAP_STATUS_COLORS.confirmed);
}

function mapNodeColor(kind) {
  return themeColor(`--node-${kind}`, NODE_COLORS[kind] || "#8aa3a0");
}

function mapEntityLabel(node) {
  return MAP_ENTITY_LABELS[mapEntityType(node)] || mapEntityType(node);
}

const MAP_MARK_FAMILIES = [
  { key: "identity", label: "Identity", shape: "circle", types: ["person", "username", "profile"] },
  { key: "infrastructure", label: "Infrastructure", shape: "square", types: ["organization", "domain", "url", "ip"] },
  { key: "artifact", label: "Artifact", shape: "diamond", types: ["photo"] },
  { key: "contact", label: "Contact", shape: "triangle", types: ["email", "phone", "location"] },
  { key: "note", label: "Note", shape: "hollow", types: ["other"] },
];
const MAP_MARK_SHAPE_BY_TYPE = {};
const MAP_MARK_FAMILY_BY_TYPE = {};
MAP_MARK_FAMILIES.forEach((family) => {
  family.types.forEach((type) => {
    MAP_MARK_SHAPE_BY_TYPE[type] = family.shape;
    MAP_MARK_FAMILY_BY_TYPE[type] = family;
  });
});

function mapMarkShape(type) {
  return MAP_MARK_SHAPE_BY_TYPE[String(type || "").toLowerCase()] || "hollow";
}

function mapMarkFamily(type) {
  return MAP_MARK_FAMILY_BY_TYPE[String(type || "").toLowerCase()] || MAP_MARK_FAMILIES[MAP_MARK_FAMILIES.length - 1];
}

function mapShapeSvg(shape, color, size = 11) {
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

function mapShapeGeometryMarkup(shape, radius, attrs = "", className = "") {
  const cls = className ? ` class="${esc(className)}"` : "";
  const extra = attrs ? ` ${attrs}` : "";
  const value = Math.max(1, Number(radius) || 24);
  if (shape === "square") {
    const side = value * 1.84;
    return `<rect${cls} x="${(-side / 2).toFixed(1)}" y="${(-side / 2).toFixed(1)}" width="${side.toFixed(1)}" height="${side.toFixed(1)}" rx="3"${extra}></rect>`;
  }
  if (shape === "diamond") {
    const tip = value * 1.12;
    return `<path${cls} d="M 0 ${(-tip).toFixed(1)} L ${tip.toFixed(1)} 0 L 0 ${tip.toFixed(1)} L ${(-tip).toFixed(1)} 0 Z"${extra}></path>`;
  }
  if (shape === "triangle") {
    return `<path${cls} d="M 0 ${(-value * 1.08).toFixed(1)} L ${(value * 1.04).toFixed(1)} ${(value * 0.88).toFixed(1)} L ${(-value * 1.04).toFixed(1)} ${(value * 0.88).toFixed(1)} Z"${extra}></path>`;
  }
  if (shape === "hollow") {
    return `<circle${cls} r="${value.toFixed(1)}"${extra}></circle>`;
  }
  return `<circle${cls} r="${value.toFixed(1)}"${extra}></circle>`;
}

function mapEntityBodyMarkup(shape, color, radius = 25) {
  const stroke = esc(color);
  if (shape === "hollow") {
    return mapShapeGeometryMarkup(
      shape,
      radius,
      `fill="none" stroke="${stroke}" stroke-width="1.6" stroke-dasharray="4 3"`,
      "g-entity-body"
    );
  }
  return mapShapeGeometryMarkup(
    shape,
    radius,
    `fill="${esc(themeColor("--surface", "#16171a"))}" stroke="${stroke}" stroke-width="1.5"`,
    "g-entity-body"
  );
}

function mapEntityRingMarkup(shape, statusColor, ringAttrs) {
  return mapShapeGeometryMarkup(
    shape,
    29,
    `fill="none" stroke="${esc(statusColor)}"${ringAttrs}`,
    "g-entity-ring"
  );
}

function mapEntityStatus(node) {
  const status = String(node?.status || "").toLowerCase();
  return ["confirmed", "probable", "candidate", "open", "excluded"].includes(status) ? status : "";
}

function mapEntityStatusMarkup(status) {
  if (!status) return "";
  return statusMarkup(status, {
    exception: (key) => key === "excluded",
    normalClass: (key) => `status-${key}`,
    pillClass: (key) => `identity-status-pill status-${key}`,
  });
}

function mapEntityPhoto(node) {
  return safeUrl(node?.photo_url || node?.avatar_url || "");
}

function mapInitials(name) {
  const text = String(name || "").replace(/^@/, "").trim();
  if (!text) return "?";
  const parts = text.split(/[\s._-]+/).filter(Boolean);
  if (parts.length > 1) return parts.slice(0, 2).map((part) => part[0]).join("").toUpperCase();
  return text.slice(0, 2).toUpperCase();
}

function mapEntityPairs(node) {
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

function mapRelationshipLabel(kind) {
  if (typeof relationshipKindLabel === "function") return relationshipKindLabel(kind);
  return String(kind || "related_to").replace(/_/g, " ");
}

function mapAvatarMarkup(node, extraClass = "") {
  const name = node?.name || node?.label || node?.id || "?";
  const photo = mapEntityPhoto(node);
  return `
    <div class="identity-avatar ${esc(extraClass)}" aria-hidden="true">
      <span class="identity-avatar-initials">${esc(mapInitials(name))}</span>
      ${photo ? `<img data-map-photo data-photo-url="${esc(photo)}" alt="" loading="lazy" hidden>` : ""}
    </div>
  `;
}

function bindMapPhotoFallbacks(root) {
  if (!root) return;
  hydrateProxiedPhotos(root);
}

function nodeMeta(node) {
  const bits = [];
  const status = String(node.status || "").trim();
  const statusKey = status.toLowerCase();
  const defaultOpen = statusKey === "open" && ["question", "hypothesis", "gap"].includes(String(node.kind || ""));
  if (status && !defaultOpen) bits.push(humanizeStatusLabel(status));
  if (node.kind === "finding" && node.evidence_ids) bits.push(`${node.evidence_ids.length} evidence`);
  if (node.kind === "entity") {
    if (node.identifiers && node.identifiers.length) bits.push(node.identifiers.slice(0, 2).join(", "));
    if (node.evidence_ids && node.evidence_ids.length) bits.push(`${node.evidence_ids.length} evidence`);
  }
  return bits.join(", ");
}

function bindMapNodeActivation(root) {
  if (!root) return;
  root.querySelectorAll("[data-node-id]").forEach((node) => {
    if (node.dataset.mapBound === "1") return;
    node.dataset.mapBound = "1";
    node.addEventListener("click", () => handleNodeClick(node.dataset.nodeId));
    node.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      handleNodeClick(node.dataset.nodeId);
    });
  });
}

function mapNodeRenderKey(node) {
  return [
    node?.id || "",
    node?.kind || "",
    node?.status || "",
    node?.confidence ?? "",
    node?.entity_type || "",
    node?.name || "",
    node?.username || "",
    node?.email || "",
    node?.phone || "",
    node?.organization || "",
    node?.location || "",
    node?.profile_url || "",
    node?.photo_url || "",
    node?.avatar_url || "",
    Array.isArray(node?.platforms) ? node.platforms.join(",") : "",
    Array.isArray(node?.identifiers) ? node.identifiers.join(",") : "",
    Array.isArray(node?.evidence_ids) ? node.evidence_ids.join(",") : "",
    node?.evidence_id || "",
    node?.created_at || "",
    node?.created_by || "",
    node?.reason || "",
    node?.question || "",
    node?.statement || "",
    node?.claim || "",
    node?.description || "",
    node?.title || "",
    node?.label || "",
    node?.summary || "",
  ];
}

function mapEdgeRenderKey(edge) {
  return [
    edge?.id || "",
    edge?.kind || "",
    edge?.source_id || "",
    edge?.target_id || "",
    edge?.same_as_status || "",
    Array.isArray(edge?.evidence_ids) ? edge.evidence_ids.length : 0,
    edge?.created_at || "",
    edge?.created_by || "",
  ];
}

function mapEvidenceRenderKey(item) {
  return [
    item?.id || "",
    item?.source_url || "",
    item?.retrieved_at || "",
    item?.sha256 || "",
    item?.size_bytes ?? "",
    item?.tool_call_id || "",
    item?.parser_version || "",
    Array.isArray(item?.redactions) ? item.redactions.join(",") : "",
  ];
}

function mapRenderSignature(map, view = state.mapView, theme = "dark", evidence = state.evidence) {
  const nodes = Array.isArray(map?.nodes) ? map.nodes : [];
  const edges = Array.isArray(map?.edges) ? map.edges : [];
  const evidenceList = Array.isArray(evidence) ? evidence : [];
  return JSON.stringify([
    view,
    theme,
    nodes.map(mapNodeRenderKey),
    edges.map(mapEdgeRenderKey),
    evidenceList.map(mapEvidenceRenderKey),
  ]);
}

let timelineFilterCleanup = null;

function teardownTimelineFilters() {
  if (typeof timelineFilterCleanup === "function") timelineFilterCleanup();
  timelineFilterCleanup = null;
}

function renderMap() {
  const map = state.map || { nodes: [], edges: [] };
  const theme = document.documentElement.getAttribute("data-theme") || "dark";
  if (isRenderUnchanged("map", mapRenderSignature(map, state.mapView, theme, state.evidence))) return;
  teardownTimelineFilters();
  document.getElementById("map-stats").textContent = `${map.nodes.length} nodes, ${map.edges.length} edges`;
  document.querySelectorAll("[data-map-view]").forEach((btn) => {
    const active = btn.dataset.mapView === state.mapView;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", String(active));
  });
  const board = document.getElementById("map-board");
  board.classList.toggle("map-board", state.mapView === "board");
  if (state.mapView === "graph") {
    board.innerHTML = renderGraphView(map);
    bindMapPhotoFallbacks(board);
    bindMapNodeActivation(board);
  } else if (state.mapView === "timeline") {
    const entries = mapTimelineEntries(map);
    board.innerHTML = renderTimelineView(map, entries);
    bindTimelineFilters(board, map, entries);
  } else if (state.mapView === "questions") {
    board.innerHTML = renderQuestionsView(map);
  } else if (state.mapView === "evidence") {
    board.innerHTML = renderEvidenceTableView();
    board.querySelectorAll("[data-open-evidence]").forEach((link) => {
      link.addEventListener("click", (event) => {
        event.preventDefault();
        switchTab("evidence");
        selectEvidence(link.dataset.openEvidence);
      });
    });
  } else {
    board.innerHTML = renderBoardView(map);
    bindMapPhotoFallbacks(board);
    bindMapNodeActivation(board);
  }
  const edges = document.getElementById("edge-list");
  if (!map.edges.length) {
    edges.innerHTML = `<div class="empty-note">No edges yet.</div>`;
  } else {
    const entityNames = new Map(
      (map.nodes || []).filter((node) => node.kind === "entity").map((node) => [node.id, node.name])
    );
    edges.innerHTML = map.edges.map((edge) => {
      const source = entityNames.get(edge.source_id) || edge.source_id;
      const target = entityNames.get(edge.target_id) || edge.target_id;
      const evidenceCount = Array.isArray(edge.evidence_ids) ? edge.evidence_ids.length : 0;
      return `
        <div class="edge-item">
          <span class="edge-kind">${esc(mapRelationshipLabel(edge.kind))}${edge.same_as_status ? ` (${esc(humanizeStatusLabel(edge.same_as_status))})` : ""}</span>
          <br>${esc(source)} to ${esc(target)}
          ${evidenceCount ? ` <span class="muted small">${esc(evidenceCount)} evidence</span>` : ""}
        </div>
      `;
    }).join("");
  }
}

function renderBoardView(map) {
  return NODE_KINDS.map((kind) => {
    const nodes = map.nodes.filter((node) => node.kind === kind);
    const cards = nodes.map((node) => {
      if (node.kind === "entity") {
        const type = mapEntityType(node);
        const color = mapEntityColor(node);
        const status = mapEntityStatus(node);
        const pairs = mapEntityPairs(node).slice(0, 3);
        const evidenceCount = Array.isArray(node.evidence_ids) ? node.evidence_ids.length : 0;
        return `
          <div class="node-card node-entity entity-node-card" data-node-id="${esc(node.id)}" data-node-kind="entity" role="button" tabindex="0" aria-label="Open identity ${esc(node.name || "Unnamed identity")}">
            <div class="entity-node-card-head">
              ${mapAvatarMarkup(node, "identity-avatar-sm")}
              <div class="entity-node-card-title">
                <span class="node-badge entity-node-badge" style="color:${color}">${mapShapeSvg(mapMarkShape(mapEntityType(node)), color, 10)} ${esc(mapEntityLabel(node))}</span>
                <div class="node-title">${esc(node.name || "Unnamed identity")}</div>
              </div>
            </div>
            ${pairs.length ? `
              <div class="entity-node-fields">
                ${pairs.map((pair) => `<span class="entity-node-field"><span class="lbl">${esc(pair.label)}</span> ${esc(pair.value)}</span>`).join("")}
              </div>
            ` : ""}
            <div class="row wrap gap-sm entity-node-badges">
              ${mapEntityStatusMarkup(status)}
              ${node.confidence !== null && node.confidence !== undefined ? `<span class="muted small">confidence ${esc(node.confidence)}</span>` : ""}
              ${evidenceCount ? `<span class="muted small">${esc(evidenceCount)} evidence</span>` : ""}
            </div>
            <div class="node-id">${esc(node.id)}</div>
          </div>
        `;
      }
      return `
        <div class="node-card node-${esc(node.kind)}" data-node-id="${esc(node.id)}" data-node-kind="${esc(node.kind)}" role="button" tabindex="0" aria-label="Open ${esc(mapNodeKindLabel(node.kind))} ${esc(nodeTitle(node))}">
          <span class="node-badge">${esc(mapNodeKindLabel(node.kind))}</span>
          <div class="node-title">${esc(nodeTitle(node))}</div>
          ${nodeMeta(node) ? `<div class="node-id">${esc(nodeMeta(node))}</div>` : ""}
          <div class="node-id">${esc(node.id)}</div>
        </div>
      `;
    }).join("");
    return `
      <div class="lane">
        <div class="lane-head">
          <span class="lane-title">${esc(mapNodeKindLabel(kind))}</span>
          <span class="lane-count">${nodes.length}</span>
        </div>
        ${cards || `<div class="muted small">-</div>`}
      </div>
    `;
  }).join("");
}

function renderGraphView(map) {
  if (!map.nodes.length) return `<div class="empty-note">No nodes in this link chart yet.</div>`;
  const width = 1000;
  const height = 600;
  const cx = width / 2;
  const cy = height / 2;
  const radius = map.nodes.length === 1 ? 0 : Math.min(250, 155 + map.nodes.length * 8);
  const positions = {};
  map.nodes.forEach((node, index) => {
    const angle = (2 * Math.PI * index) / map.nodes.length - Math.PI / 2;
    positions[node.id] = {
      x: cx + radius * Math.cos(angle),
      y: cy + radius * Math.sin(angle),
    };
  });
  const clipDefs = map.nodes.map((node, index) => {
    if (node.kind !== "entity" || !mapEntityPhoto(node)) return "";
    const shape = mapMarkShape(mapEntityType(node));
    return `<clipPath id="map-avatar-clip-${index}">${mapShapeGeometryMarkup(shape, 24, 'fill="#ffffff"')}</clipPath>`;
  }).join("");
  const edgeSvg = map.edges
    .filter((edge) => positions[edge.source_id] && positions[edge.target_id])
    .map((edge) => {
      const source = positions[edge.source_id];
      const target = positions[edge.target_id];
      const mx = (source.x + target.x) / 2;
      const my = (source.y + target.y) / 2;
      const dashed = edge.same_as_status === "candidate" ? ' stroke-dasharray="5 4"' : "";
      const label = mapRelationshipLabel(edge.kind);
      return `
        <line class="g-edge" x1="${source.x}" y1="${source.y}" x2="${target.x}" y2="${target.y}"${dashed}></line>
        <text class="g-edge-label" x="${mx}" y="${my - 5}" text-anchor="middle">${esc(label)}</text>
      `;
    })
    .join("");
  const nodeSvg = map.nodes
    .map((node, index) => {
      const position = positions[node.id];
      if (node.kind === "entity") {
        const color = mapEntityColor(node);
        const type = mapEntityType(node);
        const shape = mapMarkShape(type);
        const family = mapMarkFamily(type);
        const status = mapEntityStatus(node);
        const statusColor = mapStatusColor(status, color);
        let ringAttrs = "";
        if (status === "candidate") ringAttrs = ' stroke-width="1.8" stroke-dasharray="4 3"';
        else if (status === "open") ringAttrs = ' stroke-width="1.8" pathLength="100" stroke-dasharray="0 8 84 8"';
        else if (status === "probable") ringAttrs = ' stroke-width="1.4"';
        else if (status === "confirmed") ringAttrs = ' stroke-width="2"';
        else ringAttrs = ' stroke-width="1.2" stroke-opacity="0.55"';
        const bodyMarkup = mapEntityBodyMarkup(shape, color, 25);
        const excludedMark = status === "excluded"
          ? `<line class="g-entity-excluded" x1="-16" y1="16" x2="16" y2="-16" stroke="${esc(themeColor("--status-excluded", "#f08989"))}" stroke-width="1.4" stroke-opacity="0.75"></line>`
          : mapEntityRingMarkup(shape, statusColor, ringAttrs);
        const photo = mapEntityPhoto(node);
        const name = String(node.name || node.id);
        const short = name.length > 22 ? `${name.slice(0, 21)}…` : name;
        const initials = mapInitials(name);
        const statusAttr = status ? ` data-status="${esc(status)}"` : "";
        return `
          <g class="g-node g-node-entity g-status-${esc(status || "unrated")}" data-node-id="${esc(node.id)}" data-entity-type="${esc(type)}" data-mark-shape="${esc(shape)}" data-mark-family="${esc(family.key)}"${statusAttr} transform="translate(${position.x} ${position.y})" role="button" tabindex="0" aria-label="${esc(`${nodeTitle(node)}, ${family.label}${status ? `, ${humanizeStatusLabel(status)}` : ""}`)}">
            <title>${esc(nodeTitle(node))}, ${esc(family.label)}${status ? `, ${esc(humanizeStatusLabel(status))}` : ""}</title>
            ${bodyMarkup}
            <text class="g-entity-initials" y="4" text-anchor="middle" fill="${color}">${esc(initials)}</text>
            ${photo ? `<image class="g-entity-photo" data-map-avatar="1" data-photo-url="${esc(photo)}" x="-24" y="-24" width="48" height="48" opacity="0" preserveAspectRatio="xMidYMid slice" clip-path="url(#map-avatar-clip-${index})"></image>` : ""}
            ${excludedMark}
            <text class="g-entity-name" y="48" text-anchor="middle">${esc(short)}</text>
            <text class="g-entity-kind" y="62" text-anchor="middle" fill="${color}">${esc(mapEntityLabel(node))}</text>
          </g>
        `;
      }
      const label = nodeTitle(node);
      const short = label.length > 22 ? `${label.slice(0, 21)}…` : label;
      const color = mapNodeColor(node.kind);
      return `
        <g class="g-node" data-node-id="${esc(node.id)}" transform="translate(${position.x} ${position.y})" role="button" tabindex="0" aria-label="${esc(`${mapNodeKindLabel(node.kind)}: ${label}`)}">
          <title>${esc(label)}</title>
          <circle r="24" fill="${color}" fill-opacity="0.22" stroke="${color}"></circle>
          <text class="g-kind" y="-4" text-anchor="middle">${esc(mapNodeKindLabel(node.kind))}</text>
          <text y="10" text-anchor="middle">${esc(short)}</text>
        </g>
      `;
    })
    .join("");
  const presentEntityTypes = [...new Set(
    map.nodes.filter((node) => node.kind === "entity").map((node) => mapEntityType(node))
  )];
  const entityLegend = presentEntityTypes.map((type) => `
    <span class="legend-item">${mapShapeSvg(mapMarkShape(type), themeColor(`--entity-${type}`, MAP_ENTITY_COLORS[type] || MAP_ENTITY_COLORS.other), 11)}${esc(MAP_ENTITY_LABELS[type] || type)}</span>
  `).join("");
  const legend = NODE_KINDS.map((kind) => `
    <span class="legend-item"><span class="legend-dot" style="background:${mapNodeColor(kind)}"></span>${esc(mapNodeKindLabel(kind))}</span>
  `).join("");
  return `
    <div class="graph-wrap">
      <svg class="graph-svg" viewBox="0 0 ${width} ${height}" role="group" aria-label="Research map identity graph. Use Tab to focus nodes and Enter to open details.">
        <defs>${clipDefs}</defs>
        ${edgeSvg}
        ${nodeSvg}
      </svg>
    </div>
    <div class="graph-legend">
      ${entityLegend ? `<div class="graph-legend-group">${entityLegend}</div>` : ""}
      <div class="graph-legend-group">${legend}</div>
    </div>
  `;
}

function mapTimelineEntries(map) {
  const entries = [];
  map.nodes.forEach((node) => {
    entries.push({
      at: node.created_at || "",
      type: node.kind,
      typeLabel: mapNodeKindLabel(node.kind),
      id: node.id,
      label: nodeTitle(node),
      actor: node.created_by || "",
      kind: "node",
    });
  });
  map.edges.forEach((edge) => {
    entries.push({
      at: edge.created_at || "",
      type: `edge:${edge.kind}`,
      typeLabel: mapRelationshipLabel(edge.kind),
      id: edge.id,
      label: `${edge.source_id} to ${edge.target_id}`,
      actor: edge.created_by || "",
      kind: "edge",
    });
  });
  entries.sort((a, b) => String(a.at).localeCompare(String(b.at)));
  return entries;
}

function timelineEntryTypeLabel(entry) {
  if (!entry) return "";
  if (entry.typeLabel) return entry.typeLabel;
  const type = String(entry.type || "");
  if (type.startsWith("edge:")) return mapRelationshipLabel(type.slice(5));
  return mapNodeKindLabel(type);
}

function filterTimelineEntries(entries) {
  const filters = state.mapTimelineFilters || {};
  const query = String(filters.query || "").trim().toLowerCase();
  const type = String(filters.type || "all");
  const from = String(filters.from || "");
  const to = String(filters.to || "");
  return entries.filter((entry) => {
    if (type !== "all" && entry.type !== type) return false;
    if (query) {
      const haystack = `${entry.type} ${entry.typeLabel || ""} ${entry.label} ${entry.id} ${entry.actor}`.toLowerCase();
      if (!haystack.includes(query)) return false;
    }
    const date = String(entry.at || "").slice(0, 10);
    if (from && (!date || date < from)) return false;
    if (to && (!date || date > to)) return false;
    return true;
  });
}

function renderTimelineEntries(entries) {
  if (!entries.length) {
    return `<div class="empty-note">No timeline entries match these filters.</div>`;
  }
  return entries.map((entry) => {
    const timestamp = entry.at ? fmtTime(entry.at) : "";
    return `
    <div class="timeline-item">
      <div class="timeline-seq">${entry.kind === "edge" ? "edge" : "node"}</div>
      <div class="timeline-type">${esc(timelineEntryTypeLabel(entry))}<br><span class="muted">${esc(entry.actor)}</span></div>
      <div class="timeline-body">${timestamp ? `<span class="timeline-node-time">${esc(timestamp)}</span>` : ""}
${esc(entry.label)}
<span class="muted">, ${esc(entry.id)}</span></div>
    </div>
  `;
  }).join("");
}

function renderTimelineView(map, cachedEntries = null) {
  const entries = Array.isArray(cachedEntries) ? cachedEntries : mapTimelineEntries(map);
  if (!entries.length) return `<div class="empty-note">No map events to show in the timeline.</div>`;
  const filters = state.mapTimelineFilters || { query: "", type: "all", from: "", to: "" };
  const types = [...new Set(entries.map((entry) => entry.type))].sort();
  if (filters.type !== "all" && !types.includes(filters.type)) {
    state.mapTimelineFilters = { ...filters, type: "all" };
    filters.type = "all";
  }
  const typeOptions = [`<option value="all">All types</option>`]
    .concat(types.map((type) => {
      const sample = entries.find((entry) => entry.type === type);
      return `<option value="${esc(type)}" ${filters.type === type ? "selected" : ""}>${esc(timelineEntryTypeLabel(sample || { type }))}</option>`;
    }))
    .join("");
  const filtered = filterTimelineEntries(entries);
  const filterActive = Boolean(filters.query || filters.type !== "all" || filters.from || filters.to);
  return `
    <div class="timeline-filter-bar" role="search" aria-label="Filter map timeline">
      <div class="filter-field timeline-search-field">
        <label for="timeline-search">Search timeline</label>
        <input id="timeline-search" type="search" value="${esc(filters.query || "")}" placeholder="Label, ID, actor, type…" autocomplete="off">
      </div>
      <div class="filter-field">
        <label for="timeline-type-filter">Type</label>
        <select id="timeline-type-filter">${typeOptions}</select>
      </div>
      <div class="filter-field">
        <label for="timeline-date-from">From date</label>
        <input id="timeline-date-from" type="date" value="${esc(filters.from || "")}">
      </div>
      <div class="filter-field">
        <label for="timeline-date-to">To date</label>
        <input id="timeline-date-to" type="date" value="${esc(filters.to || "")}">
      </div>
      <button type="button" class="btn btn-ghost btn-sm" id="timeline-filter-clear-btn" ${filterActive ? "" : "disabled"}>Clear</button>
    </div>
    <div id="timeline-filter-status" class="timeline-filter-status muted small" role="status" aria-live="polite">Showing ${filtered.length} of ${entries.length} timeline entries.</div>
    <div id="timeline-list" class="map-timeline-list">${renderTimelineEntries(filtered)}</div>
  `;
}

function bindTimelineFilters(board, map, cachedEntries = null) {
  teardownTimelineFilters();
  const entries = Array.isArray(cachedEntries) ? cachedEntries : mapTimelineEntries(map);
  const list = () => document.getElementById("timeline-list");
  const statusLine = () => document.getElementById("timeline-filter-status");
  const clearButton = () => document.getElementById("timeline-filter-clear-btn");
  let updateFrame = 0;
  let searchTimer = 0;
  let disposed = false;
  const update = () => {
    if (disposed) return;
    if (updateFrame) {
      cancelAnimationFrame(updateFrame);
      updateFrame = 0;
    }
    const target = list();
    const filtered = filterTimelineEntries(entries);
    if (target) target.innerHTML = renderTimelineEntries(filtered);
    const status = statusLine();
    if (status) status.textContent = `Showing ${filtered.length} of ${entries.length} timeline entries.`;
    const filters = state.mapTimelineFilters || {};
    const clearBtn = clearButton();
    if (clearBtn) {
      clearBtn.disabled = !(filters.query || filters.type !== "all" || filters.from || filters.to);
    }
  };
  const scheduleUpdate = () => {
    if (disposed || updateFrame) return;
    updateFrame = requestAnimationFrame(() => {
      updateFrame = 0;
      if (!disposed) update();
    });
  };
  const cleanup = () => {
    if (disposed) return;
    disposed = true;
    if (updateFrame) {
      cancelAnimationFrame(updateFrame);
      updateFrame = 0;
    }
    if (searchTimer) {
      clearTimeout(searchTimer);
      searchTimer = 0;
    }
    if (search && typeof search.removeEventListener === "function") search.removeEventListener("input", onSearchInput);
    if (typeFilter && typeof typeFilter.removeEventListener === "function") typeFilter.removeEventListener("change", onTypeChange);
    if (fromInput && typeof fromInput.removeEventListener === "function") fromInput.removeEventListener("change", onFromChange);
    if (toInput && typeof toInput.removeEventListener === "function") toInput.removeEventListener("change", onToChange);
    if (clearBtn && typeof clearBtn.removeEventListener === "function") clearBtn.removeEventListener("click", onClearClick);
  };
  const search = document.getElementById("timeline-search");
  const typeFilter = document.getElementById("timeline-type-filter");
  const fromInput = document.getElementById("timeline-date-from");
  const toInput = document.getElementById("timeline-date-to");
  const clearBtn = document.getElementById("timeline-filter-clear-btn");
  function onSearchInput() {
    if (disposed) return;
    state.mapTimelineFilters.query = search.value || "";
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      searchTimer = 0;
      if (!disposed) scheduleUpdate();
    }, 80);
  }
  function onTypeChange() {
    if (disposed) return;
    state.mapTimelineFilters.type = typeFilter.value || "all";
    update();
  }
  function onFromChange() {
    if (disposed) return;
    state.mapTimelineFilters.from = fromInput.value || "";
    update();
  }
  function onToChange() {
    if (disposed) return;
    state.mapTimelineFilters.to = toInput.value || "";
    update();
  }
  function onClearClick() {
    if (disposed) return;
    state.mapTimelineFilters = { query: "", type: "all", from: "", to: "" };
    if (search) search.value = "";
    if (typeFilter) typeFilter.value = "all";
    if (fromInput) fromInput.value = "";
    if (toInput) toInput.value = "";
    update();
  }
  if (search) search.addEventListener("input", onSearchInput);
  if (typeFilter) typeFilter.addEventListener("change", onTypeChange);
  if (fromInput) fromInput.addEventListener("change", onFromChange);
  if (toInput) toInput.addEventListener("change", onToChange);
  if (clearBtn) clearBtn.addEventListener("click", onClearClick);
  timelineFilterCleanup = cleanup;
  void board;
}

function buildEdgeAdjacency(edges) {
  const adjacency = new Map();
  const add = (nodeId, edge) => {
    if (!nodeId || !edge) return;
    const key = String(nodeId);
    let list = adjacency.get(key);
    if (!list) {
      list = [];
      adjacency.set(key, list);
    }
    if (list[list.length - 1] !== edge) list.push(edge);
  };
  (Array.isArray(edges) ? edges : []).forEach((edge) => {
    add(edge?.source_id, edge);
    if (String(edge?.target_id || "") !== String(edge?.source_id || "")) {
      add(edge?.target_id, edge);
    }
  });
  return adjacency;
}

function renderQuestionsView(map) {
  const open = map.nodes.filter((node) => {
    if (node.kind === "question") return node.status === "open";
    if (node.kind === "hypothesis") return node.status === "open";
    if (node.kind === "gap") return node.status === "open";
    if (node.kind === "contradiction") return true;
    return false;
  });
  if (!open.length) return `<div class="empty-note">No open questions, hypotheses, or gaps.</div>`;
  const adjacency = buildEdgeAdjacency(map.edges);
  const linksFor = (nodeId) => (adjacency.get(String(nodeId)) || [])
    .map((edge) => `<span class="muted small">${esc(mapRelationshipLabel(edge.kind))} from ${esc(edge.source_id)} to ${esc(edge.target_id)}</span>`)
    .join(" ");
  return `
    <div class="question-grid">
      ${open.map((node) => `
        <div class="question-card">
          <div class="row wrap gap-sm" style="margin-bottom:6px">
            <span class="muted small" style="color:${mapNodeColor(node.kind)}">${esc(mapNodeKindLabel(node.kind))}</span>
            ${node.status && String(node.status).toLowerCase() !== "open" ? `<span class="muted small">${esc(humanizeStatusLabel(node.status))}</span>` : ""}
          </div>
          <h4>${esc(nodeTitle(node))}</h4>
          <div class="item-card-meta">${esc(node.id)}${node.reason ? `, ${esc(node.reason)}` : ""}</div>
          <div class="row wrap gap-sm" style="margin-top:9px">${linksFor(node.id) || `<span class="muted small">Unlinked</span>`}</div>
        </div>
      `).join("")}
    </div>
  `;
}

function renderEvidenceTableView() {
  if (!state.evidence.length) return `<div class="empty-note">No retained evidence yet.</div>`;
  return `
    <div class="table-scroll map-evidence-table-wrap">
      <table class="data-table map-evidence-table">
        <thead><tr><th scope="col">Evidence</th><th scope="col">Source URL</th><th scope="col">Retrieved</th><th scope="col">SHA-256</th><th scope="col">Size</th><th scope="col">Tool call</th><th scope="col">Parser</th><th scope="col">Redactions</th></tr></thead>
        <tbody>
          ${state.evidence.map((item) => {
            const sha = typeof item.sha256 === "string" ? item.sha256 : "";
            const retrievedAt = item.retrieved_at ? fmtTime(item.retrieved_at) : "";
            return `
            <tr>
              <td class="mono"><button type="button" class="chip-link" data-open-evidence="${esc(item.id)}">${esc(item.id)}</button></td>
              <td class="mono">${esc(item.source_url)}</td>
              <td>${retrievedAt ? esc(retrievedAt) : "-"}</td>
              <td class="mono">${sha ? `${esc(sha.slice(0, 16))}…` : "-"}</td>
              <td>${esc(item.size_bytes)} B</td>
              <td class="mono">${esc(item.tool_call_id)}</td>
              <td class="mono">${esc(item.parser_version)}</td>
              <td class="mono">${esc((item.redactions || []).join(", ") || "-")}</td>
            </tr>
          `;
          }).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function openMapEntityModal(node) {
  const map = state.map || { nodes: [], edges: [] };
  const pairs = mapEntityPairs(node);
  const status = mapEntityStatus(node);
  const identifiers = Array.isArray(node.identifiers) ? node.identifiers.filter(Boolean) : [];
  const evidenceIds = Array.isArray(node.evidence_ids) ? node.evidence_ids.filter(Boolean) : [];
  const relationships = (map.edges || []).filter(
    (edge) => edge.source_id === node.id || edge.target_id === node.id
  );
  const nameById = new Map((map.nodes || []).map((item) => [item.id, item.kind === "entity" ? item.name : item.id]));
  const profileUrl = safeUrl(node.profile_url);
  const attributes = node.attributes && typeof node.attributes === "object" ? Object.entries(node.attributes) : [];
  const fieldRows = [];
  if (profileUrl) {
    fieldRows.push(`<div class="identity-fact"><span class="lbl">Profile URL</span><span class="val">${externalAnchor(profileUrl, profileUrl, "identity-fact-link")}</span></div>`);
  }
  pairs.forEach((pair) => {
    if (pair.label === "Profile URL") return;
    const valueHtml = pair.label === "Photo URL"
      ? externalAnchor(pair.value, pair.value, "identity-fact-link")
      : esc(pair.value);
    fieldRows.push(`<div class="identity-fact"><span class="lbl">${esc(pair.label)}</span><span class="val">${valueHtml}</span></div>`);
  });
  const family = mapMarkFamily(mapEntityType(node));
  const shapeSvg = mapShapeSvg(mapMarkShape(mapEntityType(node)), mapEntityColor(node), 12);
  const modalPhoto = mapEntityPhoto(node);
  const modalPortrait = ["person", "profile", "photo"].includes(mapEntityType(node));
  openModal(node.name || "Identity", `
    <div class="identity-modal-head">
      ${mapAvatarMarkup(node, "identity-avatar-lg")}
      <div class="identity-inspector-title">
        <div class="identity-inspector-family">${shapeSvg}<span>${esc(family.label)}, ${esc(mapEntityLabel(node))}</span></div>
        <h3>${esc(node.name || node.id)}</h3>
        <div class="row wrap gap-sm">
          ${mapEntityStatusMarkup(status)}
          ${node.confidence !== null && node.confidence !== undefined ? `<span class="muted small">confidence ${esc(node.confidence)}</span>` : ""}
          <span class="mono muted small">${esc(node.id)}</span>
        </div>
      </div>
    </div>
    ${modalPhoto ? `<div class="identity-inspector-hero ${modalPortrait ? "is-portrait" : ""}"><img data-map-photo data-photo-url="${esc(modalPhoto)}" alt="" loading="lazy" hidden></div>` : ""}
    ${fieldRows.length ? `<div class="identity-facts">${fieldRows.join("")}</div>` : `<div class="empty-note">No identity fields yet.</div>`}
    ${identifiers.length ? `
      <div class="identity-inspector-section">
        <div class="identity-section-title">Identifiers</div>
        <div class="row wrap gap-sm">${identifiers.map((item) => `<span class="mono small">${esc(item)}</span>`).join("")}</div>
      </div>
    ` : ""}
    ${node.notes ? `<div class="identity-inspector-section"><div class="identity-section-title">Notes</div><p class="muted small identity-notes">${esc(node.notes)}</p></div>` : ""}
    ${attributes.length ? `
      <div class="identity-inspector-section">
        <div class="identity-section-title">Attributes</div>
        <div class="identity-facts">
          ${attributes.map(([key, value]) => `<div class="identity-fact"><span class="lbl">${esc(key)}</span><span class="val">${esc(typeof value === "object" ? JSON.stringify(value) : String(value))}</span></div>`).join("")}
        </div>
      </div>
    ` : ""}
    <div class="identity-inspector-section">
      <div class="identity-section-title">Evidence <span class="count">${evidenceIds.length}</span></div>
      ${evidenceIds.length
        ? `<div class="row wrap gap-sm">${evidenceIds.map((evidenceId) => `<button type="button" class="chip-link" data-map-evidence="${esc(evidenceId)}">${esc(evidenceId)}</button>`).join("")}</div>`
        : `<div class="empty-note">No evidence linked to this identity yet.</div>`}
    </div>
    <div class="identity-inspector-section">
      <div class="identity-section-title">Relationships <span class="count">${relationships.length}</span></div>
      ${relationships.length ? `
        <div class="stack">
          ${relationships.map((edge) => `
            <div class="identity-evidence-item">
              <div class="identity-rel-endpoints">${esc(nameById.get(edge.source_id) || edge.source_id)} <span class="muted">to</span> ${esc(nameById.get(edge.target_id) || edge.target_id)}</div>
              <div class="identity-rel-meta">${esc(mapRelationshipLabel(edge.kind))}${edge.same_as_status ? `, ${esc(humanizeStatusLabel(edge.same_as_status))}` : ""}${edge.confidence !== null && edge.confidence !== undefined ? `, confidence ${esc(edge.confidence)}` : ""}</div>
              ${edge.note ? `<div class="muted small">${esc(edge.note)}</div>` : ""}
            </div>
          `).join("")}
        </div>
      ` : `<div class="empty-note">No relationships yet.</div>`}
    </div>
    <div class="identity-inspector-actions">
      ${canWrite() ? `
      <button type="button" class="btn btn-ghost btn-sm" data-map-edit-entity="${esc(node.id)}">Edit</button>
      <button type="button" class="btn btn-ghost btn-sm" data-map-merge-entity="${esc(node.id)}">Merge duplicate</button>
      <button type="button" class="btn btn-danger btn-sm" data-map-delete-entity="${esc(node.id)}">Delete</button>
      ` : ""}
      <button type="button" class="btn btn-ghost btn-sm" data-map-open-chart="${esc(node.id)}">Open in link chart</button>
      <button type="button" class="btn btn-ghost btn-sm" data-map-open-dossier>Open dossier</button>
    </div>
  `);
  const modalContent = document.getElementById("modal-content");
  bindMapPhotoFallbacks(modalContent);
  modalContent.querySelectorAll("[data-map-evidence]").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeModal();
      switchTab("evidence");
      selectEvidence(btn.dataset.mapEvidence);
    });
  });
  modalContent.querySelectorAll("[data-map-open-chart]").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeModal();
      switchTab("diagram");
      if (typeof openDiagramNode === "function") openDiagramNode(btn.dataset.mapOpenChart);
    });
  });
  modalContent.querySelectorAll("[data-map-open-dossier]").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeModal();
      switchTab("dossier");
    });
  });
  modalContent.querySelectorAll("[data-map-edit-entity]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const entityId = btn.dataset.mapEditEntity;
      if (typeof openEditEntityModal === "function") {
        closeModal();
        openEditEntityModal(entityId);
      }
    });
  });
  modalContent.querySelectorAll("[data-map-merge-entity]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const entityId = btn.dataset.mapMergeEntity;
      if (typeof openMergeEntityModal === "function") {
        closeModal();
        openMergeEntityModal(entityId);
      }
    });
  });
  modalContent.querySelectorAll("[data-map-delete-entity]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const entityId = btn.dataset.mapDeleteEntity;
      if (typeof openDeleteEntityModal === "function") {
        closeModal();
        openDeleteEntityModal(entityId);
      }
    });
  });
}

function handleNodeClick(nodeId) {
  const node = (state.map?.nodes || []).find((item) => item.id === nodeId);
  if (!node) return;
  if (node.kind === "evidence") {
    switchTab("evidence");
    selectEvidence(node.evidence_id);
    return;
  }
  if (node.kind === "entity") {
    openMapEntityModal(node);
    return;
  }
  if (node.kind === "finding") {
    switchTab("review");
    return;
  }
  openModal("Research map node", `
    <pre class="raw">${esc(JSON.stringify(node, null, 2))}</pre>
  `);
}

export { nodeTitle, MAP_ENTITY_COLORS, MAP_ENTITY_LABELS, MAP_STATUS_COLORS, MAP_STATUS_DASH, mapEntityType, mapEntityColor, mapStatusColor, mapNodeColor, mapEntityLabel, MAP_MARK_FAMILIES, MAP_MARK_SHAPE_BY_TYPE, MAP_MARK_FAMILY_BY_TYPE, mapMarkShape, mapMarkFamily, mapShapeSvg, mapShapeGeometryMarkup, mapEntityBodyMarkup, mapEntityRingMarkup, mapEntityStatus, mapEntityPhoto, mapInitials, mapEntityPairs, mapRelationshipLabel, mapAvatarMarkup, bindMapPhotoFallbacks, nodeMeta, bindMapNodeActivation, mapNodeRenderKey, mapEdgeRenderKey, mapEvidenceRenderKey, mapRenderSignature, renderMap, renderBoardView, renderGraphView, mapTimelineEntries, filterTimelineEntries, renderTimelineEntries, renderTimelineView, bindTimelineFilters, teardownTimelineFilters, buildEdgeAdjacency, renderQuestionsView, renderEvidenceTableView, openMapEntityModal, handleNodeClick };
