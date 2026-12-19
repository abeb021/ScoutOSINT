/* Detective link chart: interactive entity-relationship diagram + AI-friendly exports. */

const DIAGRAM_ENTITY_TYPES = ["person", "username", "email", "phone", "organization", "domain", "other"];
const DIAGRAM_ENTITY_COLORS = {
  person: "#7aa7f0",
  username: "#b08fe8",
  email: "#ef7a7a",
  phone: "#ef7a7a",
  organization: "#6fcf97",
  domain: "#f2a35c",
  other: "#8f939c",
};
const DIAGRAM_RELATIONSHIP_KINDS = [
  "same_as",
  "related_to",
  "associated_with",
  "owns",
  "operates",
  "controls",
  "uses",
  "works_at",
  "member_of",
  "located_in",
  "contacted_via",
  "communicates_with",
  "alias_of",
  "founded",
  "led_by",
];
const DIAGRAM_CARD_W = 204;
const DIAGRAM_CARD_H = 78;
const DIAGRAM_COL_GAP = 64;
const DIAGRAM_ROW_GAP = 26;
const DIAGRAM_MARGIN_X = 34;
const DIAGRAM_MARGIN_TOP = 76;
const DIAGRAM_MARGIN_BOTTOM = 38;

function relationshipKindLabel(kind) {
  return String(kind || "related_to").replace(/_/g, " ");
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

function diagramDefaultLayout(chart) {
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const columns = new Map();
  for (const node of nodes) {
    const type = String(node.entity_type || node.type || "other");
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
    420,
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

function lcEscape(value) {
  return esc(String(value ?? ""));
}

function lcTruncate(value, max = 25) {
  const text = String(value ?? "");
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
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

function diagramSvgMarkup(chart, positions, width, height) {
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  const edgeParts = edges.map((edge, index) => {
    const sourcePos = positions[String(edge.source_id)];
    const targetPos = positions[String(edge.target_id)];
    if (!sourcePos || !targetPos) return "";
    const geometry = lcEdgeGeometry(sourcePos, targetPos, index);
    const label = relationshipKindLabel(edge.kind) + (edge.status ? ` · ${edge.status}` : "");
    const labelWidth = Math.min(240, Math.max(54, label.length * 6.2 + 12));
    const dashed = edge.status === "candidate" ? ' stroke-dasharray="6 5"' : "";
    return `
      <g class="lc-edge" data-edge-id="${esc(edge.id)}" data-source-id="${esc(edge.source_id)}" data-target-id="${esc(edge.target_id)}" data-bend="${index}">
        <path d="M ${geometry.sx.toFixed(1)} ${geometry.sy.toFixed(1)} Q ${geometry.cx.toFixed(1)} ${geometry.cy.toFixed(1)} ${geometry.tx.toFixed(1)} ${geometry.ty.toFixed(1)}" fill="none" stroke="#737986" stroke-width="1.7"${dashed} marker-end="url(#lc-arrow)"></path>
        <rect x="${(geometry.mx - labelWidth / 2).toFixed(1)}" y="${(geometry.my - 18).toFixed(1)}" width="${labelWidth.toFixed(1)}" height="17" rx="5" fill="#0f1011" fill-opacity="0.92"></rect>
        <text x="${geometry.mx.toFixed(1)}" y="${(geometry.my - 6).toFixed(1)}" text-anchor="middle" fill="#b6bbc4" font-family="monospace" font-size="9">${esc(lcTruncate(label, 38))}</text>
      </g>
    `;
  }).join("");

  const nodeParts = nodes.map((node) => {
    const id = String(node.id);
    const position = positions[id] || { x: DIAGRAM_MARGIN_X, y: DIAGRAM_MARGIN_TOP };
    const type = String(node.entity_type || node.type || "other");
    const color = DIAGRAM_ENTITY_COLORS[type] || DIAGRAM_ENTITY_COLORS.other;
    const name = String(node.name || node.label || id);
    const identifiers = (Array.isArray(node.identifiers) ? node.identifiers : []).slice(0, 2).join(" · ");
    const notes = lcTruncate(String(node.notes || ""), 44);
    return `
      <g class="lc-node" data-node-id="${esc(id)}" transform="translate(${position.x} ${position.y})" tabindex="0" role="button" aria-label="${esc(name)} (${esc(type)})">
        <title>${esc(name)} — ${esc(type)}${node.degree ? ` · ${node.degree} link(s)` : ""}</title>
        <rect width="${DIAGRAM_CARD_W}" height="${DIAGRAM_CARD_H}" rx="10" fill="#16171a" stroke="${color}" stroke-width="1.4"></rect>
        <rect width="5" height="${DIAGRAM_CARD_H}" rx="2" fill="${color}"></rect>
        <text x="14" y="20" fill="${color}" font-family="monospace" font-size="9" letter-spacing="0.06em">${esc(type.toUpperCase())}</text>
        <text x="14" y="40" fill="#eef0f2" font-family="sans-serif" font-size="13" font-weight="600">${esc(lcTruncate(name, 26))}</text>
        <text x="14" y="56" fill="#8f939c" font-family="monospace" font-size="9">${esc(lcTruncate(identifiers, 32))}</text>
        <text x="14" y="70" fill="#6f747e" font-family="sans-serif" font-size="9">${esc(notes)}</text>
      </g>
    `;
  }).join("");

  const title = chart?.title || chart?.case_id || "Relationship chart";
  const summary = chart?.summary || {};
  return `
    <svg class="link-chart-svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Relationship link chart for ${esc(title)}">
      <defs>
        <marker id="lc-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="#737986"></path>
        </marker>
      </defs>
      <rect width="${width}" height="${height}" rx="14" fill="#121315"></rect>
      <text x="20" y="32" fill="#eef0f2" font-family="sans-serif" font-size="16" font-weight="650">${esc(lcTruncate(title, 72))}</text>
      <text x="20" y="52" fill="#8f939c" font-family="sans-serif" font-size="11">${esc(String(summary.entities || 0))} entities · ${esc(String(summary.relationships || 0))} relationships · ${esc(String(summary.evidence_links || 0))} evidence links</text>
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

function diagramRelationshipCards(chart) {
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  if (!edges.length) {
    return `<div class="empty-note">No relationships yet. Use <strong>+ Relationship</strong> to connect entities.</div>`;
  }
  return `
    <div class="diagram-relationship-list">
      ${edges.map((edge) => {
        const evidence = Array.isArray(edge.evidence) ? edge.evidence : [];
        const status = edge.status ? `<span class="pill">${esc(edge.status)}</span>` : "";
        const confidence = edge.confidence !== null && edge.confidence !== undefined
          ? `<span class="pill">confidence ${esc(edge.confidence)}</span>`
          : "";
        return `
          <div class="diagram-relationship-card" data-diagram-rel="${esc(edge.id)}">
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

function renderDiagram() {
  const container = document.getElementById("diagram-body");
  const stats = document.getElementById("diagram-stats");
  if (!container) return;
  const chart = state.diagram;
  const nodes = Array.isArray(chart?.nodes) ? chart.nodes : [];
  const edges = Array.isArray(chart?.edges) ? chart.edges : [];
  if (stats) {
    stats.textContent = `${nodes.length} entities · ${edges.length} relationships`;
  }
  if (!chart || !nodes.length) {
    container.innerHTML = `
      <div class="empty-note diagram-empty">
        No entities in this link chart yet. Add a person, username, domain, organization or email,
        then connect them with evidence-backed relationships.
      </div>
    `;
    return;
  }
  const { positions, width, height } = resolveDiagramPositions(chart);
  const svgMarkup = diagramSvgMarkup(chart, positions, width, height);
  container.innerHTML = `
    <div class="diagram-hint muted small">Drag cards to rearrange · click a card or relationship line to inspect · layout is saved locally.</div>
    <div class="link-chart-wrap">${svgMarkup}</div>
    ${diagramRelationshipCards(chart)}
  `;
  const svg = container.querySelector(".link-chart-svg");
  if (!svg) return;
  let clickSuppressed = false;
  svg.addEventListener("pointerdown", (event) => {
    const node = event.target.closest(".lc-node");
    if (!node || event.button > 0) return;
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
    const node = event.target.closest(".lc-node");
    if (!node) return;
    event.preventDefault();
    openDiagramNode(node.dataset.nodeId);
  });
  container.querySelectorAll("[data-diagram-rel]").forEach((card) => {
    card.addEventListener("click", (event) => {
      if (event.target.closest("[data-diagram-evidence]")) return;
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
}

function openDiagramNode(nodeId) {
  const node = (state.diagram?.nodes || []).find((item) => String(item.id) === String(nodeId));
  if (!node) return;
  const identifiers = Array.isArray(node.identifiers) ? node.identifiers : [];
  const relationships = (state.diagram?.edges || []).filter(
    (edge) => edge.source_id === nodeId || edge.target_id === nodeId
  );
  openModal("LINK CHART", node.name || node.label || node.id, `
    <div class="kv-table-wrapper">
      <table class="kv-table">
        <tr><td>Node ID</td><td class="mono">${esc(node.id)}</td></tr>
        <tr><td>Type</td><td>${esc(node.entity_type || node.type)}</td></tr>
        <tr><td>Identifiers</td><td class="mono">${esc(identifiers.join(", ") || "—")}</td></tr>
        <tr><td>Notes</td><td>${esc(node.notes || "—")}</td></tr>
        <tr><td>Links</td><td>${esc(String(node.degree || relationships.length))}</td></tr>
      </table>
    </div>
    <h3 class="mt">Relationships</h3>
    <div class="stack">
      ${relationships.map((edge) => `
        <div class="item-card">
          <div class="item-card-title">${esc(edge.source_name || edge.source_id)} <span class="accent">→</span> ${esc(edge.target_name || edge.target_id)}</div>
          <div class="item-card-meta">${esc(relationshipKindLabel(edge.kind))}${edge.status ? ` · ${esc(edge.status)}` : ""}${edge.confidence !== null && edge.confidence !== undefined ? ` · confidence ${esc(edge.confidence)}` : ""}</div>
          ${edge.note ? `<div class="muted small">${esc(edge.note)}</div>` : ""}
        </div>
      `).join("") || `<div class="empty-note">No relationships.</div>`}
    </div>
  `);
}

function openDiagramEdge(edgeId) {
  const edge = (state.diagram?.edges || []).find((item) => String(item.id) === String(edgeId));
  if (!edge) return;
  const evidence = Array.isArray(edge.evidence) ? edge.evidence : [];
  openModal("RELATIONSHIP", `${edge.source_name || edge.source_id} → ${edge.target_name || edge.target_id}`, `
    <div class="kv-table-wrapper">
      <table class="kv-table">
        <tr><td>Relationship</td><td>${esc(relationshipKindLabel(edge.kind))}</td></tr>
        <tr><td>Edge ID</td><td class="mono">${esc(edge.id)}</td></tr>
        <tr><td>Source</td><td>${esc(edge.source_name || edge.source_id)} <span class="mono muted">(${esc(edge.source_id)})</span></td></tr>
        <tr><td>Target</td><td>${esc(edge.target_name || edge.target_id)} <span class="mono muted">(${esc(edge.target_id)})</span></td></tr>
        <tr><td>Status</td><td>${esc(edge.status || "—")}</td></tr>
        <tr><td>Confidence</td><td>${esc(edge.confidence !== null && edge.confidence !== undefined ? edge.confidence : "—")}</td></tr>
        <tr><td>Note</td><td>${esc(edge.note || "—")}</td></tr>
      </table>
    </div>
    <h3 class="mt">Evidence</h3>
    <div class="stack">
      ${evidence.map((ev) => `
        <div class="item-card">
          <div class="mono">${esc(ev.id)}</div>
          <div class="muted small">${esc(ev.source_url || "")}</div>
        </div>
      `).join("") || `<div class="empty-note">No linked evidence on this relationship.</div>`}
    </div>
  `);
}

function openAddEntityModal() {
  if (!state.activeCaseId) return;
  openModal("LINK CHART", "Add entity", `
    <form id="diagram-entity-form" class="form-grid">
      <div class="field">
        <label for="diagram-entity-name">Name</label>
        <input id="diagram-entity-name" required placeholder="e.g. Albert / @abeb021 / abeb.tech">
      </div>
      <div class="field-row">
        <div class="field">
          <label for="diagram-entity-type">Entity type</label>
          <select id="diagram-entity-type">
            ${DIAGRAM_ENTITY_TYPES.map((type) => `<option value="${esc(type)}">${esc(type)}</option>`).join("")}
          </select>
        </div>
        <div class="field">
          <label for="diagram-entity-identifiers">Identifiers (comma separated)</label>
          <input id="diagram-entity-identifiers" placeholder="@handle, email, domain, url…">
        </div>
      </div>
      <div class="field">
        <label for="diagram-entity-notes">Notes</label>
        <textarea id="diagram-entity-notes" rows="2" placeholder="Why is this entity relevant?"></textarea>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="diagram-cancel-entity-btn">Cancel</button>
        <button type="submit" class="btn btn-primary">Add entity</button>
      </div>
    </form>
  `);
  document.getElementById("diagram-cancel-entity-btn").addEventListener("click", closeModal);
  document.getElementById("diagram-entity-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = event.submitter;
    if (submit) submit.disabled = true;
    try {
      const identifiers = document.getElementById("diagram-entity-identifiers").value
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      await api(`/api/cases/${state.activeCaseId}/entities`, {
        method: "POST",
        body: {
          name: document.getElementById("diagram-entity-name").value.trim(),
          entity_type: document.getElementById("diagram-entity-type").value,
          identifiers,
          notes: document.getElementById("diagram-entity-notes").value.trim() || null,
        },
      });
      closeModal();
      await refreshCaseData(false);
      switchTab("diagram");
      toast("Entity added");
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
    toast("Add at least two entities first", true);
    return;
  }
  const options = nodes.map((node) =>
    `<option value="${esc(node.id)}">${esc(node.name || node.label || node.id)} (${esc(node.entity_type || node.type || "other")})</option>`
  ).join("");
  const evidenceOptions = (state.evidence || []).slice(0, 40).map((item) => `
    <label class="diagram-evidence-option">
      <input type="checkbox" name="diagram-evidence-id" value="${esc(item.id)}">
      <span class="mono small">${esc(item.id)}</span>
      <span class="muted small">${esc(lcTruncate(item.source_url || "evidence", 58))}</span>
    </label>
  `).join("");
  openModal("LINK CHART", "Add relationship", `
    <form id="diagram-relationship-form" class="form-grid">
      <div class="field-row">
        <div class="field">
          <label for="diagram-rel-source">Source entity</label>
          <select id="diagram-rel-source">${options}</select>
        </div>
        <div class="field">
          <label for="diagram-rel-target">Target entity</label>
          <select id="diagram-rel-target">${nodes.length > 1 ? nodes.slice(1).map((node) => `<option value="${esc(node.id)}">${esc(node.name || node.label || node.id)} (${esc(node.entity_type || node.type || "other")})</option>`).join("") : options}</select>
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
      const evidenceIds = [...document.querySelectorAll('input[name="diagram-evidence-id"]:checked')]
        .map((input) => input.value);
      const confidenceRaw = document.getElementById("diagram-rel-confidence").value.trim();
      const body = {
        source_id: document.getElementById("diagram-rel-source").value,
        target_id: document.getElementById("diagram-rel-target").value,
        kind: document.getElementById("diagram-rel-kind").value,
        note: document.getElementById("diagram-rel-note").value.trim() || null,
        evidence_ids: evidenceIds,
        confidence: confidenceRaw === "" ? null : Number(confidenceRaw),
      };
      await api(`/api/cases/${state.activeCaseId}/relationships`, { method: "POST", body });
      closeModal();
      await refreshCaseData(false);
      switchTab("diagram");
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
    const ext = format === "mermaid" ? "mmd" : format;
    const mime = format === "svg"
      ? "image/svg+xml;charset=utf-8"
      : format === "json"
        ? "application/json;charset=utf-8"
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
  bind("dossier-copy-ai-btn", copyDossierAiBrief);
  bind("report-copy-ai-btn", copyReportAiBrief);
}
