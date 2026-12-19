function nodeTitle(node) {
  switch (node.kind) {
    case "question": return node.question;
    case "hypothesis": return node.statement;
    case "lead": return node.description;
    case "entity": return `${node.entity_type}: ${node.name}`;
    case "evidence": return node.summary || node.evidence_id;
    case "finding": return node.claim;
    case "contradiction": return node.description;
    case "gap": return `${node.question} — ${node.reason}`;
    case "report": return node.title;
    default: return node.id;
  }
}

function nodeMeta(node) {
  const bits = [];
  if (node.status) bits.push(node.status);
  if (node.kind === "finding" && node.evidence_ids) bits.push(`${node.evidence_ids.length} evidence`);
  if (node.kind === "entity" && node.identifiers && node.identifiers.length) bits.push(node.identifiers.join(", "));
  return bits.join(" · ");
}

const MAP_VIEW_HINTS = {
  board: "Board · scan questions, hypotheses, leads, entities, evidence, findings and gaps in lanes.",
  graph: "Entity graph · click any node to inspect its details; edges show typed relationships.",
  timeline: "Timeline · map nodes and edges ordered by creation time.",
  questions: "Open questions · unresolved questions, hypotheses, gaps and contradictions with links.",
  evidence: "Evidence table · click an evidence ID to open the raw snapshot and provenance.",
};

function renderMap() {
  const map = state.map || { nodes: [], edges: [] };
  document.getElementById("map-stats").textContent = `${map.nodes.length} nodes · ${map.edges.length} edges`;
  const hint = document.getElementById("map-hint");
  if (hint) hint.textContent = MAP_VIEW_HINTS[state.mapView] || MAP_VIEW_HINTS.board;
  document.querySelectorAll("[data-map-view]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.mapView === state.mapView);
  });
  const board = document.getElementById("map-board");
  board.classList.toggle("map-board", state.mapView === "board");
  if (state.mapView === "graph") {
    board.innerHTML = renderGraphView(map);
    board.querySelectorAll("[data-node-id]").forEach((node) => {
      node.addEventListener("click", () => handleNodeClick(node.dataset.nodeId));
    });
  } else if (state.mapView === "timeline") {
    board.innerHTML = renderTimelineView(map);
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
    board.querySelectorAll("[data-node-id]").forEach((card) => {
      card.addEventListener("click", () => handleNodeClick(card.dataset.nodeId));
    });
  }
  const edges = document.getElementById("edge-list");
  if (!map.edges.length) {
    edges.innerHTML = `<div class="empty-note">No edges yet.</div>`;
  } else {
    edges.innerHTML = map.edges.map((edge) => `
      <div class="edge-item">
        <span class="edge-kind">${esc(edge.kind)}${edge.same_as_status ? ` (${esc(edge.same_as_status)})` : ""}</span>
        <br>${esc(edge.source_id)} → ${esc(edge.target_id)}
      </div>
    `).join("");
  }
}

function renderBoardView(map) {
  return NODE_KINDS.map((kind) => {
    const nodes = map.nodes.filter((node) => node.kind === kind);
    const cards = nodes.map((node) => `
      <div class="node-card node-${esc(node.kind)}" data-node-id="${esc(node.id)}" data-node-kind="${esc(node.kind)}">
        <span class="node-badge">${esc(node.kind)}</span>
        <div class="node-title">${esc(nodeTitle(node))}</div>
        ${nodeMeta(node) ? `<div class="node-id">${esc(nodeMeta(node))}</div>` : ""}
        <div class="node-id">${esc(node.id)}</div>
      </div>
    `).join("");
    return `
      <div class="lane">
        <div class="lane-head">
          <span class="lane-title">${esc(kind)}</span>
          <span class="lane-count">${nodes.length}</span>
        </div>
        ${cards || `<div class="muted small">—</div>`}
      </div>
    `;
  }).join("");
}

function renderGraphView(map) {
  if (!map.nodes.length) return `<div class="empty-note">No nodes to graph yet.</div>`;
  const width = 1000;
  const height = 560;
  const cx = width / 2;
  const cy = height / 2;
  const radius = map.nodes.length === 1 ? 0 : Math.min(245, 150 + map.nodes.length * 8);
  const positions = {};
  map.nodes.forEach((node, index) => {
    const angle = (2 * Math.PI * index) / map.nodes.length - Math.PI / 2;
    positions[node.id] = {
      x: cx + radius * Math.cos(angle),
      y: cy + radius * Math.sin(angle),
    };
  });
  const edgeSvg = map.edges
    .filter((edge) => positions[edge.source_id] && positions[edge.target_id])
    .map((edge) => {
      const source = positions[edge.source_id];
      const target = positions[edge.target_id];
      const mx = (source.x + target.x) / 2;
      const my = (source.y + target.y) / 2;
      return `
        <line class="g-edge" x1="${source.x}" y1="${source.y}" x2="${target.x}" y2="${target.y}"></line>
        <text class="g-edge-label" x="${mx}" y="${my - 3}" text-anchor="middle">${esc(edge.kind)}</text>
      `;
    })
    .join("");
  const nodeSvg = map.nodes
    .map((node) => {
      const position = positions[node.id];
      const label = nodeTitle(node);
      const short = label.length > 22 ? `${label.slice(0, 21)}…` : label;
      const color = NODE_COLORS[node.kind] || "#8aa3a0";
      return `
        <g class="g-node" data-node-id="${esc(node.id)}" transform="translate(${position.x} ${position.y})">
          <title>${esc(label)}</title>
          <circle r="24" fill="${color}" fill-opacity="0.22" stroke="${color}"></circle>
          <text class="g-kind" y="-4" text-anchor="middle">${esc(node.kind)}</text>
          <text y="10" text-anchor="middle">${esc(short)}</text>
        </g>
      `;
    })
    .join("");
  const legend = NODE_KINDS.map((kind) => `
    <span class="legend-item"><span class="legend-dot" style="background:${NODE_COLORS[kind]}"></span>${esc(kind)}</span>
  `).join("");
  return `
    <div class="graph-wrap">
      <svg class="graph-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="Research map entity graph">
        ${edgeSvg}
        ${nodeSvg}
      </svg>
    </div>
    <div class="graph-legend">${legend}</div>
  `;
}

function renderTimelineView(map) {
  const entries = [];
  map.nodes.forEach((node) => {
    entries.push({
      at: node.created_at || "",
      type: node.kind,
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
      id: edge.id,
      label: `${edge.source_id} → ${edge.target_id}`,
      actor: edge.created_by || "",
      kind: "edge",
    });
  });
  entries.sort((a, b) => String(a.at).localeCompare(String(b.at)));
  if (!entries.length) return `<div class="empty-note">No map events to show in the timeline.</div>`;
  return `
    <div class="map-timeline-list">
      ${entries.map((entry) => `
        <div class="timeline-item">
          <div class="timeline-seq">${entry.kind === "edge" ? "↔" : "●"}</div>
          <div class="timeline-type">${esc(entry.type)}<br><span class="muted">${esc(entry.actor)}</span></div>
          <div class="timeline-body"><span class="timeline-node-time">${esc(fmtTime(entry.at))}</span>
${esc(entry.label)}
<span class="muted"> · ${esc(entry.id)}</span></div>
        </div>
      `).join("")}
    </div>
  `;
}

function renderQuestionsView(map) {
  const open = map.nodes.filter((node) => {
    if (node.kind === "question") return node.status === "open";
    if (node.kind === "hypothesis") return node.status === "open";
    if (node.kind === "gap") return node.status === "open";
    if (node.kind === "contradiction") return true;
    return false;
  });
  if (!open.length) return `<div class="empty-note">No open questions, hypotheses, or gaps. The map has no unresolved items.</div>`;
  const linksFor = (nodeId) => map.edges
    .filter((edge) => edge.source_id === nodeId || edge.target_id === nodeId)
    .map((edge) => `<span class="pill">${esc(edge.kind)} · ${esc(edge.source_id)} → ${esc(edge.target_id)}</span>`)
    .join(" ");
  return `
    <div class="question-grid">
      ${open.map((node) => `
        <div class="question-card">
          <div class="row wrap gap-sm" style="margin-bottom:6px">
            <span class="pill" style="border-color:${NODE_COLORS[node.kind]};color:${NODE_COLORS[node.kind]}">${esc(node.kind)}</span>
            ${node.status ? `<span class="pill">${esc(node.status)}</span>` : ""}
          </div>
          <h4>${esc(nodeTitle(node))}</h4>
          <div class="item-card-meta">${esc(node.id)}${node.reason ? ` · ${esc(node.reason)}` : ""}</div>
          <div class="row wrap gap-sm" style="margin-top:9px">${linksFor(node.id) || `<span class="muted small">Unlinked</span>`}</div>
        </div>
      `).join("")}
    </div>
  `;
}

function renderEvidenceTableView() {
  if (!state.evidence.length) return `<div class="empty-note">No retained evidence yet.</div>`;
  return `
    <div style="overflow-x:auto">
      <table class="data-table">
        <thead><tr><th>Evidence</th><th>Source URL</th><th>Retrieved</th><th>SHA-256</th><th>Size</th><th>Tool call</th><th>Parser</th><th>Redactions</th></tr></thead>
        <tbody>
          ${state.evidence.map((item) => `
            <tr>
              <td class="mono"><a href="#" data-open-evidence="${esc(item.id)}" style="color:var(--accent)">${esc(item.id)}</a></td>
              <td class="mono">${esc(item.source_url)}</td>
              <td>${esc(fmtTime(item.retrieved_at))}</td>
              <td class="mono">${esc(item.sha256.slice(0, 16))}…</td>
              <td>${esc(item.size_bytes)} B</td>
              <td class="mono">${esc(item.tool_call_id)}</td>
              <td class="mono">${esc(item.parser_version)}</td>
              <td class="mono">${esc((item.redactions || []).join(", ") || "—")}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function handleNodeClick(nodeId) {
  const node = (state.map?.nodes || []).find((item) => item.id === nodeId);
  if (!node) return;
  if (node.kind === "evidence") {
    switchTab("evidence");
    selectEvidence(node.evidence_id);
    return;
  }
  if (node.kind === "finding") {
    switchTab("review");
    return;
  }
  openModal("NODE DETAIL", "Research map node", `
    <pre class="raw">${esc(JSON.stringify(node, null, 2))}</pre>
  `);
}
