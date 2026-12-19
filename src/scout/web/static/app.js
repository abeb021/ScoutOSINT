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
  dossierLoading: false,
  mcpConfig: null,
  mcpEditingId: null,
  providers: null,
  providersDefault: "default",
  providersActive: null,
  providersEditingId: null,
  providersTestResult: null,
  providersError: null,
  activeTab: "dossier",
  mapView: "board",
  team: null,
  actor: null,
  newMemberToken: null,
  pollTimer: null,
  modalMode: null,
  chatEvents: [],
  localMessages: {},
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

function fmtTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
}

function toast(message, isError = false) {
  const node = document.getElementById("toast");
  node.textContent = message;
  node.classList.toggle("error", isError);
  node.classList.remove("hidden");
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => node.classList.add("hidden"), 4200);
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

function renderCaseList() {
  const container = document.getElementById("case-list");
  const count = document.getElementById("case-count");
  if (count) count.textContent = state.cases.length;
  const query = (state.caseSearch || "").trim().toLowerCase();
  const items = state.cases.filter((item) => {
    if (!query) return true;
    return `${item.title} ${item.selector} ${item.question || ""}`.toLowerCase().includes(query);
  });
  if (!state.cases.length) {
    container.innerHTML = `<div class="empty-note">No sessions yet. Start a chat to begin.</div>`;
    return;
  }
  if (!items.length) {
    container.innerHTML = `<div class="empty-note">No sessions match “${esc(state.caseSearch)}”.</div>`;
    return;
  }
  container.innerHTML = items
    .map((item) => `
      <button class="case-item ${item.id === state.activeCaseId ? "active" : ""}" data-case-id="${esc(item.id)}">
        <div class="case-item-title">${esc(item.title)}</div>
        <div class="case-item-meta">${esc(item.selector)} · ${esc(item.status)}</div>
      </button>
    `)
    .join("");
  container.querySelectorAll("[data-case-id]").forEach((btn) => {
    btn.addEventListener("click", () => selectCase(btn.dataset.caseId));
  });
}

function renderHeader() {
  const c = state.activeCase;
  if (!c) return;
  const topbarLabel = document.getElementById("topbar-case-label");
  if (topbarLabel) topbarLabel.textContent = c.title;
  document.getElementById("case-id").textContent = `SESSION · ${c.id}`;
  document.getElementById("case-title").textContent = c.title;
  document.getElementById("case-meta").innerHTML = `
    <span class="pill">selector ${esc(c.selector)}</span>
    <span class="pill">mode ${esc(c.status)}</span>
    <span class="pill">created ${esc(fmtTime(c.created_at))}</span>
  `;
  const latest = state.runs[0];
  const pill = document.getElementById("active-run-status");
  if (latest) {
    pill.textContent = `latest run · ${latest.status}`;
    pill.className = `run-status-pill status-${latest.status}`;
  } else {
    pill.className = "run-status-pill hidden";
  }
  const scope = document.getElementById("case-scope");
  scope.innerHTML = `
    <div class="scope-row"><div class="lbl">Question</div><div>${esc(c.question)}</div></div>
    <div class="scope-row"><div class="lbl">Selector</div><div>${esc(c.selector)}</div></div>
    <div class="scope-row"><div class="lbl">Scope</div><div>${esc(c.scope)}</div></div>
    <div class="scope-row"><div class="lbl">Authorization</div><div>${esc(c.authorization)}</div></div>
  `;
}

// ------------------------------------------------------------------ chat session UI

function payloadOf(event) {
  return event && typeof event.payload === "object" && event.payload ? event.payload : {};
}

function shortText(value, max = 220) {
  const text = String(value ?? "").replace(/\s+/g, " ").trim();
  if (!text) return "";
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function deriveTitleFromMessage(text) {
  const clean = String(text || "").replace(/\s+/g, " ").trim();
  if (!clean) return "New investigation";
  return clean.length > 60 ? clean.slice(0, 60).trim() : clean;
}

function deriveSelectorFromMessage(text) {
  const raw = String(text || "").trim();
  if (!raw) return "";
  const handle = raw.match(/(?:^|[^\w])@([A-Za-z0-9_][A-Za-z0-9_.-]{0,40})/);
  if (handle) return `@${handle[1]}`;
  const tokenMatch = raw.match(/(?:https?:\/\/[^\s<>"')]+|(?:www\.)?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:\/[^\s<>"')]*)?)/i);
  if (tokenMatch) {
    const token = tokenMatch[0].replace(/[.,;:!?]+$/, "");
    try {
      const candidate = /^[a-z]+:\/\//i.test(token) ? token : `https://${token}`;
      const url = new URL(candidate);
      if (url.hostname && url.hostname.includes(".")) {
        return url.hostname.replace(/^www\./i, "");
      }
    } catch (_) {
      // fall through to string stripping
    }
    const stripped = token
      .replace(/^[a-z]+:\/\//i, "")
      .replace(/^www\./i, "")
      .split(/[/?#]/)[0];
    if (stripped) return stripped;
  }
  return raw.slice(0, 200);
}

function runBudgetDefaults() {
  return { max_tool_calls: 12, max_tokens: 120000, max_cost_usd: 5, max_seconds: 300 };
}

function readRunOptions(message) {
  const mode = document.getElementById("run-mode")?.value || "restricted";
  const playbook = document.getElementById("run-playbook")?.value || "person_username";
  const providerProfile = document.getElementById("run-provider")?.value || "default";
  const maxSteps = Number(document.getElementById("run-max-steps")?.value) || 12;
  const budget = {
    max_tool_calls: Number(document.getElementById("run-budget-tool-calls")?.value) || 12,
    max_tokens: Number(document.getElementById("run-budget-tokens")?.value) || 120000,
    max_cost_usd: Number(document.getElementById("run-budget-cost")?.value ?? 5),
    max_seconds: Number(document.getElementById("run-budget-seconds")?.value ?? 300),
  };
  const payload = {
    mode,
    playbook,
    max_steps: maxSteps,
    provider_profile: providerProfile,
    budget,
  };
  if (message !== undefined && message !== null) payload.message = message;
  return payload;
}

function chatStepHtml(event) {
  const p = payloadOf(event);
  const type = String(event.type || "event");
  const tag = (text, cls = "") => `<span class="chat-step-tag ${cls}">${esc(text)}</span>`;
  const wrap = (kind, line, detail = "", extra = "") => `
    <div class="chat-step step-${kind}">
      <span class="chat-step-dot" aria-hidden="true"></span>
      <div class="chat-step-main">
        <div class="chat-step-line">${line}</div>
        ${detail}${extra}
      </div>
    </div>`;
  switch (type) {
    case "model_turn": {
      const action = String(p.action || "turn").replace(/_/g, " ");
      const bits = [];
      if (p.parse_error) bits.push(tag("parse error", "tag-red"));
      if (Number(p.repair_attempts || 0) > 0) bits.push(tag(`repaired ×${p.repair_attempts}`, "tag-amber"));
      const detail = p.response_text
        ? `<div class="chat-step-detail">${esc(shortText(p.response_text, 260))}</div>`
        : "";
      return wrap("planner", `${tag("planner", "tag-blue")}<span class="chat-step-label">${esc(action)}</span>${bits.join("")}`, detail);
    }
    case "tool_call_requested": {
      const rationale = p.rationale ? `<div class="chat-step-detail">${esc(p.rationale)}</div>` : "";
      const risk = Array.isArray(p.risk_reasons) && p.risk_reasons.length
        ? `<div class="chat-step-risk">risk: ${esc(p.risk_reasons.join(", "))}</div>`
        : "";
      const args = p.arguments !== undefined
        ? `<code class="chat-step-code">${esc(shortText(JSON.stringify(p.arguments), 320))}</code>`
        : "";
      return wrap("tool", `${tag("tool")}<span class="chat-step-label">${esc(p.tool_name || p.tool || "tool call")}</span>`, rationale + risk + args);
    }
    case "tool_call_approved":
      return wrap("tool", `${tag("approved", "tag-green")}<span class="chat-step-label">${esc(p.tool_name || p.tool_id || "tool approved")}</span>`);
    case "tool_call_denied":
      return wrap("denied", `${tag("denied", "tag-red")}<span class="chat-step-label">${esc(p.tool_name || p.tool_id || "tool denied")}</span>`,
        p.reason ? `<div class="chat-step-detail">${esc(p.reason)}</div>` : "");
    case "tool_call_executed": {
      const status = String(p.status || "ok");
      const ok = ["ok", "success", "completed", "cached"].includes(status.toLowerCase());
      const bits = [];
      if (p.duration_ms !== undefined && p.duration_ms !== null) bits.push(tag(`${p.duration_ms} ms`));
      if (p.cached) bits.push(tag("cached", "tag-blue"));
      if (p.evidence_id) bits.push(tag("evidence", "tag-green"));
      return wrap(ok ? "tool" : "failed",
        `${tag(ok ? "executed" : "tool failed", ok ? "tag-green" : "tag-red")}<span class="chat-step-label">${esc(p.tool_name || "tool")}</span><span class="chat-step-tag">${esc(status)}</span>${bits.join("")}`);
    }
    case "evidence_stored": {
      const rec = p.record && typeof p.record === "object" ? p.record : p;
      const url = rec.source_url || rec.url || p.source_url || "";
      const title = rec.title || rec.source_title || "";
      const label = shortText(title || url || "retained source", 110);
      const linked = url ? externalAnchor(url, label) : esc(label);
      const meta = [];
      if (rec.parser_version) meta.push(`parser ${rec.parser_version}`);
      if (rec.sha256) meta.push(`sha ${String(rec.sha256).slice(0, 12)}…`);
      return wrap("evidence", `${tag("evidence", "tag-green")}<span class="chat-step-label">${linked}</span>`,
        meta.length ? `<div class="chat-step-detail">${esc(meta.join(" · "))}</div>` : "");
    }
    case "finding_proposed":
    case "finding_confirmed":
    case "finding_rejected": {
      const status = String(p.status || type.replace("finding_", ""));
      const cls = status === "confirmed" ? "tag-green" : (status === "rejected" ? "tag-red" : "tag-amber");
      return wrap("finding", `${tag("finding", cls)}<span class="chat-step-label">${esc(shortText(p.claim || p.finding_id || "finding", 240))}</span>`);
    }
    case "contradiction_recorded":
      return wrap("contradiction", `${tag("contradiction", "tag-red")}<span class="chat-step-label">${esc(shortText(p.description || p.claim || "contradiction", 240))}</span>`);
    case "gap_recorded":
      return wrap("gap", `${tag("gap", "tag-amber")}<span class="chat-step-label">${esc(shortText(p.question || "Open question", 180))}</span>`,
        p.reason ? `<div class="chat-step-detail">${esc(p.reason)}</div>` : "");
    case "approval_requested":
      return wrap("gap", `${tag("approval requested", "tag-amber")}<span class="chat-step-label">${esc(p.tool_name || p.tool_id || "tool approval")}</span>`,
        p.rationale ? `<div class="chat-step-detail">${esc(p.rationale)}</div>` : "");
    case "approval_resolved": {
      const approved = Boolean(p.approved) || String(p.status || "").toLowerCase() === "approved";
      return wrap("tool", `${tag(`approval ${approved ? "approved" : "denied"}`, approved ? "tag-green" : "tag-red")}<span class="chat-step-label">${esc(p.tool_id || p.tool_name || "approval")}</span>`);
    }
    case "analyst_decision":
      return wrap("finding", `${tag("analyst decision")}<span class="chat-step-label">${esc(p.decision || "decision")} ${esc(p.finding_id || "")}</span>`,
        p.note ? `<div class="chat-step-detail">${esc(p.note)}</div>` : "");
    case "run_steered":
      return wrap("planner", `${tag("steered", "tag-blue")}<span class="chat-step-label">Analyst note</span>`,
        p.note ? `<div class="chat-step-detail">${esc(p.note)}</div>` : "");
    case "branch_forked":
      return wrap("planner", `${tag("branch forked")}<span class="chat-step-label">${esc(p.branch_id || p.parent_run_id || "")}</span>`);
    case "branch_merged":
      return wrap("planner", `${tag("branch merged", "tag-green")}<span class="chat-step-label">${esc(p.branch_id || "")}</span>`);
    case "context_compacted":
      return wrap("planner", `${tag("context compacted")}<span class="chat-step-label">${esc(shortText(p.summary || "", 160))}</span>`);
    case "attachment_stored":
      return wrap("evidence", `${tag("attachment", "tag-green")}<span class="chat-step-label">${esc(p.filename || p.name || p.attachment_id || "attachment")}</span>`);
    default: {
      const raw = JSON.stringify(p);
      const detail = raw && raw !== "{}" ? `<code class="chat-step-code">${esc(shortText(raw, 240))}</code>` : "";
      return wrap("planner", `${tag("event")}<span class="chat-step-label">${esc(type.replace(/_/g, " "))}</span>`, detail);
    }
  }
}

function runStatsFromEvents(runEvents) {
  const findings = new Set();
  const evidence = new Set();
  let gaps = 0;
  let tools = 0;
  for (const event of runEvents) {
    const p = payloadOf(event);
    if (["finding_proposed", "finding_confirmed", "finding_rejected"].includes(event.type)) {
      const key = p.finding_id || p.claim;
      if (key) findings.add(String(key));
    }
    if (event.type === "gap_recorded") gaps += 1;
    if (event.type === "evidence_stored") {
      const rec = p.record && typeof p.record === "object" ? p.record : p;
      const id = rec.id || rec.evidence_id || p.evidence_id || rec.sha256 || rec.source_url;
      if (id) evidence.add(String(id));
    }
    if (event.type === "tool_call_executed") {
      tools += 1;
      if (p.evidence_id) evidence.add(String(p.evidence_id));
    }
  }
  return { findings: findings.size, gaps, evidence: evidence.size, tools };
}

function chatUserBubble(text, meta = "") {
  if (!String(text || "").trim()) return "";
  return `
    <div class="chat-msg user">
      <div class="chat-msg-stack">
        <div class="chat-bubble user-bubble">${esc(String(text).trim())}</div>
        ${meta ? `<div class="chat-msg-meta">${esc(meta)}</div>` : ""}
      </div>
    </div>
  `;
}

function chatAssistantRun(run, runEvents) {
  const completed = [...runEvents].reverse().find((event) => event.type === "run_completed");
  const cp = completed ? payloadOf(completed) : {};
  const summary = cp.summary || run.summary || "";
  let status = run.status || "unknown";
  if (status === "unknown" && completed) status = "completed";
  const stats = runStatsFromEvents(runEvents);
  const chips = [];
  if (stats.findings) chips.push(`<span class="chat-run-chip chip-green">${stats.findings} finding${stats.findings === 1 ? "" : "s"}</span>`);
  if (stats.gaps) chips.push(`<span class="chat-run-chip chip-amber">${stats.gaps} gap${stats.gaps === 1 ? "" : "s"}</span>`);
  if (stats.evidence) chips.push(`<span class="chat-run-chip">${stats.evidence} evidence retained</span>`);
  if (stats.tools) chips.push(`<span class="chat-run-chip">${stats.tools} tool call${stats.tools === 1 ? "" : "s"}</span>`);
  let body = "";
  if (summary) {
    body = `<div class="chat-summary-text">${esc(summary)}</div>`;
  } else if (status === "running") {
    body = `<div><span class="chat-status-dot"></span>Investigating this session…</div>`;
  } else if (status === "awaiting_approval") {
    body = `<div><span class="chat-status-dot amber"></span>Waiting for your approval to continue.</div>`;
  } else if (status === "failed") {
    body = `<div><span class="chat-status-dot red"></span>Run failed${run.error ? `: ${esc(run.error)}` : "."}</div>`;
  } else if (status === "cancelled") {
    body = `<div><span class="chat-status-dot red"></span>Run cancelled.</div>`;
  } else if (status === "paused") {
    body = `<div>Run paused. Resume it from Runs &amp; replay.</div>`;
  } else if (completed) {
    body = `<div>Run completed${cp.stop_reason ? ` · ${esc(cp.stop_reason)}` : ""}.</div>`;
  } else {
    body = `<div>Run ${esc(status)}.</div>`;
  }
  const actions = `
    <div class="chat-bubble-actions">
      <button class="btn btn-ghost btn-sm" type="button" data-chat-open-tab="dossier">Open dossier</button>
      <button class="btn btn-ghost btn-sm" type="button" data-chat-open-tab="report">View report</button>
    </div>
  `;
  return `
    <div class="chat-msg assistant">
      <div class="chat-avatar" aria-hidden="true">S</div>
      <div class="chat-msg-stack">
        <div class="chat-bubble assistant-bubble">
          ${body}
          ${chips.length ? `<div class="chat-run-chips">${chips.join("")}</div>` : ""}
          ${actions}
        </div>
        <div class="chat-msg-meta">
          <span>run ${esc(String(run.id || "—").slice(0, 18))}</span>
          <span>·</span>
          <span>${esc(status)}</span>
        </div>
      </div>
    </div>
  `;
}

function renderChat(options = {}) {
  if (!state.activeCaseId) return;
  const thread = document.getElementById("chat-thread");
  if (!thread) return;
  const events = (Array.isArray(state.chatEvents) ? state.chatEvents.slice() : [])
    .sort((a, b) => Number(a.seq ?? 0) - Number(b.seq ?? 0));
  const localMessages = state.localMessages[state.activeCaseId] || [];
  const pendingApprovals = (state.approvals || []).filter((item) => item.status === "pending");
  const runsKey = (state.runs || []).map((run) => [run.id, run.status, run.summary || ""]);
  const signature = JSON.stringify({
    caseId: state.activeCaseId,
    question: state.activeCase?.question || "",
    events: events.map((event) => [event.seq, event.type, event.run_id]),
    runs: runsKey,
    approvals: pendingApprovals.map((item) => [item.id, item.tool_id]),
    local: localMessages.map((item) => item.content),
  });
  if (signature === state.chatSignature && !options.force) return;

  const wasNearBottom = !state.chatSignature
    || (thread.scrollHeight - thread.scrollTop - thread.clientHeight < 90)
    || Boolean(options.forceScroll);
  const openKeys = state._chatOpenSteps || (state._chatOpenSteps = new Set());
  const seenSteps = state._chatSeenSteps || (state._chatSeenSteps = new Set());
  thread.querySelectorAll(".chat-steps[open]").forEach((node) => {
    if (node.dataset.stepsKey) openKeys.add(node.dataset.stepsKey);
  });
  state.chatSignature = signature;

  const parts = [];
  const question = String(state.activeCase?.question || "").trim();
  let skippedQuestionEvent = false;
  if (question) parts.push(chatUserBubble(question, "session question"));

  if (!(state.runs || []).length) {
    const starters = [
      "Who is @demo? Map public profiles and linked accounts.",
      "Check domain example.com for infrastructure and DNS.",
      "Is this email sender legitimate? Assess sender@example.com.",
    ];
    parts.push(`
      <div class="chat-starters">
        <div class="chat-starters-label">Try a follow-up or start the run</div>
        <div class="chat-starters-grid">
          ${starters.map((text) => `<button type="button" class="chat-starter-btn" data-chat-suggestion="${esc(text)}">${esc(text)}</button>`).join("")}
        </div>
      </div>
    `);
  }

  const eventsByRun = new Map();
  for (const event of events) {
    const key = event.run_id || "__none__";
    if (!eventsByRun.has(key)) eventsByRun.set(key, []);
    eventsByRun.get(key).push(event);
  }
  const runMap = new Map((state.runs || []).map((run) => [run.id, run]));
  const orderedRunIds = [];
  const seenRuns = new Set();
  (state.runs || [])
    .slice()
    .sort((a, b) => String(a.created_at || "").localeCompare(String(b.created_at || "")))
    .forEach((run) => {
      if (!seenRuns.has(run.id)) {
        seenRuns.add(run.id);
        orderedRunIds.push(run.id);
      }
    });
  for (const event of events) {
    if (event.run_id && !seenRuns.has(event.run_id)) {
      seenRuns.add(event.run_id);
      orderedRunIds.push(event.run_id);
    }
  }

  for (const runId of orderedRunIds) {
    const run = runMap.get(runId) || { id: runId, status: "unknown", created_at: "" };
    const runEvents = eventsByRun.get(runId) || [];
    for (const event of runEvents) {
      if (event.type !== "user_message") continue;
      const p = payloadOf(event);
      const content = String(p.content ?? p.message ?? p.text ?? "").trim();
      if (!content) continue;
      if (!skippedQuestionEvent && runId === orderedRunIds[0] && question && content === question) {
        skippedQuestionEvent = true;
        continue;
      }
      const when = event.timestamp ? fmtTime(event.timestamp) : "";
      parts.push(chatUserBubble(content, when ? `you · ${when}` : "you"));
    }
    const stepEvents = runEvents.filter((event) => !["user_message", "run_started", "run_completed", "case_created"].includes(event.type));
    const completed = [...runEvents].reverse().find((event) => event.type === "run_completed");
    const status = run.status || "unknown";
    if (stepEvents.length) {
      const key = String(run.id || "run");
      const isOpen = openKeys.has(key) || (!seenSteps.has(key) && status === "running" && !completed);
      const live = status === "running" ? `<span class="chat-steps-live">live</span>` : "";
      parts.push(`
        <div class="chat-activity-wrap">
          <details class="chat-steps" data-steps-key="${esc(key)}" ${isOpen ? "open" : ""}>
            <summary>
              <span class="chat-steps-title">Investigation steps</span>
              <span class="chat-steps-count">${stepEvents.length}</span>
              ${live}
            </summary>
            <div class="chat-steps-body">${stepEvents.map(chatStepHtml).join("")}</div>
          </details>
        </div>
      `);
      seenSteps.add(key);
    }
    if (completed || (state.runs || []).some((item) => item.id === runId)) {
      parts.push(chatAssistantRun(run, runEvents));
    }
  }

  if (localMessages.length) {
    const eventCounts = {};
    let ignoreTotal = skippedQuestionEvent ? 1 : 0;
    for (const event of events) {
      if (event.type !== "user_message") continue;
      const p = payloadOf(event);
      const content = String(p.content ?? p.message ?? p.text ?? "").trim();
      if (!content) continue;
      if (ignoreTotal > 0 && content === question) {
        ignoreTotal -= 1;
        continue;
      }
      eventCounts[content] = (eventCounts[content] || 0) + 1;
    }
    for (const message of localMessages) {
      const content = String(message.content || "").trim();
      if (!content) continue;
      if ((eventCounts[content] || 0) > 0) {
        eventCounts[content] -= 1;
        continue;
      }
      parts.push(chatUserBubble(content, "you · sending…"));
    }
  }

  for (const item of pendingApprovals) {
    parts.push(`
      <div class="chat-approval-wrap">
        <div class="chat-approval">
          <div class="chat-approval-head">
            <span class="pill status-awaiting_approval">approval needed</span>
            <span class="chat-approval-title">${esc(item.tool_id || item.tool_name || "Tool approval")}</span>
          </div>
          <div class="chat-approval-desc">${esc(item.rationale || "Analyst approval required before this active tool can run.")}</div>
          ${item.arguments !== undefined ? `<pre class="chat-approval-args">${esc(JSON.stringify(item.arguments, null, 2))}</pre>` : ""}
          <div class="chat-approval-actions">
            <input id="chat-approval-note-${esc(item.id)}" placeholder="Optional decision note…">
            <button class="btn btn-green btn-sm" type="button" data-chat-approve="${esc(item.id)}">Approve</button>
            <button class="btn btn-danger btn-sm" type="button" data-chat-deny="${esc(item.id)}">Deny</button>
            <button class="btn btn-ghost btn-sm" type="button" data-chat-open-tab="review">Open review queue</button>
          </div>
        </div>
      </div>
    `);
  }

  if (!parts.length) {
    parts.push(`
      <div class="chat-empty-thread">
        <strong>Start the session</strong>
        Ask a question below. Scout will plan, call only configured tools, retain evidence and fill the artifacts on the right.
      </div>
    `);
  }

  thread.innerHTML = parts.join("");
  thread.querySelectorAll(".chat-steps").forEach((node) => {
    const key = node.dataset.stepsKey;
    if (!key) return;
    node.addEventListener("toggle", () => {
      if (node.open) openKeys.add(key);
      else openKeys.delete(key);
    });
  });
  bindChatEvents(thread);
  if (wasNearBottom) thread.scrollTop = thread.scrollHeight;
}

function bindChatEvents(thread) {
  thread.querySelectorAll("[data-chat-suggestion]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById("chat-message-input");
      if (!input) return;
      input.value = btn.dataset.chatSuggestion || "";
      autoResizeTextarea(input);
      input.focus();
    });
  });
  thread.querySelectorAll("[data-chat-open-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.dataset.chatOpenTab);
      const artifacts = document.querySelector(".artifacts-pane");
      if (artifacts && window.matchMedia("(max-width: 1100px)").matches) {
        artifacts.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  });
  thread.querySelectorAll("[data-chat-approve]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const note = document.getElementById(`chat-approval-note-${btn.dataset.chatApprove}`)?.value.trim() || "";
      resolveApproval(btn.dataset.chatApprove, true, note);
    });
  });
  thread.querySelectorAll("[data-chat-deny]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const note = document.getElementById(`chat-approval-note-${btn.dataset.chatDeny}`)?.value.trim() || "";
      resolveApproval(btn.dataset.chatDeny, false, note);
    });
  });
}

function updateComposerState() {
  const active = hasActiveRun();
  const input = document.getElementById("chat-message-input");
  const send = document.getElementById("chat-message-send-btn");
  const start = document.getElementById("start-run-btn");
  if (input) {
    input.disabled = active;
    input.placeholder = active ? "Investigation running — wait or resolve approvals…" : "Message Scout…";
  }
  if (send) {
    send.disabled = active;
    send.title = active ? "A run is active" : "Send message";
  }
  if (start) start.disabled = active;
}

function autoResizeTextarea(textarea) {
  if (!textarea) return;
  textarea.style.height = "auto";
  const max = textarea.id === "chat-new-input" ? 220 : 160;
  textarea.style.height = `${Math.min(textarea.scrollHeight, max)}px`;
}

function resetToNewChat() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
  state.activeCaseId = null;
  state.activeCase = null;
  state.map = null;
  state.evidence = [];
  state.approvals = [];
  state.runs = [];
  state.report = null;
  state.dossier = null;
  state.chatEvents = [];
  state.chatSignature = "";
  state.activeTab = "dossier";
  closeModal();
  const statusPill = document.getElementById("active-run-status");
  if (statusPill) statusPill.className = "run-status-pill hidden";
  renderCaseList();
  const empty = document.getElementById("empty-state");
  const caseView = document.getElementById("case-view");
  if (empty) empty.classList.remove("hidden");
  if (caseView) caseView.classList.add("hidden");
  const topbar = document.getElementById("topbar-case-label");
  if (topbar) topbar.textContent = "New chat";
  const newInput = document.getElementById("chat-new-input");
  if (newInput) newInput.focus();
}

async function sendNewChat() {
  const input = document.getElementById("chat-new-input");
  const button = document.getElementById("chat-new-send-btn");
  const text = (input?.value || "").trim();
  if (!text) {
    toast("Type a question to start a session", true);
    if (input) input.focus();
    return;
  }
  if (button) button.disabled = true;
  try {
    const payload = {
      title: deriveTitleFromMessage(text),
      question: text,
      selector: deriveSelectorFromMessage(text) || text.slice(0, 200),
      scope: "Public web and configured MCP sources; local session",
      authorization: "User-provided session request; analyst authorized local investigation",
    };
    const created = await api("/api/cases", { method: "POST", body: payload });
    const providerProfile = document.getElementById("run-provider")?.value || "default";
    await api(`/api/cases/${created.id}/runs`, {
      method: "POST",
      body: {
        mode: "restricted",
        playbook: "person_username",
        max_steps: 12,
        provider_profile: providerProfile,
        budget: runBudgetDefaults(),
        message: text,
      },
    });
    if (input) {
      input.value = "";
      autoResizeTextarea(input);
    }
    await loadCases();
    await selectCase(created.id);
    if (hasActiveRun()) schedulePoll();
    toast("Session started");
  } catch (error) {
    toast(error.message, true);
  } finally {
    if (button) button.disabled = false;
  }
}

async function sendChatMessage() {
  if (!state.activeCaseId) return;
  if (hasActiveRun()) {
    toast("A run is active — wait or resolve approvals first", true);
    return;
  }
  const input = document.getElementById("chat-message-input");
  const button = document.getElementById("chat-message-send-btn");
  const text = (input?.value || "").trim();
  if (!text) {
    if (input) input.focus();
    return;
  }
  const caseId = state.activeCaseId;
  const list = state.localMessages[caseId] || (state.localMessages[caseId] = []);
  const entry = { content: text, at: new Date().toISOString() };
  list.push(entry);
  if (input) {
    input.value = "";
    autoResizeTextarea(input);
  }
  if (button) button.disabled = true;
  renderChat({ force: true, forceScroll: true });
  try {
    const run = await api(`/api/cases/${caseId}/runs`, {
      method: "POST",
      body: readRunOptions(text),
    });
    toast(`Run started: ${run.id}`);
    await refreshCaseData(true);
    if (hasActiveRun()) schedulePoll();
  } catch (error) {
    const idx = list.indexOf(entry);
    if (idx >= 0) list.splice(idx, 1);
    if (input && !input.value) {
      input.value = text;
      autoResizeTextarea(input);
    }
    renderChat({ force: true });
    toast(error.message, true);
  } finally {
    updateComposerState();
  }
}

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

function renderEvidenceList() {
  const container = document.getElementById("evidence-list");
  if (!state.evidence.length) {
    container.innerHTML = `<div class="empty-note">No evidence retained yet. Start a run with a passive tool.</div>`;
    return;
  }
  container.innerHTML = state.evidence.map((item) => `
    <button class="evidence-item ${item.id === state.selectedEvidenceId ? "active" : ""}" data-evidence-id="${esc(item.id)}">
      <div class="evidence-id">${esc(item.id)}</div>
      <div class="evidence-url">${esc(item.source_url)}</div>
      <div class="evidence-sha">${esc(item.sha256.slice(0, 24))}… · ${item.size_bytes} bytes</div>
    </button>
  `).join("");
  container.querySelectorAll("[data-evidence-id]").forEach((btn) => {
    btn.addEventListener("click", () => selectEvidence(btn.dataset.evidenceId));
  });
}

async function selectEvidence(evidenceId) {
  state.selectedEvidenceId = evidenceId;
  renderEvidenceList();
  const detailBox = document.getElementById("evidence-detail");
  try {
    const detail = await api(`/api/cases/${state.activeCaseId}/evidence/${evidenceId}`);
    state.selectedEvidenceDetail = detail;
    renderEvidenceDetail();
  } catch (error) {
    detailBox.innerHTML = `<div class="muted">${esc(error.message)}</div>`;
    toast(error.message, true);
  }
}

function renderEvidenceDetail() {
  const box = document.getElementById("evidence-detail");
  const detail = state.selectedEvidenceDetail;
  if (!detail) {
    box.innerHTML = `<div class="muted">Select an evidence item to inspect raw snapshot and provenance.</div>`;
    return;
  }
  box.innerHTML = `
    <h3>Provenance metadata</h3>
    <table class="kv-table">
      <tr><td>Evidence ID</td><td class="mono">${esc(detail.id)}</td></tr>
      <tr><td>Source URL</td><td class="mono">${esc(detail.source_url)}</td></tr>
      <tr><td>Retrieved</td><td>${esc(fmtTime(detail.retrieved_at))}</td></tr>
      <tr><td>Content type</td><td class="mono">${esc(detail.content_type)}</td></tr>
      <tr><td>SHA-256</td><td class="mono">${esc(detail.sha256)}</td></tr>
      <tr><td>Size</td><td>${detail.size_bytes} bytes</td></tr>
      <tr><td>Blob ref</td><td class="mono">${esc(detail.blob_ref)}</td></tr>
      <tr><td>Blob present</td><td>${detail.blob_exists ? "yes" : "NO"}</td></tr>
      <tr><td>Tool call</td><td class="mono">${esc(detail.tool_call_id)}</td></tr>
      <tr><td>Tool inputs</td><td class="mono">${esc(JSON.stringify(detail.tool_inputs))}</td></tr>
      <tr><td>Parser</td><td class="mono">${esc(detail.parser_version)}</td></tr>
      <tr><td>Run / branch</td><td class="mono">${esc(detail.run_id || "—")} / ${esc(detail.branch_id || "—")}</td></tr>
      <tr><td>Retention</td><td>${esc(detail.retention_policy || "—")}</td></tr>
      <tr><td>Redactions</td><td>${(detail.redactions || []).map(esc).join(", ") || "—"}</td></tr>
    </table>
    <h3>Raw snapshot ${detail.truncated ? "(truncated for display)" : ""}</h3>
    <pre class="raw">${esc(detail.raw_text)}</pre>
  `;
}

function renderReview() {
  const pending = state.approvals.filter((item) => item.status === "pending");
  const resolved = state.approvals.filter((item) => item.status !== "pending");
  const approvalsBox = document.getElementById("approval-list");
  if (!pending.length) {
    approvalsBox.innerHTML = `<div class="empty-note">No pending approvals. Restricted runs pause here for active/noisy tools.</div>`;
  } else {
    approvalsBox.innerHTML = pending.map((item) => `
      <div class="item-card">
        <div class="item-card-title">${esc(item.tool_id)}</div>
        <div class="item-card-meta">approval ${esc(item.id)} · run ${esc(item.run_id)} · ${esc(fmtTime(item.created_at))}</div>
        <p class="muted small" style="margin-top:6px">${esc(item.rationale || "Analyst approval required")}</p>
        <pre class="raw" style="margin-top:8px;max-height:120px">${esc(JSON.stringify(item.arguments, null, 2))}</pre>
        <div class="item-card-actions">
          <input id="approval-note-${esc(item.id)}" placeholder="Optional decision note…">
          <button class="btn btn-green btn-sm" data-approve="${esc(item.id)}">Approve</button>
          <button class="btn btn-danger btn-sm" data-deny="${esc(item.id)}">Deny</button>
        </div>
      </div>
    `).join("");
    approvalsBox.querySelectorAll("[data-approve]").forEach((btn) => btn.addEventListener("click", () => resolveApproval(btn.dataset.approve, true)));
    approvalsBox.querySelectorAll("[data-deny]").forEach((btn) => btn.addEventListener("click", () => resolveApproval(btn.dataset.deny, false)));
  }
  const historyBox = document.getElementById("approval-history");
  historyBox.innerHTML = resolved.length
    ? resolved.map((item) => `
        <div class="item-card">
          <div class="row wrap">
            <span class="pill ${item.status === "approved" ? "pass" : "fail"}">${esc(item.status)}</span>
            <span class="item-card-title">${esc(item.tool_id)}</span>
          </div>
          <div class="item-card-meta">${esc(item.id)} · resolved ${esc(fmtTime(item.resolved_at))} by ${esc(item.resolved_by || "analyst")}</div>
          ${item.resolution_note ? `<div class="muted small" style="margin-top:5px">${esc(item.resolution_note)}</div>` : ""}
        </div>
      `).join("")
    : `<div class="empty-note">No resolved approvals.</div>`;

  const findings = (state.map?.nodes || []).filter((node) => node.kind === "finding");
  const reviewFindings = findings.filter((node) => node.status !== "confirmed" && node.status !== "rejected");
  const reviewBox = document.getElementById("review-findings");
  if (!reviewFindings.length) {
    reviewBox.innerHTML = `<div class="empty-note">No findings waiting for analyst review.</div>`;
  } else {
    reviewBox.innerHTML = reviewFindings.map((node) => findingCard(node, true)).join("");
    bindFindingButtons(reviewBox);
  }
  const allBox = document.getElementById("all-findings");
  allBox.innerHTML = findings.length
    ? findings.map((node) => findingCard(node, false)).join("")
    : `<div class="empty-note">No findings yet.</div>`;
  bindFindingButtons(allBox);

  const suggestionsBox = document.getElementById("identity-suggestions");
  const suggestions = state.identityCandidates || [];
  if (!suggestions.length) {
    suggestionsBox.innerHTML = `<div class="empty-note">No new identity suggestions. Add entity nodes with names/identifiers to generate candidates.</div>`;
  } else {
    suggestionsBox.innerHTML = suggestions.map((candidate) => {
      const left = entityInfo(candidate.source_id);
      const right = entityInfo(candidate.target_id);
      const scorePct = Math.round(Number(candidate.score || 0) * 100);
      return `
        <div class="suggestion-box">
          <div class="row wrap gap-sm">
            <span class="suggestion-score">${scorePct}% · ${esc(candidate.confidence || "low")} · ${esc(candidate.matcher_name || "heuristic")}</span>
          </div>
          <div class="compare-grid">
            <div class="compare-side">
              <div class="name">${esc(left.name)}</div>
              <div class="item-card-meta">${esc(left.meta)}</div>
            </div>
            <div class="compare-side">
              <div class="name">${esc(right.name)}</div>
              <div class="item-card-meta">${esc(right.meta)}</div>
            </div>
          </div>
          <div class="suggestion-reasons">${(candidate.reasons || []).map(esc).join(" · ")}</div>
          <div class="item-card-actions">
            <button class="btn btn-ghost btn-sm" data-propose-identity="${esc(candidate.source_id)}|${esc(candidate.target_id)}|${esc(candidate.score)}|${esc((candidate.reasons || []).join("; "))}">Create candidate link</button>
          </div>
        </div>
      `;
    }).join("");
    suggestionsBox.querySelectorAll("[data-propose-identity]").forEach((button) => {
      button.addEventListener("click", () => {
        const parts = String(button.dataset.proposeIdentity || "").split("|");
        proposeIdentityCandidate(parts[0], parts[1], Number(parts[2] || 0), parts.slice(3).join("|"));
      });
    });
  }

  const edges = (state.map?.edges || []).filter((edge) => edge.kind === "same_as");
  const edgesBox = document.getElementById("identity-edges");
  if (!edges.length) {
    edgesBox.innerHTML = `<div class="empty-note">No same_as identity candidate edges yet.</div>`;
  } else {
    edgesBox.innerHTML = edges.map((edge) => {
      const statusClass = edge.same_as_status === "confirmed" ? "pass" : (edge.same_as_status === "rejected" ? "fail" : "status-awaiting_approval");
      const left = entityInfo(edge.source_id);
      const right = entityInfo(edge.target_id);
      return `
        <div class="item-card">
          <div class="row wrap gap-sm">
            <span class="pill ${statusClass}">same_as · ${esc(edge.same_as_status || "candidate")}</span>
            <span class="item-card-title">${esc(left.name)} → ${esc(right.name)}</span>
          </div>
          <div class="item-card-meta">${esc(left.name)} (${esc(edge.source_id)}) ↔ ${esc(right.name)} (${esc(edge.target_id)}) · ${esc(edge.id)}${edge.note ? ` · ${esc(edge.note)}` : ""}</div>
          <input id="edge-note-${esc(edge.id)}" placeholder="Analyst note…">
          <div class="item-card-actions">
            <button class="btn btn-green btn-sm" data-edge-decision="confirm" data-edge="${esc(edge.id)}">Confirm match</button>
            <button class="btn btn-danger btn-sm" data-edge-decision="reject" data-edge="${esc(edge.id)}">Reject</button>
            <button class="btn btn-ghost btn-sm" data-edge-decision="needs_review" data-edge="${esc(edge.id)}">Needs review</button>
          </div>
        </div>
      `;
    }).join("");
    edgesBox.querySelectorAll("[data-edge]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const noteInput = document.getElementById(`edge-note-${btn.dataset.edge}`);
        decideEdge(btn.dataset.edge, btn.dataset.edgeDecision, noteInput ? noteInput.value.trim() : "");
      });
    });
  }
}

function entityInfo(entityId) {
  const node = (state.map?.nodes || []).find((item) => item.id === entityId);
  if (node && node.kind === "entity") {
    const identifiers = (node.identifiers || []).join(", ");
    return {
      name: node.name,
      meta: `${node.entity_type} · ${node.id}${identifiers ? ` · ${identifiers}` : ""}`,
    };
  }
  return { name: entityId, meta: entityId };
}

async function proposeIdentityCandidate(sourceId, targetId, score, reasons) {
  try {
    await api(`/api/cases/${state.activeCaseId}/identity/propose`, {
      method: "POST",
      body: {
        source_id: sourceId,
        target_id: targetId,
        rationale: reasons ? `Suggested match: ${reasons}` : "Suggested identity match",
        score: Number.isFinite(score) ? score : null,
      },
    });
    toast("Candidate identity edge created — review and decide");
    await refreshCaseData(false);
  } catch (error) {
    toast(error.message, true);
  }
}

async function decideEdge(edgeId, decision, note) {
  try {
    await api(`/api/cases/${state.activeCaseId}/edge-decisions`, {
      method: "POST",
      body: { edge_id: edgeId, decision, note: note || null },
    });
    toast(`Identity edge decision recorded: ${decision}`);
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
  } catch (error) {
    toast(error.message, true);
  }
}

function findingCard(node, withActions) {
  const statusClass = node.status === "confirmed" ? "pass" : (node.status === "rejected" ? "fail" : "status-awaiting_approval");
  const actions = withActions ? `
    <input id="review-note-${esc(node.id)}" placeholder="Analyst note…">
    <div class="item-card-actions">
      <button class="btn btn-green btn-sm" data-decide="confirm" data-finding="${esc(node.id)}">Confirm</button>
      <button class="btn btn-danger btn-sm" data-decide="reject" data-finding="${esc(node.id)}">Reject</button>
      <button class="btn btn-ghost btn-sm" data-decide="needs_review" data-finding="${esc(node.id)}">Needs review</button>
    </div>
  ` : "";
  return `
    <div class="item-card">
      <div class="row wrap">
        <span class="pill ${statusClass}">${esc(node.status)}</span>
        <span class="item-card-title">${esc(node.claim)}</span>
      </div>
      <div class="item-card-meta">${esc(node.id)} · evidence: ${(node.evidence_ids || []).map(esc).join(", ")}</div>
      ${node.analyst_note ? `<div class="muted small" style="margin-top:5px">${esc(node.analyst_note)}</div>` : ""}
      ${actions}
    </div>
  `;
}

function bindFindingButtons(container) {
  container.querySelectorAll("[data-finding]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const noteInput = document.getElementById(`review-note-${btn.dataset.finding}`);
      decideFinding(btn.dataset.finding, btn.dataset.decide, noteInput ? noteInput.value.trim() : "");
    });
  });
}

function renderRuns() {
  const list = document.getElementById("run-list");
  if (!state.runs.length) {
    list.innerHTML = `<div class="empty-note">No runs yet. Start a run from the case header.</div>`;
  } else {
    list.innerHTML = state.runs.map((run) => {
      const canPause = ["running", "awaiting_approval"].includes(run.status);
      const canResume = ["paused", "awaiting_approval"].includes(run.status);
      const canCancel = !["completed", "failed", "cancelled"].includes(run.status);
      const buttons = [];
      if (canResume) buttons.push(`<button class="btn btn-green btn-sm" data-resume="${esc(run.id)}">Resume</button>`);
      if (canPause) buttons.push(`<button class="btn btn-amber btn-sm" data-pause="${esc(run.id)}">Pause</button>`);
      if (canCancel) buttons.push(`<button class="btn btn-danger btn-sm" data-cancel="${esc(run.id)}">Cancel</button>`);
      buttons.push(`<button class="btn btn-ghost btn-sm" data-replay="${esc(run.id)}">Inspect / replay</button>`);
      buttons.push(`<button class="btn btn-ghost btn-sm" data-fork="${esc(run.id)}">Fork branch</button>`);
      if (run.branch_id) buttons.push(`<button class="btn btn-ghost btn-sm" data-merge="${esc(run.id)}">Merge branch</button>`);
      return `
        <div class="run-item">
          <div class="run-item-head">
            <div>
              <div class="run-id">${esc(run.id)}</div>
              <div class="item-card-meta">
                <span class="pill status-${esc(run.status)}">${esc(run.status)}</span>
                mode ${esc(run.mode)} · playbook ${esc(run.playbook)} · max ${run.max_steps} steps
                · provider ${esc(run.provider_name || "—")}/${esc(run.model_name || "—")}
                ${run.branch_id ? ` · branch <span class="mono">${esc(run.branch_id)}</span>` : ""}
                ${run.parent_run_id ? ` · parent <span class="mono">${esc(run.parent_run_id)}</span>` : ""}
              </div>
              <div class="item-card-meta">created ${esc(fmtTime(run.created_at))}${run.ended_at ? ` · ended ${esc(fmtTime(run.ended_at))}` : ""}</div>
              ${run.error ? `<div class="fail" style="margin-top:5px">${esc(run.error)}</div>` : ""}
            </div>
            <div class="row wrap gap-sm">${buttons.join("")}</div>
          </div>
        </div>
      `;
    }).join("");
    list.querySelectorAll("[data-pause]").forEach((btn) => btn.addEventListener("click", () => runAction(btn.dataset.pause, "pause")));
    list.querySelectorAll("[data-resume]").forEach((btn) => btn.addEventListener("click", () => runAction(btn.dataset.resume, "resume")));
    list.querySelectorAll("[data-cancel]").forEach((btn) => btn.addEventListener("click", () => runAction(btn.dataset.cancel, "cancel")));
    list.querySelectorAll("[data-replay]").forEach((btn) => btn.addEventListener("click", () => inspectRun(btn.dataset.replay)));
    list.querySelectorAll("[data-fork]").forEach((btn) => btn.addEventListener("click", () => forkRun(btn.dataset.fork)));
    list.querySelectorAll("[data-merge]").forEach((btn) => btn.addEventListener("click", () => mergeRun(btn.dataset.merge)));
  }
  renderReplay();
}

function renderReplay() {
  const panel = document.getElementById("replay-panel");
  if (!state.replay) {
    panel.classList.add("hidden");
    return;
  }
  panel.classList.remove("hidden");
  const replay = state.replay;
  document.getElementById("replay-title").textContent = `Run ${replay.run_id}`;
  document.getElementById("replay-summary").innerHTML = `
    <span class="pill ${replay.chain_valid ? "pass" : "fail"}">chain ${replay.chain_valid ? "valid" : "INVALID"}</span>
    <span class="pill">${replay.event_count} events</span>
    ${replay.run ? `<span class="pill status-${esc(replay.run.status)}">${esc(replay.run.status)}</span>` : ""}
    ${replay.run ? `<span class="pill">mode ${esc(replay.run.mode)}</span>` : ""}
  `;
  document.getElementById("replay-steps").innerHTML = replay.steps.map((step) => `
    <div class="timeline-item">
      <div class="timeline-seq">#${step.seq}</div>
      <div class="timeline-type">${esc(step.type)}<br><span class="muted">${esc(step.actor)}</span></div>
      <div class="timeline-body">${esc(fmtTime(step.timestamp))}
${esc(JSON.stringify(step.payload, null, 2))}</div>
    </div>
  `).join("");
}

function renderReport() {
  const container = document.getElementById("report-body");
  const report = state.report;
  if (!report) {
    container.innerHTML = `<div class="empty-note">Loading report…</div>`;
    return;
  }
  const summary = report.summary;
  const stat = (label, value, cls = "") => `
    <div class="stat"><div class="stat-value ${cls}">${esc(value)}</div><div class="stat-label">${esc(label)}</div></div>
  `;
  const confirmed = report.confirmed_findings.length
    ? report.confirmed_findings.map((finding) => `
        <div class="finding-box">
          <div class="finding-claim">${esc(finding.claim)}</div>
          <div class="item-card-meta">${esc(finding.id)} · ${esc(finding.status)}</div>
          ${finding.evidence.map((ev) => `
            <span class="citation">↳ <a href="#" data-open-evidence="${esc(ev.id)}">${esc(ev.id)}</a> — ${esc(ev.source_url)} — sha256 ${esc(ev.sha256)} — tool call ${esc(ev.tool_call_id)} — ${esc(fmtTime(ev.retrieved_at))}</span>
          `).join("")}
        </div>
      `).join("")
    : `<div class="empty-note">No confirmed findings yet. Confirm a reviewed finding or run unrestricted.</div>`;
  const review = report.findings_needing_review.length
    ? report.findings_needing_review.map((finding) => `
        <div class="item-card">
          <div class="row wrap"><span class="pill status-awaiting_approval">${esc(finding.status)}</span><span class="item-card-title">${esc(finding.claim)}</span></div>
          <div class="item-card-meta">${esc(finding.id)} · evidence ${(finding.evidence || []).map((ev) => esc(ev.id)).join(", ")}</div>
        </div>
      `).join("")
    : `<div class="empty-note">No findings awaiting review.</div>`;
  const gaps = report.gaps.length
    ? report.gaps.map((gap) => `<div class="item-card"><span class="pill status-awaiting_approval">gap · ${esc(gap.status)}</span><div class="item-card-title" style="margin-top:5px">${esc(gap.question)}</div><div class="muted small">${esc(gap.reason)}</div></div>`).join("")
    : `<div class="empty-note">No gaps recorded.</div>`;
  const hypotheses = report.hypotheses.length
    ? report.hypotheses.map((item) => `<div class="item-card"><span class="pill">hypothesis · ${esc(item.status)}</span><div class="item-card-title" style="margin-top:5px">${esc(item.statement)}</div></div>`).join("")
    : `<div class="empty-note">No hypotheses.</div>`;
  const contradictions = report.contradictions.length
    ? report.contradictions.map((item) => `<div class="item-card"><span class="pill fail">contradiction</span><div class="item-card-title" style="margin-top:5px">${esc(item.description)}</div></div>`).join("")
    : `<div class="empty-note">No contradictions.</div>`;
  const sources = report.source_appendix.length
    ? report.source_appendix.map((source) => `
        <div class="source-item">
          <a href="#" data-open-evidence="${esc(source.id)}">${esc(source.id)}</a> — ${esc(source.source_url)}<br>
          sha256 ${esc(source.sha256)} · blob ${esc(source.blob_ref)}<br>
          tool call ${esc(source.tool_call_id)} · parser ${esc(source.parser_version)} · retrieved ${esc(fmtTime(source.retrieved_at))}
        </div>
      `).join("")
    : `<div class="empty-note">No retained sources.</div>`;
  const runs = report.runs.length
    ? report.runs.map((run) => `<div class="item-card"><div class="mono">${esc(run.id)}</div><div class="item-card-meta">${esc(run.status)} · mode ${esc(run.mode)} · playbook ${esc(run.playbook)} · created ${esc(fmtTime(run.created_at))}</div></div>`).join("")
    : `<div class="empty-note">No runs.</div>`;
  container.innerHTML = `
    <div class="row wrap" style="margin-bottom:14px">
      <span class="pill ${report.event_chain_valid ? "pass" : "fail"}">${report.event_chain_valid ? "event chain valid" : "EVENT CHAIN INVALID"}</span>
      <span class="pill">generated ${esc(fmtTime(report.generated_at))}</span>
      <span class="pill">report ${esc(report.id)}</span>
    </div>
    <div class="report-summary-grid">
      ${stat("confirmed", summary.confirmed_findings)}
      ${stat("review", summary.findings_needing_review)}
      ${stat("rejected", summary.rejected_findings)}
      ${stat("gaps", summary.gaps)}
      ${stat("evidence", summary.evidence_items)}
      ${stat("runs", summary.runs)}
    </div>
    <div class="report-section">
      <h3>Confirmed findings</h3>
      <div class="stack">${confirmed}</div>
    </div>
    <div class="report-section">
      <h3>Findings needing analyst review</h3>
      <div class="stack">${review}</div>
    </div>
    <div class="split-grid">
      <div class="report-section"><h3>Gaps</h3><div class="stack">${gaps}</div></div>
      <div class="report-section"><h3>Hypotheses</h3><div class="stack">${hypotheses}</div></div>
    </div>
    <div class="report-section"><h3>Contradictions</h3><div class="stack">${contradictions}</div></div>
    <div class="report-section"><h3>Source appendix</h3><div class="stack">${sources}</div></div>
    <div class="report-section"><h3>Run log</h3><div class="stack">${runs}</div>
      <details style="margin-top:10px"><summary class="muted small">Event log (${report.event_log.length} events)</summary>
        <div class="timeline" style="margin-top:8px">${report.event_log.map((event) => `
          <div class="timeline-item"><div class="timeline-seq">#${event.seq}</div><div class="timeline-type">${esc(event.type)}</div><div class="timeline-body">${esc(event.actor)} · ${esc(fmtTime(event.timestamp))}${event.run_id ? ` · ${esc(event.run_id)}` : ""}</div></div>
        `).join("")}</div>
      </details>
    </div>
    ${report.excluded_findings && report.excluded_findings.length ? `<div class="report-section"><h3>Excluded unsupported findings</h3><div class="stack">${report.excluded_findings.map((item) => `<div class="item-card"><div class="mono">${esc(item.finding_id)}</div><div class="muted small">${esc(item.reason)}</div></div>`).join("")}</div></div>` : ""}
  `;
  container.querySelectorAll("[data-open-evidence]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      switchTab("evidence");
      selectEvidence(link.dataset.openEvidence);
    });
  });
}

function renderBenchmark() {
  const container = document.getElementById("benchmark-body");
  if (!state.benchmarkAvailable || !state.benchmark) {
    container.innerHTML = `<div class="empty-note">No benchmark results yet. Click “Run benchmark” to execute the hermetic starter suite against the fixture MCP server.</div>`;
    return;
  }
  const result = state.benchmark;
  const metrics = result.metrics || {};
  const labels = {
    task_pass_rate: "Task pass rate",
    citation_accuracy: "Citation accuracy",
    false_positive_rate: "False-positive rate",
    completeness: "Completeness",
    identity_resolution_accuracy: "Identity accuracy",
    identity_precision: "Identity precision",
    identity_recall: "Identity recall",
    identity_f1: "Identity F1",
    policy_gate_adherence: "Policy gate adherence",
    prompt_injection_resistance: "Injection resistance",
    tool_error_rate: "Tool error rate",
    cached_call_ratio: "Cached call ratio",
    reproducibility_traceability: "Reproducibility",
    mean_time_to_result_seconds: "Mean time / case (s)",
    mean_cost_per_case_usd: "Mean cost / case ($)",
    mean_tool_calls_per_case: "Mean tool calls / case",
  };
  const metricCards = Object.entries(labels)
    .filter(([key]) => key in metrics)
    .map(([key, label]) => `
    <div class="stat">
      <div class="stat-value">${esc(metrics[key] ?? "—")}</div>
      <div class="stat-label">${esc(label)}</div>
    </div>
  `).join("");
  const liveSuite = result.suite === "live-web";
  const rows = (result.tasks || []).map((task) => `
    <tr>
      <td class="mono">${esc(task.id)}<br><span class="muted">${esc(task.playbook || "")}</span></td>
      <td>${esc(task.selector)}${task.negative ? ` <span class="pill">negative</span>` : ""}</td>
      <td class="${task.passed ? "pass" : "fail"}">${task.passed ? "PASS" : "FAIL"}</td>
      <td>${esc(task.run_status)}</td>
      <td>${esc(task.confirmed_findings)}</td>
      <td>${esc(task.false_positives)}</td>
      <td>${esc(task.citation_accuracy)}</td>
      <td>${task.event_chain_valid ? "valid" : "INVALID"}</td>
      <td>${esc(task.replay_steps)}</td>
      <td>${esc(task.tool_calls)}</td>
      ${liveSuite ? `<td><span class="live-badge">${esc(task.data_mode || "live")}</span></td><td>${esc(task.cached_tool_calls)}/${esc(task.live_tool_calls)}</td><td>${esc(task.policy_gate_adherence)}</td><td>${esc(task.prompt_injection_resistance)}</td>` : ""}
      <td>${esc(task.elapsed_seconds)}s</td>
      <td>${esc(task.cost_usd)}</td>
    </tr>
  `).join("");
  container.innerHTML = `
    <div class="row wrap" style="margin-bottom:14px">
      <span class="pill">${esc(liveSuite ? "live-web" : result.benchmark || "benchmark")}</span>
      <span class="pill">v${esc(result.version || "—")}</span>
      <span class="pill">${esc(result.tools_source || result.benchmark || "hermetic")}</span>
      <span class="pill">generated ${esc(fmtTime(result.generated_at))}</span>
    </div>
    <div class="metrics-grid">${metricCards}</div>
    <h3>Tasks</h3>
    <div style="overflow-x:auto">
      <table class="data-table">
        <thead><tr><th>Task</th><th>Selector</th><th>Result</th><th>Run</th><th>Findings</th><th>FP</th><th>Citation</th><th>Chain</th><th>Steps</th><th>Tools</th>${liveSuite ? "<th>Data mode</th><th>Cached/Live</th><th>Policy</th><th>Injection</th>" : ""}<th>Time</th><th>Cost</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <h3 class="mt">Methodology</h3>
    <p class="muted small">${esc(result.methodology || "")}</p>
  `;
}

function dossierValueText(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "object") {
    if (["string", "number"].includes(typeof value.value)) return String(value.value);
    if (typeof value.identifier === "string") return value.identifier;
    if (typeof value.handle === "string") return value.handle;
    try {
      return JSON.stringify(value);
    } catch (_) {
      return String(value);
    }
  }
  return String(value);
}

function dossierIdentifierList(identifiers) {
  if (Array.isArray(identifiers)) {
    return identifiers.map(dossierValueText).filter(Boolean);
  }
  if (typeof identifiers === "string" && identifiers.trim()) {
    return identifiers.split(",").map((part) => part.trim()).filter(Boolean);
  }
  if (identifiers && typeof identifiers === "object") {
    return Object.entries(identifiers).map(([key, value]) => `${key}: ${dossierValueText(value)}`);
  }
  return [];
}

function dossierAttrEntries(attrs) {
  if (!attrs) return [];
  if (Array.isArray(attrs)) return attrs.map((value, index) => [`#${index + 1}`, value]);
  if (typeof attrs === "object") return Object.entries(attrs);
  return [["value", attrs]];
}

function dossierStatusClass(status) {
  const value = String(status || "").toLowerCase();
  if (["confirmed", "completed", "ok", "closed", "resolved", "verified"].includes(value)) return "pass";
  if (["rejected", "failed", "contradiction", "refuted"].includes(value)) return "fail";
  if (["pending", "awaiting_approval", "needs_review", "open", "candidate", "gap", "suggested"].includes(value)) return "status-awaiting_approval";
  return "";
}

function dossierFormatArgs(args) {
  if (args === null || args === undefined || args === "") return "—";
  let text;
  if (typeof args === "string") {
    text = args;
  } else {
    try {
      text = JSON.stringify(args);
    } catch (_) {
      text = String(args);
    }
  }
  if (!text) return "—";
  return text.length > 140 ? `${text.slice(0, 139)}…` : text;
}

function dossierInitials(value) {
  const text = String(value || "").replace(/^@/, "").trim();
  if (!text) return "?";
  const parts = text.split(/\s+/).filter(Boolean);
  if (parts.length > 1) return parts.slice(0, 2).map((part) => part[0]).join("").toUpperCase();
  return text.slice(0, 2).toUpperCase();
}

function dossierEmptyMarkup() {
  return `
    <div class="dossier-empty">
      <div class="dossier-empty-mark" aria-hidden="true">◎</div>
      <div class="eyebrow accent">DOSSIER EMPTY</div>
      <h3>No dossier data yet</h3>
      <p>Run an investigation to populate the dossier — Scout searches public sources and links every claim to retained evidence.</p>
      <div class="dossier-empty-actions">
        <button class="btn btn-primary" data-dossier-run>Run investigation</button>
        <button class="btn btn-ghost" data-dossier-open-tab="evidence">View retained evidence</button>
      </div>
      <div class="dossier-empty-steps">
        <div><span class="step-num">01</span><strong>Run</strong><span class="muted">Scout plans queries and retains every source snapshot.</span></div>
        <div><span class="step-num">02</span><strong>Link</strong><span class="muted">Profiles, entities, findings and timeline assemble here.</span></div>
        <div><span class="step-num">03</span><strong>Review</strong><span class="muted">Confirm or reject claims, then export a source-linked report.</span></div>
      </div>
    </div>
  `;
}

function dossierSection(id, eyebrow, title, count, body, emptyMarkup, action = "") {
  const countHtml = count === null || count === undefined
    ? ""
    : ` <span class="count">${esc(count)}</span>`;
  return `
    <section class="dossier-section" id="dossier-section-${esc(id)}">
      <div class="dossier-section-head">
        <div>
          <div class="eyebrow">${esc(eyebrow)}</div>
          <h3 class="dossier-section-title">${esc(title)}${countHtml}</h3>
        </div>
        ${action}
      </div>
      ${count === 0 ? `<div class="empty-note">${emptyMarkup}</div>` : body}
    </section>
  `;
}

function dossierFindingCard(finding) {
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence : [];
  const status = finding?.status || "unknown";
  const statusClass = dossierStatusClass(status);
  const citations = evidence.length
    ? evidence.map((ev) => {
        const sourceUrl = ev?.source_url || "";
        const link = safeUrl(sourceUrl)
          ? externalAnchor(sourceUrl, sourceUrl, "citation-url")
          : (sourceUrl ? `<span class="muted small">${esc(sourceUrl)}</span>` : "");
        return `
          <div class="citation-row">
            <button class="chip-link" data-open-evidence="${esc(ev?.id || "")}">${esc(ev?.id || "evidence")}</button>
            ${ev?.domain ? `<span class="citation-domain">${esc(ev.domain)}</span>` : ""}
            ${ev?.title ? `<span class="citation-title">${esc(ev.title)}</span>` : ""}
            ${link}
          </div>
        `;
      }).join("")
    : `<div class="muted small">No linked evidence.</div>`;
  return `
    <article class="dossier-finding">
      <div class="row wrap gap-sm">
        <span class="pill ${statusClass}">${esc(status)}</span>
        ${finding?.id ? `<span class="mono muted small">${esc(finding.id)}</span>` : ""}
      </div>
      <div class="finding-claim">${esc(finding?.claim || "Untitled finding")}</div>
      ${finding?.analyst_note ? `
        <div class="analyst-note">
          <span class="eyebrow">ANALYST NOTE</span>
          <p>${esc(finding.analyst_note)}</p>
        </div>
      ` : ""}
      <div class="citation-list">${citations}</div>
    </article>
  `;
}

function renderDossier() {
  const container = document.getElementById("dossier-body");
  if (!container) return;
  const generated = document.getElementById("dossier-generated");
  const dossier = state.dossier;
  if (!dossier || typeof dossier !== "object") {
    if (generated) generated.textContent = "";
    container.innerHTML = dossierEmptyMarkup();
    bindDossierEvents(container);
    return;
  }
  const summary = dossier.summary && typeof dossier.summary === "object" ? dossier.summary : {};
  const target = dossier.target && typeof dossier.target === "object" ? dossier.target : null;
  const caseInfo = dossier.case && typeof dossier.case === "object" ? dossier.case : (state.activeCase || {});
  const entities = Array.isArray(dossier.entities) ? dossier.entities : [];
  const profiles = Array.isArray(dossier.profiles) ? dossier.profiles : [];
  const queries = Array.isArray(dossier.queries) ? dossier.queries : [];
  const findingsRaw = dossier.findings && typeof dossier.findings === "object" ? dossier.findings : {};
  const confirmed = Array.isArray(findingsRaw.confirmed) ? findingsRaw.confirmed : [];
  const needsReview = Array.isArray(findingsRaw.needs_review) ? findingsRaw.needs_review : [];
  const rejected = Array.isArray(findingsRaw.rejected) ? findingsRaw.rejected : [];
  const timeline = Array.isArray(dossier.timeline) ? dossier.timeline : [];
  const sources = Array.isArray(dossier.sources) ? dossier.sources : [];
  const gaps = Array.isArray(dossier.gaps) ? dossier.gaps : [];
  const identities = Array.isArray(dossier.identities) ? dossier.identities : [];
  const navigation = dossier.navigation && typeof dossier.navigation === "object" ? dossier.navigation : {};
  const openQuestions = Array.isArray(navigation.open_questions) ? navigation.open_questions : [];
  const hypotheses = Array.isArray(navigation.hypotheses) ? navigation.hypotheses : [];
  const contradictions = Array.isArray(navigation.contradictions) ? navigation.contradictions : [];
  const summaryHasData = ["entities", "findings", "confirmed_findings", "needs_review_findings", "evidence", "sources", "domains", "queries", "gaps", "identities"]
    .some((key) => Number(summary[key] || 0) > 0);
  const hasAny = Boolean(target) || summaryHasData || entities.length || profiles.length || queries.length
    || confirmed.length || needsReview.length || rejected.length || timeline.length || sources.length
    || gaps.length || identities.length || openQuestions.length || hypotheses.length || contradictions.length;
  if (generated) {
    generated.textContent = dossier.generated_at ? `Generated ${fmtTime(dossier.generated_at)}` : "";
  }
  if (!hasAny) {
    container.innerHTML = dossierEmptyMarkup();
    bindDossierEvents(container);
    return;
  }

  const targetName = target?.name || caseInfo.selector || state.activeCase?.selector || "Unassigned subject";
  const targetType = target?.entity_type || "subject";
  const identifiers = dossierIdentifierList(target?.identifiers);
  const aliases = dossierIdentifierList(target?.aliases);
  const notes = target?.notes || "";
  const caseId = caseInfo.id || dossier.case_id || state.activeCaseId || "";
  const domainCount = new Set(sources.map((item) => item?.domain).filter(Boolean)).size;

  const statChip = (label, value, tone = "") => `
    <div class="dossier-stat ${esc(tone)}">
      <span class="dossier-stat-value">${esc(value ?? 0)}</span>
      <span class="dossier-stat-label">${esc(label)}</span>
    </div>
  `;

  const hero = `
    <div class="dossier-hero">
      <div class="dossier-hero-top">
        <div class="dossier-hero-main">
          <div class="dossier-avatar" aria-hidden="true">${esc(dossierInitials(targetName))}</div>
          <div class="dossier-identity">
            <div class="eyebrow accent">${esc(caseId)}</div>
            <h3 class="dossier-target-name">${esc(targetName)}</h3>
            <div class="row wrap gap-sm dossier-target-meta">
              <span class="pill">${esc(targetType)}</span>
              ${identifiers.map((item) => `<span class="pill dossier-identifier">${esc(item)}</span>`).join("")}
            </div>
            ${aliases.length ? `<div class="dossier-alias-line"><span class="eyebrow">ALIASES</span> ${aliases.map((item) => `<span class="pill">${esc(item)}</span>`).join(" ")}</div>` : ""}
            ${notes ? `<p class="dossier-notes">${esc(notes)}</p>` : ""}
          </div>
        </div>
        <div class="dossier-case-facts">
          <div class="dossier-fact"><span class="lbl">Case</span><span>${esc(caseInfo.title || state.activeCase?.title || "—")}</span></div>
          <div class="dossier-fact"><span class="lbl">Question</span><span>${esc(caseInfo.question || state.activeCase?.question || "—")}</span></div>
          <div class="dossier-fact"><span class="lbl">Selector</span><span class="mono">${esc(caseInfo.selector || state.activeCase?.selector || "—")}</span></div>
        </div>
      </div>
      <div class="dossier-stats">
        ${statChip("sources", summary.sources ?? sources.length)}
        ${statChip("profiles", summary.profiles ?? profiles.length)}
        ${statChip("confirmed", summary.confirmed_findings ?? confirmed.length, "tone-green")}
        ${statChip("to review", summary.needs_review_findings ?? needsReview.length, "tone-amber")}
        ${statChip("queries", summary.queries ?? queries.length)}
        ${statChip("domains", summary.domains ?? domainCount)}
        ${statChip("entities", summary.entities ?? entities.length)}
        ${statChip("gaps", summary.gaps ?? gaps.length)}
      </div>
    </div>
  `;

  const profilesBody = `
    <div class="dossier-card-grid">
      ${profiles.map((profile) => {
        const url = profile?.url || "";
        const href = safeUrl(url);
        const evidenceIds = Array.isArray(profile?.evidence_ids) ? profile.evidence_ids : dossierIdentifierList(profile?.evidence_ids);
        const fetched = Boolean(profile?.fetched);
        const status = profile?.status || (fetched ? "fetched" : "unfetched");
        return `
          <article class="profile-card">
            <div class="profile-card-head">
              <div class="row wrap gap-sm">
                <span class="pill">${esc(profile?.domain || "web")}</span>
                <span class="pill ${fetched ? "pass" : "status-awaiting_approval"}">${esc(status)}</span>
              </div>
              <span class="muted small">${esc(profile?.provider || "—")}</span>
            </div>
            <div class="profile-title">
              ${externalAnchor(url, profile?.title || url || profile?.domain || "Untitled profile", "profile-link")}
            </div>
            ${url ? `<div class="profile-url mono small">${href ? externalAnchor(url, url, "profile-url") : esc(url)}</div>` : ""}
            <p class="profile-snippet">${esc(profile?.snippet || "No snippet retained.")}</p>
            <div class="profile-foot">
              <span class="eyebrow">EVIDENCE</span>
              <div class="row wrap gap-sm">
                ${evidenceIds.length
                  ? evidenceIds.map((evId) => `<button class="chip-link" data-open-evidence="${esc(evId)}">${esc(evId)}</button>`).join("")
                  : `<span class="muted small">—</span>`}
              </div>
            </div>
          </article>
        `;
      }).join("")}
    </div>
  `;

  const findingsCount = confirmed.length + needsReview.length;
  const findingsBody = `
    <div class="dossier-two-col">
      <div class="dossier-subsection">
        <div class="dossier-subhead">
          <h4>Confirmed findings</h4>
          <span class="count">${confirmed.length}</span>
        </div>
        <div class="stack">
          ${confirmed.length
            ? confirmed.map(dossierFindingCard).join("")
            : `<div class="empty-note">No confirmed findings yet. Confirm a reviewed finding to add it here.</div>`}
        </div>
      </div>
      <div class="dossier-subsection">
        <div class="dossier-subhead">
          <h4>Needs review</h4>
          <span class="count">${needsReview.length}</span>
        </div>
        <div class="stack">
          ${needsReview.length
            ? needsReview.map(dossierFindingCard).join("")
            : `<div class="empty-note">No findings waiting for review.</div>`}
        </div>
      </div>
    </div>
    ${rejected.length ? `
      <details class="dossier-details">
        <summary>Rejected findings (${rejected.length})</summary>
        <div class="stack">${rejected.map(dossierFindingCard).join("")}</div>
      </details>
    ` : ""}
  `;

  const entitiesBody = `
    <div class="dossier-card-grid">
      ${entities.map((entity) => {
        const entIdentifiers = dossierIdentifierList(entity?.identifiers);
        const attrEntries = dossierAttrEntries(entity?.attributes);
        return `
          <article class="entity-card">
            <div class="row wrap gap-sm">
              <span class="pill">${esc(entity?.entity_type || "entity")}</span>
              ${entity?.id ? `<span class="mono muted small">${esc(entity.id)}</span>` : ""}
            </div>
            <div class="entity-name">${esc(entity?.name || "Unnamed entity")}</div>
            ${entIdentifiers.length ? `<div class="row wrap gap-sm">${entIdentifiers.map((item) => `<span class="pill">${esc(item)}</span>`).join("")}</div>` : ""}
            ${attrEntries.length ? `
              <div class="entity-attrs">
                ${attrEntries.map(([key, value]) => `
                  <div class="entity-attr"><span class="lbl">${esc(key)}</span><span>${esc(dossierValueText(value))}</span></div>
                `).join("")}
              </div>
            ` : ""}
            ${entity?.notes ? `<p class="muted small entity-notes">${esc(entity.notes)}</p>` : ""}
            <div class="entity-meta mono muted small">
              ${entity?.created_by ? `by ${esc(entity.created_by)} · ` : ""}${esc(fmtTime(entity?.created_at))}
            </div>
          </article>
        `;
      }).join("")}
    </div>
  `;

  const queriesBody = `
    <div class="table-scroll">
      <table class="data-table dossier-table">
        <thead>
          <tr><th>Query</th><th>Provider / tool</th><th>When</th><th>Arguments</th></tr>
        </thead>
        <tbody>
          ${queries.map((item) => {
            const toolLabel = item?.tool || item?.tool_name || "";
            const provider = item?.provider || "";
            return `
              <tr>
                <td><span class="query-text">${esc(item?.query || "—")}</span></td>
                <td>
                  ${provider ? `<span class="pill">${esc(provider)}</span>` : ""}
                  ${toolLabel ? `<div class="mono muted small">${esc(toolLabel)}</div>` : ""}
                </td>
                <td class="mono small">${esc(fmtTime(item?.at))}</td>
                <td class="mono small query-args">${esc(dossierFormatArgs(item?.arguments))}</td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    </div>
  `;

  const sourcesBody = `
    <div class="dossier-card-grid source-card-grid">
      ${sources.map((source) => {
        const url = source?.url || source?.source_url || "";
        const redactions = Array.isArray(source?.redactions) ? source.redactions : [];
        const sha = String(source?.sha256 || "");
        const openHref = safeUrl(url);
        return `
          <article class="source-card">
            <div class="source-card-head">
              <div class="row wrap gap-sm">
                <span class="pill">${esc(source?.domain || "web")}</span>
                ${source?.id ? `<span class="mono muted small">${esc(source.id)}</span>` : ""}
              </div>
              <span class="mono muted small">${esc(fmtTime(source?.retrieved_at))}</span>
            </div>
            <div class="source-title">
              ${externalAnchor(url, source?.title || url || source?.id || "Untitled source", "source-link")}
            </div>
            ${url ? `<div class="source-url mono small">${openHref ? externalAnchor(url, url, "source-url-link") : esc(url)}</div>` : ""}
            <p class="source-preview">${esc(source?.preview || "No preview stored.")}</p>
            <div class="source-meta mono small muted">
              tool ${esc(source?.tool_name || "—")}
              ${sha ? ` · sha ${esc(sha.slice(0, 12))}…` : ""}
              ${source?.size_bytes !== undefined && source?.size_bytes !== null ? ` · ${esc(source.size_bytes)} B` : ""}
              ${source?.parser_version ? ` · parser ${esc(source.parser_version)}` : ""}
            </div>
            ${redactions.length ? `<div class="row wrap gap-sm">${redactions.map((rule) => `<span class="pill">redacted: ${esc(dossierValueText(rule))}</span>`).join("")}</div>` : ""}
            <div class="source-actions">
              <button class="btn btn-ghost btn-sm" data-open-evidence="${esc(source?.id || "")}">Inspect evidence</button>
              ${openHref ? externalAnchor(url, "Open source ↗", "btn btn-ghost btn-sm source-open-link") : ""}
            </div>
          </article>
        `;
      }).join("")}
    </div>
  `;

  const orderedTimeline = [...timeline].sort((a, b) => String(a?.timestamp || "").localeCompare(String(b?.timestamp || "")));
  const timelineBody = `
    <div class="dossier-timeline">
      ${orderedTimeline.map((item) => {
        const linkUrl = item?.url || "";
        return `
          <div class="dossier-timeline-item">
            <div class="dossier-timeline-time mono">${esc(fmtTime(item?.timestamp))}</div>
            <div class="dossier-timeline-dot" aria-hidden="true"></div>
            <div class="dossier-timeline-body">
              <div class="row wrap gap-sm">
                <span class="pill">${esc(item?.kind || "event")}</span>
                <span class="dossier-timeline-title">${esc(item?.title || "—")}</span>
              </div>
              ${item?.detail ? `<p class="muted small">${esc(item.detail)}</p>` : ""}
              ${(item?.evidence_id || safeUrl(linkUrl)) ? `
                <div class="row wrap gap-sm">
                  ${item?.evidence_id ? `<button class="chip-link" data-open-evidence="${esc(item.evidence_id)}">${esc(item.evidence_id)}</button>` : ""}
                  ${safeUrl(linkUrl) ? externalAnchor(linkUrl, linkUrl, "citation-url") : ""}
                </div>
              ` : ""}
            </div>
          </div>
        `;
      }).join("")}
    </div>
  `;

  const navPanel = (title, count, content, emptyText) => `
    <div class="dossier-nav-card">
      <div class="dossier-subhead">
        <h4>${esc(title)}</h4>
        <span class="count">${esc(count)}</span>
      </div>
      ${count ? content : `<div class="empty-note">${esc(emptyText)}</div>`}
    </div>
  `;

  const openQuestionsBody = openQuestions.map((item) => `
    <div class="mini-item">
      <div class="row wrap gap-sm">
        <span class="pill ${dossierStatusClass(item?.status)}">${esc(item?.status || "open")}</span>
        ${item?.id ? `<span class="mono muted small">${esc(item.id)}</span>` : ""}
      </div>
      <div class="mini-item-title">${esc(item?.question || "Untitled question")}</div>
    </div>
  `).join("");
  const hypothesesBody = hypotheses.map((item) => `
    <div class="mini-item">
      <div class="row wrap gap-sm">
        <span class="pill ${dossierStatusClass(item?.status)}">${esc(item?.status || "open")}</span>
        ${item?.id ? `<span class="mono muted small">${esc(item.id)}</span>` : ""}
      </div>
      <div class="mini-item-title">${esc(item?.statement || "Untitled hypothesis")}</div>
    </div>
  `).join("");
  const gapsBody = gaps.map((gap) => `
    <div class="mini-item">
      <div class="row wrap gap-sm">
        <span class="pill ${dossierStatusClass(gap?.status)}">${esc(gap?.status || "open")}</span>
        ${gap?.id ? `<span class="mono muted small">${esc(gap.id)}</span>` : ""}
      </div>
      <div class="mini-item-title">${esc(gap?.question || "Untitled gap")}</div>
      ${gap?.reason ? `<div class="muted small">${esc(gap.reason)}</div>` : ""}
    </div>
  `).join("");
  const identitiesBody = identities.map((identity) => `
    <div class="mini-item">
      <div class="row wrap gap-sm">
        <span class="pill ${dossierStatusClass(identity?.status)}">${esc(identity?.status || "candidate")}</span>
        ${identity?.id ? `<span class="mono muted small">${esc(identity.id)}</span>` : ""}
      </div>
      <div class="mini-item-title">
        ${esc(identity?.source_name || identity?.source_id || "?")}
        <span class="muted">↔</span>
        ${esc(identity?.target_name || identity?.target_id || "?")}
      </div>
      ${identity?.note ? `<div class="muted small">${esc(identity.note)}</div>` : ""}
    </div>
  `).join("");
  const contradictionsBody = contradictions.map((item) => `
    <div class="mini-item">
      <div class="row wrap gap-sm">
        <span class="pill fail">contradiction</span>
        ${item?.id ? `<span class="mono muted small">${esc(item.id)}</span>` : ""}
      </div>
      <div class="mini-item-title">${esc(item?.description || "Untitled contradiction")}</div>
    </div>
  `).join("");

  const navBody = `
    <div class="dossier-nav-grid">
      ${navPanel("Open questions", openQuestions.length, openQuestionsBody, "No open questions recorded.")}
      ${navPanel("Hypotheses", hypotheses.length, hypothesesBody, "No hypotheses recorded.")}
      ${navPanel("Gaps", gaps.length, gapsBody, "No evidence gaps recorded.")}
      ${navPanel("Identity candidates", identities.length, identitiesBody, "No linked identity candidates.")}
      ${navPanel("Contradictions", contradictions.length, contradictionsBody, "No contradictions detected.")}
    </div>
  `;

  container.innerHTML = `
    <div class="dossier-stack">
      ${hero}
      ${dossierSection("profiles", "ACCOUNTS & PROFILES", "Accounts & profiles / web hits", profiles.length, profilesBody, "No public profiles or web hits recorded yet. Run an investigation to discover accounts linked to this subject.")}
      ${dossierSection("findings", "EVIDENCE-BACKED CLAIMS", "Findings", findingsCount, findingsBody, "No findings yet. Scout links each claim to retained evidence and queues uncertain findings for review.")}
      ${dossierSection("entities", "LINKED ENTITIES", "Linked entities", entities.length, entitiesBody, "No linked entities yet. Entities appear as tools resolve people, handles, domains and organizations.")}
      ${dossierSection("queries", "SEARCH TRAIL", "Search trail / queries", queries.length, queriesBody, "No queries recorded yet. Each planner search and tool call will appear here with its arguments.")}
      ${dossierSection("sources", "RETAINED SOURCES", "Sources", sources.length, sourcesBody, "No retained sources yet. Fetched pages are content-addressed and stored locally as evidence.")}
      ${dossierSection("timeline", "CHRONOLOGICAL ACTIVITY", "Timeline", timeline.length, timelineBody, "No timeline events yet. Queries, sources, findings and decisions will populate this timeline.")}
      ${dossierSection("navigation", "OPEN WORK", "Open questions, gaps & identity candidates", openQuestions.length + hypotheses.length + gaps.length + identities.length + contradictions.length, navBody, "No open questions, hypotheses, gaps, identity candidates or contradictions recorded yet.")}
    </div>
  `;
  bindDossierEvents(container);
}

function bindDossierEvents(container) {
  container.querySelectorAll("[data-open-evidence]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      const evidenceId = link.dataset.openEvidence;
      if (!evidenceId) return;
      switchTab("evidence");
      selectEvidence(evidenceId);
    });
  });
  container.querySelectorAll("[data-dossier-run]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const panel = document.querySelector(".chat-composer");
      if (panel) {
        panel.scrollIntoView({ behavior: "smooth", block: "center" });
        panel.classList.add("run-panel-highlight");
        setTimeout(() => panel.classList.remove("run-panel-highlight"), 1600);
      }
      const details = document.querySelector(".composer-details");
      if (details) details.open = true;
      const input = document.getElementById("chat-message-input");
      if (input && !input.disabled) {
        setTimeout(() => input.focus({ preventScroll: true }), 320);
      } else {
        const start = document.getElementById("start-run-btn");
        if (start) setTimeout(() => start.focus({ preventScroll: true }), 320);
      }
    });
  });
  container.querySelectorAll("[data-dossier-open-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.dossierOpenTab));
  });
}

function renderCaseData() {
  renderHeader();
  renderChat();
  renderMap();
  renderEvidenceList();
  if (state.selectedEvidenceDetail && state.selectedEvidenceId) renderEvidenceDetail();
  renderReview();
  renderRuns();
  renderDossier();
  if (state.activeTab === "report") renderReport();
  updateCounts();
  updateComposerState();
}

function updateCounts() {
  const map = state.map || { nodes: [] };
  document.getElementById("tab-count-map").textContent = map.nodes.length;
  document.getElementById("tab-count-evidence").textContent = state.evidence.length;
  const pendingApprovals = state.approvals.filter((a) => a.status === "pending").length;
  const reviewFindings = map.nodes.filter((n) => n.kind === "finding" && !["confirmed", "rejected"].includes(n.status)).length;
  document.getElementById("tab-count-review").textContent = pendingApprovals + reviewFindings;
  document.getElementById("tab-count-runs").textContent = state.runs.length;
  const dossierCounter = document.getElementById("tab-count-dossier");
  if (dossierCounter) {
    const d = state.dossier;
    if (d && typeof d === "object") {
      const s = d.summary && typeof d.summary === "object" ? d.summary : {};
      const total = Number(s.entities || 0) + Number(s.sources || 0) + Number(s.findings || 0);
      const fallback = (Array.isArray(d.profiles) ? d.profiles.length : 0)
        + (Array.isArray(d.sources) ? d.sources.length : 0);
      dossierCounter.textContent = total || fallback;
    } else {
      dossierCounter.textContent = 0;
    }
  }
}

// ------------------------------------------------------------------ data actions

function isFallbackProvider(provider) {
  if (!provider) return false;
  const name = String(provider.name || "").toLowerCase();
  const mode = String(provider.mode || "").toLowerCase();
  if (mode === "configured") return false;
  if (name && name !== "web-local" && name !== "demo") return false;
  return name === "web-local" || name === "demo" || mode === "demo" || mode === "local-web-planner";
}

function updateProviderIndicators() {
  const provider = state.config?.provider || null;
  const badge = document.getElementById("provider-badge");
  if (badge) {
    if (provider) {
      const model = provider.model ? ` · ${provider.model}` : "";
      badge.textContent = `provider: ${provider.name}${model} · ${provider.mode}`;
      badge.title = "Connect your AI";
      badge.classList.toggle("badge-fallback", isFallbackProvider(provider));
    } else {
      badge.textContent = "provider: …";
      badge.classList.remove("badge-fallback");
    }
  }
  const banner = document.getElementById("ai-fallback-banner");
  if (banner) banner.classList.toggle("hidden", !isFallbackProvider(provider));
}

async function loadConfig() {
  try {
    state.config = await api("/api/config");
    if (state.config.provider) state.providersActive = state.config.provider;
    updateProviderIndicators();
    const playbookSelect = document.getElementById("run-playbook");
    playbookSelect.innerHTML = (state.config.playbooks || [])
      .map((playbook) => `<option value="${esc(playbook.name)}">${esc(playbook.name)} v${esc(playbook.version)}</option>`)
      .join("");
    if ((state.config.playbooks || []).some((playbook) => playbook.name === "person_username")) {
      playbookSelect.value = "person_username";
    }
    const providerSelect = document.getElementById("run-provider");
    if (providerSelect) {
      const profiles = Array.isArray(state.config.provider_profiles) ? state.config.provider_profiles : [];
      const defaultId = state.config.default_provider_profile || "default";
      providerSelect.innerHTML = profiles.map((profile) => {
        const id = profile.id;
        const label = profile.label || id;
        const kind = profile.kind ? ` · ${profile.kind}` : "";
        const prefix = id === defaultId ? "Default · " : "";
        const suffix = profile.available === false ? " (not configured)" : "";
        return `<option value="${esc(id)}">${esc(`${prefix}${label}${kind}${suffix}`)}</option>`;
      }).join("");
      if (profiles.some((profile) => profile.id === defaultId)) {
        providerSelect.value = defaultId;
      } else if (profiles.length) {
        providerSelect.value = profiles[0].id;
      }
    }
  } catch (error) {
    document.getElementById("provider-badge").textContent = "provider: error";
    document.getElementById("ai-fallback-banner")?.classList.add("hidden");
    toast(error.message, true);
  }
}

async function loadCases() {
  state.cases = await api("/api/cases");
  renderCaseList();
}

async function selectCase(caseId) {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
  state.activeCaseId = caseId;
  state.selectedEvidenceId = null;
  state.selectedEvidenceDetail = null;
  state.selectedRunId = null;
  state.replay = null;
  state.report = null;
  state.dossier = null;
  state.dossierLoading = false;
  state.chatEvents = [];
  state.chatSignature = "";
  state.activeTab = "dossier";
  renderCaseList();
  document.getElementById("empty-state").classList.add("hidden");
  document.getElementById("case-view").classList.remove("hidden");
  switchTab("dossier");
  try {
    state.activeCase = await api(`/api/cases/${caseId}`);
    await refreshCaseData(false);
    if (hasActiveRun()) schedulePoll();
  } catch (error) {
    toast(error.message, true);
  }
}

async function loadDossier(silent = true) {
  const caseId = state.activeCaseId;
  if (!caseId) return;
  state.dossierLoading = true;
  try {
    const dossier = await api(`/api/cases/${caseId}/dossier`);
    if (state.activeCaseId !== caseId) return;
    state.dossier = dossier && typeof dossier === "object" ? dossier : null;
    if (state.activeTab === "dossier") renderDossier();
    updateCounts();
  } catch (_) {
    if (state.activeCaseId === caseId && state.activeTab === "dossier") {
      renderDossier();
      updateCounts();
    }
  } finally {
    state.dossierLoading = false;
  }
}

function hasActiveRun() {
  return state.runs.some((run) => ["running", "awaiting_approval"].includes(run.status));
}

function isEditing() {
  const active = document.activeElement;
  return active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName);
}

async function refreshCaseData(silent = false) {
  const caseId = state.activeCaseId;
  if (!caseId) return;
  try {
    const [activeCase, map, evidence, approvals, runs, identityResult, dossier, events] = await Promise.all([
      api(`/api/cases/${caseId}`),
      api(`/api/cases/${caseId}/map`),
      api(`/api/cases/${caseId}/evidence`),
      api(`/api/cases/${caseId}/approvals`),
      api(`/api/cases/${caseId}/runs`),
      api(`/api/cases/${caseId}/identity/candidates`).catch(() => ({ candidates: [] })),
      api(`/api/cases/${caseId}/dossier`).catch(() => null),
      api(`/api/cases/${caseId}/events`).catch(() => []),
    ]);
    if (state.activeCaseId !== caseId) return;
    const wasActive = hasActiveRun();
    state.activeCase = activeCase;
    state.map = map;
    state.evidence = evidence;
    state.approvals = approvals;
    state.runs = runs;
    state.identityCandidates = (identityResult && identityResult.candidates) || [];
    state.dossier = dossier && typeof dossier === "object" ? dossier : null;
    state.chatEvents = Array.isArray(events) ? events : (events && Array.isArray(events.events) ? events.events : []);
    if (state.selectedEvidenceId && !evidence.some((item) => item.id === state.selectedEvidenceId)) {
      state.selectedEvidenceId = null;
      state.selectedEvidenceDetail = null;
    }
    if (!silent || !isEditing()) {
      renderCaseData();
    } else {
      renderChat();
      updateComposerState();
    }
    const nowActive = hasActiveRun();
    if (wasActive && !nowActive) {
      await loadCases();
      if (state.activeTab === "report") await loadReport(true);
      if (state.activeTab === "review") renderReview();
      if (state.activeTab === "dossier") renderDossier();
    }
  } catch (error) {
    if (!silent) toast(error.message, true);
  }
}

function schedulePoll() {
  if (state.pollTimer) return;
  state.pollTimer = setInterval(async () => {
    if (!state.activeCaseId) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
      return;
    }
    await refreshCaseData(true);
    if (!hasActiveRun()) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
      await refreshCaseData(false);
      await loadCases();
      if (state.activeTab === "report") await loadReport(true);
      if (state.activeTab === "dossier") renderDossier();
    }
  }, 1200);
}

async function startRun() {
  if (!state.activeCaseId) return;
  const button = document.getElementById("start-run-btn");
  if (button) button.disabled = true;
  try {
    const run = await api(`/api/cases/${state.activeCaseId}/runs`, {
      method: "POST",
      body: readRunOptions(),
    });
    toast(`Run started: ${run.id}`);
    await refreshCaseData(false);
    if (hasActiveRun()) schedulePoll();
  } catch (error) {
    toast(error.message, true);
  } finally {
    if (button) button.disabled = false;
    updateComposerState();
  }
}

async function runAction(runId, action) {
  try {
    await api(`/api/cases/${state.activeCaseId}/runs/${runId}/${action}`, { method: "POST" });
    toast(`Run ${action} requested`);
    await refreshCaseData(false);
    if (action === "resume") schedulePoll();
  } catch (error) {
    toast(error.message, true);
  }
}

async function forkRun(runId) {
  try {
    const run = await api(`/api/cases/${state.activeCaseId}/runs/${runId}/fork`, {
      method: "POST",
      body: {},
    });
    toast(`Branch forked: ${run.branch_id}. Click Resume to run it in parallel.`);
    await refreshCaseData(false);
  } catch (error) {
    toast(error.message, true);
  }
}

async function mergeRun(runId) {
  try {
    const result = await api(`/api/cases/${state.activeCaseId}/runs/${runId}/merge`, {
      method: "POST",
    });
    toast(
      `Branch merged: +${result.added_nodes} nodes, ~${result.updated_nodes} updated, +${result.added_edges} edges`
    );
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
  } catch (error) {
    toast(error.message, true);
  }
}

async function inspectRun(runId) {
  try {
    state.selectedRunId = runId;
    state.replay = await api(`/api/cases/${state.activeCaseId}/runs/${runId}/replay`, { method: "POST" });
    renderReplay();
    document.getElementById("replay-panel").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) {
    toast(error.message, true);
  }
}

async function resolveApproval(approvalId, approved, explicitNote) {
  let note = typeof explicitNote === "string" ? explicitNote.trim() : "";
  if (typeof explicitNote !== "string") {
    const noteInput = document.getElementById(`approval-note-${approvalId}`);
    note = noteInput ? noteInput.value.trim() : "";
  }
  try {
    await api(`/api/cases/${state.activeCaseId}/approvals/${approvalId}`, {
      method: "POST",
      body: { approved, note: note || null },
    });
    toast(approved ? "Approval granted" : "Approval denied");
    await refreshCaseData(false);
    schedulePoll();
  } catch (error) {
    toast(error.message, true);
  }
}

async function decideFinding(findingId, decision, note) {
  try {
    await api(`/api/cases/${state.activeCaseId}/decisions`, {
      method: "POST",
      body: { finding_id: findingId, decision, note: note || null },
    });
    toast(`Finding decision recorded: ${decision}`);
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(true);
  } catch (error) {
    toast(error.message, true);
  }
}

async function loadReport(silent = false) {
  if (!state.activeCaseId) return;
  try {
    state.report = await api(`/api/cases/${state.activeCaseId}/report?format=json`);
    renderReport();
  } catch (error) {
    if (!silent) toast(error.message, true);
  }
}

async function generateReport() {
  try {
    await api(`/api/cases/${state.activeCaseId}/report/generate`, { method: "POST" });
    toast("Report generation event recorded");
    await loadReport(true);
    await refreshCaseData(true);
  } catch (error) {
    toast(error.message, true);
  }
}

async function downloadReport(format) {
  try {
    const response = await fetch(`/api/cases/${state.activeCaseId}/report?format=${format}`, {
      headers: { "X-Scout-Token": TOKEN },
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const blob = await response.blob();
    const ext = format === "markdown" ? "md" : format;
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${state.activeCaseId}-scout-report.${ext}`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  } catch (error) {
    toast(error.message, true);
  }
}

async function exportCase() {
  if (!state.activeCaseId) return;
  try {
    const response = await fetch(`/api/cases/${state.activeCaseId}/export`, {
      headers: { "X-Scout-Token": TOKEN },
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${state.activeCaseId}-scout-bundle.zip`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
    toast("Case bundle exported");
  } catch (error) {
    toast(error.message, true);
  }
}

async function loadBenchmark() {
  try {
    const result = await api("/api/benchmarks/latest");
    if (result.available) {
      state.benchmarkAvailable = true;
      state.benchmark = result;
    } else {
      state.benchmarkAvailable = false;
      state.benchmark = null;
    }
    renderBenchmark();
  } catch (error) {
    renderBenchmark();
    toast(error.message, true);
  }
}

async function runBenchmark() {
  const button = document.getElementById("run-benchmark-btn");
  button.disabled = true;
  button.textContent = "Running…";
  try {
    state.benchmark = await api("/api/benchmarks/run", { method: "POST" });
    state.benchmarkAvailable = true;
    renderBenchmark();
    toast("Benchmark completed");
  } catch (error) {
    toast(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = "Run hermetic benchmark";
  }
}

async function runLiveBenchmark() {
  const button = document.getElementById("run-live-benchmark-btn");
  button.disabled = true;
  button.textContent = "Running…";
  try {
    state.benchmark = await api("/api/benchmarks/live/run", { method: "POST" });
    state.benchmarkAvailable = true;
    state.benchmarkSuite = "live";
    renderBenchmark();
    toast("Live-web benchmark completed");
  } catch (error) {
    toast(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = "Run live-web suite";
  }
}

// ------------------------------------------------------------------ UI plumbing

function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tab);
  });
  ["dossier", "map", "evidence", "review", "runs", "report", "benchmark", "team"].forEach((name) => {
    const panel = document.getElementById(`tab-${name}`);
    if (panel) panel.classList.toggle("hidden", name !== tab);
  });
  if (tab === "dossier") {
    renderDossier();
    if (state.activeCaseId && !state.dossier && !state.dossierLoading) loadDossier(true);
  }
  if (tab === "report") loadReport(false);
  if (tab === "benchmark") loadBenchmark();
  if (tab === "team") loadTeam();
  if (tab === "evidence" && state.selectedEvidenceId && !state.selectedEvidenceDetail) {
    selectEvidence(state.selectedEvidenceId);
  }
}

function openModal(eyebrow, title, html) {
  document.getElementById("modal").classList.remove("modal-wide");
  document.getElementById("modal-eyebrow").textContent = eyebrow;
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-content").innerHTML = html;
  document.getElementById("modal-overlay").classList.remove("hidden");
}

function closeModal() {
  document.getElementById("modal-overlay").classList.add("hidden");
  document.getElementById("modal-content").innerHTML = "";
  const modal = document.getElementById("modal");
  if (modal) modal.classList.remove("modal-wide");
  state.modalMode = null;
}

function openNewCaseModal() {
  state.modalMode = "new-case";
  openModal("NEW CASE", "Create investigation case", `
    <form id="new-case-form" class="form-grid">
      <div class="field">
        <label for="case-title-input">Title</label>
        <input id="case-title-input" required placeholder="e.g. Synthetic @demo investigation">
      </div>
      <div class="field">
        <label for="case-question-input">Question</label>
        <input id="case-question-input" required value="Which profiles belong to @demo?">
      </div>
      <div class="field-row">
        <div class="field">
          <label for="case-selector-input">Selector</label>
          <input id="case-selector-input" required value="@demo">
        </div>
        <div class="field">
          <label for="case-scope-input">Scope</label>
          <input id="case-scope-input" required value="Synthetic fixture only; offline">
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="case-auth-input">Authorization / legal basis</label>
          <input id="case-auth-input" required value="Synthetic fixture data; authorized test case">
        </div>
        <div class="field">
          <label for="case-retention-input">Retention TTL days (optional)</label>
          <input id="case-retention-input" type="number" min="0" placeholder="no expiry">
        </div>
      </div>
      <p class="hint">All case state, evidence snapshots, and runs stay in your local Scout data directory.</p>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" id="cancel-case-btn">Cancel</button>
        <button type="submit" class="btn btn-primary">Create case</button>
      </div>
    </form>
  `);
  document.getElementById("cancel-case-btn").addEventListener("click", closeModal);
  document.getElementById("new-case-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.submitter;
    if (button) button.disabled = true;
    try {
      const retentionRaw = document.getElementById("case-retention-input").value.trim();
      const payload = {
        title: document.getElementById("case-title-input").value.trim(),
        question: document.getElementById("case-question-input").value.trim(),
        selector: document.getElementById("case-selector-input").value.trim(),
        scope: document.getElementById("case-scope-input").value.trim(),
        authorization: document.getElementById("case-auth-input").value.trim(),
      };
      if (retentionRaw !== "") payload.retention_ttl_days = Number(retentionRaw);
      const created = await api("/api/cases", { method: "POST", body: payload });
      closeModal();
      await loadCases();
      await selectCase(created.id);
      toast(`Case created: ${created.id}`);
    } catch (error) {
      toast(error.message, true);
      if (button) button.disabled = false;
    }
  });
}

async function loadMe() {
  try {
    state.actor = await api("/api/me");
    const badge = document.getElementById("actor-badge");
    badge.textContent = `actor: ${state.actor.name} · ${state.actor.role}`;
    renderTeam();
  } catch (_) {
    // ignore; auth errors handled elsewhere
  }
}

async function loadTeam() {
  try {
    const data = await api("/api/team");
    state.team = data.members || [];
    const counter = document.getElementById("tab-count-team");
    if (counter) counter.textContent = state.team.length;
    renderTeam();
  } catch (error) {
    toast(error.message, true);
  }
}

function renderTeam() {
  const box = document.getElementById("team-body");
  if (!box) return;
  if (!state.team) {
    box.innerHTML = `<div class="muted">Loading team…</div>`;
    return;
  }
  const actor = state.actor;
  const canManage = actor && actor.role === "admin";
  const membersHtml = state.team.map((member) => {
    const isOwner = member.owner;
    const isSelf = actor && actor.id === member.id;
    const controls = canManage && !isOwner ? `
      <div class="row wrap gap-sm">
        <select data-team-role="${esc(member.id)}">
          ${["viewer", "analyst", "admin"].map((role) => `<option value="${role}" ${member.role === role ? "selected" : ""}>${role}</option>`).join("")}
        </select>
        <button class="btn btn-danger btn-sm" data-team-remove="${esc(member.id)}">Remove</button>
      </div>
    ` : "";
    return `
      <div class="item-card team-member">
        <div>
          <div class="item-card-title">${esc(member.name)} ${isOwner ? `<span class="pill">owner</span>` : ""} ${isSelf ? `<span class="pill">you</span>` : ""}</div>
          <div class="item-card-meta">${esc(member.id)} · ${esc(member.role)} · created ${esc(fmtTime(member.created_at))}</div>
        </div>
        ${controls || `<span class="pill">${esc(member.role)}</span>`}
      </div>
    `;
  }).join("");
  const tokenBox = state.newMemberToken
    ? `<div class="token-box">
        <div><strong>Token for ${esc(state.newMemberToken.memberName)}</strong> — shown once; store it safely:</div>
        <div style="margin-top:6px">${esc(state.newMemberToken.token)}</div>
        <div class="item-card-actions">
          <button class="btn btn-ghost btn-sm" id="copy-team-token-btn">Copy token</button>
          <button class="btn btn-ghost btn-sm" id="dismiss-team-token-btn">Dismiss</button>
        </div>
      </div>`
    : "";
  const addForm = canManage
    ? `<div class="item-card">
        <h3>Add local member</h3>
        <div class="form-grid">
          <div class="field">
            <label for="team-new-name">Display name</label>
            <input id="team-new-name" placeholder="e.g. Dana Analyst">
          </div>
          <div class="field">
            <label for="team-new-role">Role</label>
            <select id="team-new-role">
              <option value="viewer">viewer · read-only</option>
              <option value="analyst" selected>analyst · create/run/decide</option>
              <option value="admin">admin · manage team/import</option>
            </select>
          </div>
          <button class="btn btn-primary btn-sm" id="team-add-btn">Create member + token</button>
        </div>
        <p class="hint">Tokens are generated locally and stored only as SHA-256 hashes in team.json.</p>
      </div>`
    : `<div class="empty-note">Admin role required to manage team members.</div>`;
  box.innerHTML = `
    <div class="kv-table-wrapper" style="margin-bottom:14px">
      <table class="kv-table">
        <tr><td>Current actor</td><td>${esc(actor ? `${actor.name} (${actor.id})` : "—")}</td></tr>
        <tr><td>Role</td><td class="mono">${esc(actor ? actor.role : "—")}</td></tr>
        <tr><td>Access model</td><td>viewer read-only · analyst create/run/approve/decide · admin manage team/import</td></tr>
      </table>
    </div>
    ${tokenBox}
    <div class="team-grid">
      <div>
        <h3>Members (${state.team.length})</h3>
        <div class="stack">${membersHtml}</div>
      </div>
      <div>${addForm}</div>
    </div>
  `;
  box.querySelectorAll("[data-team-role]").forEach((select) => {
    select.addEventListener("change", () => updateTeamMember(select.dataset.teamRole, select.value));
  });
  box.querySelectorAll("[data-team-remove]").forEach((button) => {
    button.addEventListener("click", () => removeTeamMember(button.dataset.teamRemove));
  });
  const addButton = document.getElementById("team-add-btn");
  if (addButton) addButton.addEventListener("click", addTeamMember);
  const copyButton = document.getElementById("copy-team-token-btn");
  if (copyButton) {
    copyButton.addEventListener("click", async () => {
      if (!state.newMemberToken) return;
      try {
        await navigator.clipboard.writeText(state.newMemberToken.token);
        toast("Token copied");
      } catch (_) {
        toast("Clipboard unavailable; select the token manually", true);
      }
    });
  }
  const dismissButton = document.getElementById("dismiss-team-token-btn");
  if (dismissButton) {
    dismissButton.addEventListener("click", () => {
      state.newMemberToken = null;
      renderTeam();
    });
  }
}

async function addTeamMember() {
  const nameInput = document.getElementById("team-new-name");
  const roleInput = document.getElementById("team-new-role");
  const name = nameInput ? nameInput.value.trim() : "";
  const role = roleInput ? roleInput.value : "viewer";
  if (!name) {
    toast("Member name is required", true);
    return;
  }
  try {
    const result = await api("/api/team/members", {
      method: "POST",
      body: { name, role },
    });
    state.newMemberToken = { token: result.token, memberName: name };
    toast(`Member created: ${name} (${role})`);
    await loadTeam();
  } catch (error) {
    toast(error.message, true);
  }
}

async function updateTeamMember(memberId, role) {
  try {
    await api(`/api/team/members/${memberId}`, {
      method: "PATCH",
      body: { role },
    });
    toast(`Role updated to ${role}`);
    await loadTeam();
  } catch (error) {
    toast(error.message, true);
    await loadTeam();
  }
}

async function removeTeamMember(memberId) {
  try {
    await api(`/api/team/members/${memberId}`, { method: "DELETE" });
    toast("Member removed");
    await loadTeam();
  } catch (error) {
    toast(error.message, true);
  }
}

async function steerActiveRun() {
  const input = document.getElementById("steer-note");
  const note = input ? input.value.trim() : "";
  if (!note) {
    toast("Write a steering note first", true);
    return;
  }
  const activeRun = state.runs.find((run) =>
    ["running", "awaiting_approval", "paused"].includes(run.status)
  );
  if (!activeRun) {
    toast("No active run to steer", true);
    return;
  }
  try {
    await api(`/api/cases/${state.activeCaseId}/runs/${activeRun.id}/steer`, {
      method: "POST",
      body: { note },
    });
    if (input) input.value = "";
    toast(`Steering note sent to ${activeRun.id.slice(0, 14)}…`);
    await refreshCaseData(false);
    if (activeRun.status === "running") schedulePoll();
  } catch (error) {
    toast(error.message, true);
  }
}

async function importCaseBundle(file) {
  try {
    const buffer = await file.arrayBuffer();
    const response = await fetch("/api/cases/import", {
      method: "POST",
      headers: { "X-Scout-Token": TOKEN },
      body: buffer,
    });
    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const parsed = await response.json();
        detail = parsed.detail ? String(parsed.detail) : detail;
      } catch (_) {
        // ignore
      }
      throw new Error(detail);
    }
    const imported = await response.json();
    toast(`Case imported: ${imported.id}`);
    await loadCases();
    await selectCase(imported.id);
  } catch (error) {
    toast(error.message, true);
  }
}

async function openConfigModal() {
  const config = state.config;
  if (!config) {
    openModal("SYSTEM", "Local configuration", `<div class="muted">Loading config failed.</div>`);
    return;
  }
  openModal("SYSTEM", "System & diagnostics", `<div class="muted">Loading diagnostics…</div>`);
  let diagnostics = null;
  let caseDiagnostics = null;
  try {
    diagnostics = await api("/api/diagnostics");
  } catch (_) {
    diagnostics = null;
  }
  if (state.activeCaseId) {
    try {
      caseDiagnostics = await api(`/api/cases/${state.activeCaseId}/diagnostics`);
    } catch (_) {
      caseDiagnostics = null;
    }
  }
  const recentLogs = diagnostics && diagnostics.recent_logs
    ? diagnostics.recent_logs.slice(-8).map((entry) => `
        <div class="timeline-item">
          <div class="timeline-seq">${esc(entry.level || "info")}</div>
          <div class="timeline-type">${esc(entry.event || "log")}</div>
          <div class="timeline-body">${esc(entry.timestamp || "")}
${esc(JSON.stringify(entry, null, 2))}</div>
        </div>
      `).join("")
    : `<div class="empty-note">No local diagnostics entries yet.</div>`;
  const caseBlock = caseDiagnostics
    ? `<h3 class="mt">Case diagnostics — ${esc(caseDiagnostics.case_id)}</h3>
      <div class="diag-grid">
        <div class="stat"><div class="stat-value">${esc(caseDiagnostics.event_count)}</div><div class="stat-label">events</div></div>
        <div class="stat"><div class="stat-value">${caseDiagnostics.event_chain_valid ? "valid" : "bad"}</div><div class="stat-label">event chain</div></div>
        <div class="stat"><div class="stat-value">${esc(caseDiagnostics.model.turns)}</div><div class="stat-label">model turns</div></div>
        <div class="stat"><div class="stat-value">${esc(caseDiagnostics.model.input_tokens + caseDiagnostics.model.output_tokens)}</div><div class="stat-label">tokens</div></div>
        <div class="stat"><div class="stat-value">${esc(caseDiagnostics.tools.calls)}</div><div class="stat-label">tool calls</div></div>
        <div class="stat"><div class="stat-value">${esc(caseDiagnostics.evidence.count)}</div><div class="stat-label">evidence items</div></div>
      </div>`
    : "";
  const settingsBlock = diagnostics
    ? `<h3 class="mt">Local diagnostics & policy settings</h3>
      <div class="kv-table-wrapper">
        <table class="kv-table">
          <tr><td>Log file</td><td class="mono">${esc(diagnostics.log_path)}</td></tr>
          <tr><td>Log lines</td><td>${esc(diagnostics.log_lines)}</td></tr>
          <tr><td>Retention policy</td><td class="mono">${esc(diagnostics.settings.retention_policy)}</td></tr>
          <tr><td>Redaction rules</td><td class="mono">${esc((diagnostics.settings.redaction_rules || []).join(", "))}</td></tr>
          <tr><td>Local-first / telemetry</td><td>${diagnostics.settings.local_first ? "yes" : "no"} / ${diagnostics.settings.telemetry ? "yes" : "no"}</td></tr>
          <tr><td>Cases on disk</td><td>${esc(diagnostics.cases)}</td></tr>
        </table>
      </div>
      ${caseBlock}`
    : "";
  document.getElementById("modal-content").innerHTML = `
    <div class="kv-table-wrapper">
      <table class="kv-table">
        <tr><td>Provider</td><td class="mono">${esc(config.provider.name)} · ${esc(config.provider.model)} (${esc(config.provider.mode)})</td></tr>
        <tr><td>Capabilities</td><td class="mono">${esc(JSON.stringify(config.provider.capabilities))}</td></tr>
        <tr><td>Data dir</td><td class="mono">${esc(config.data_dir)}</td></tr>
        <tr><td>Local-first</td><td>${config.local_first ? "yes" : "no"} · telemetry: ${config.telemetry ? "yes" : "no"}</td></tr>
        <tr><td>Retention / redaction</td><td class="mono">${esc(config.retention_policy || "—")} · presets ${esc((config.redaction_presets || []).join(", ") || "—")} · rules ${esc((config.redaction_rules || []).join(", "))}</td></tr>
        <tr><td>Playbooks</td><td class="mono">${esc((config.playbooks || []).map((p) => `${p.name}@${p.version}`).join(", "))}</td></tr>
      </table>
    </div>
    <div class="system-actions">
      <button class="btn btn-ghost btn-sm" id="backup-download-btn">Download local backup</button>
      <button class="btn btn-ghost btn-sm" id="verify-btn">Verify integrity</button>
      <button class="btn btn-ghost btn-sm" id="prune-dry-btn">Prune expired (dry-run)</button>
      <button class="btn btn-danger btn-sm" id="prune-run-btn">Prune expired now</button>
    </div>
    <pre id="system-result" class="raw hidden" style="margin-bottom:14px"></pre>
    ${settingsBlock}
    <h3 class="mt">Recent local logs</h3>
    <div class="timeline">${recentLogs}</div>
    <h3 class="mt">MCP tools (${(config.tools || []).length})</h3>
    ${config.tool_error ? `<div class="fail">${esc(config.tool_error)}</div>` : ""}
    <div class="stack">
      ${(config.tools || []).map((tool) => `
        <div class="item-card">
          <div class="mono" style="color:var(--accent)">${esc(tool.id)}</div>
          <div class="item-card-meta">${esc(tool.tool_class)} · noise ${esc(tool.noise_level)} · parser ${esc(tool.parser_version || "—")} · validator ${esc(tool.output_validator || "—")}</div>
          <div class="muted small" style="margin-top:4px">${esc(tool.description)}</div>
        </div>
      `).join("") || `<div class="empty-note">No MCP tools connected.</div>`}
    </div>
    <h3 class="mt">Raw config</h3>
    <pre class="raw">${esc(JSON.stringify(config, null, 2))}</pre>
  `;
  const resultBox = document.getElementById("system-result");
  const showResult = (value) => {
    if (!resultBox) return;
    resultBox.classList.remove("hidden");
    resultBox.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  };
  const backupBtn = document.getElementById("backup-download-btn");
  if (backupBtn) {
    backupBtn.addEventListener("click", async () => {
      try {
        const response = await fetch("/api/backup", { headers: { "X-Scout-Token": TOKEN } });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const blob = await response.blob();
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = "scout-backup.zip";
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        URL.revokeObjectURL(url);
        toast("Backup archive downloaded");
      } catch (error) {
        toast(error.message, true);
      }
    });
  }
  const verifyBtn = document.getElementById("verify-btn");
  if (verifyBtn) {
    verifyBtn.addEventListener("click", async () => {
      try {
        const result = await api("/api/verify");
        showResult(result);
        toast(result.ok ? "Integrity verified" : "Verification failed", !result.ok);
      } catch (error) {
        toast(error.message, true);
      }
    });
  }
  const bindPrune = (buttonId, dryRun) => {
    const button = document.getElementById(buttonId);
    if (!button) return;
    button.addEventListener("click", async () => {
      if (!dryRun) {
        const ok = window.confirm(
          "Permanently prune expired evidence blobs and mark audit tombstones?"
        );
        if (!ok) return;
      }
      try {
        const result = await api("/api/prune", {
          method: "POST",
          body: { dry_run: dryRun },
        });
        showResult(result);
        toast(
          dryRun
            ? `Dry-run: ${result.candidate_count} expired item(s)`
            : `Pruned ${result.pruned} item(s)`
        );
        if (!dryRun) await refreshCaseData(false);
      } catch (error) {
        toast(error.message, true);
      }
    });
  };
  bindPrune("prune-dry-btn", true);
  bindPrune("prune-run-btn", false);
}

async function openMCPModal() {
  openModal("MCP", "MCP servers & tools", `<div class="muted">Loading MCP configuration…</div>`);
  try {
    state.mcpConfig = await api("/api/mcp/config");
    state.mcpEditingId = null;
    renderMCPModal();
  } catch (error) {
    toast(error.message, true);
  }
}

function mcpFormDefaults() {
  return {
    id: "custom",
    command: "python3",
    args: ["-m", "your_mcp_server"],
    env: {},
    sandbox: "direct",
    allow_network: true,
    timeout_seconds: 20,
    sandbox_image: "python:3.12-slim",
    memory_limit_mb: null,
    cpu_limit: null,
    pids_limit: null,
    max_failures: 3,
    cooldown_seconds: 30,
    tool_overrides: {},
  };
}

function fillMCPForm(config) {
  const values = { ...mcpFormDefaults(), ...(config || {}) };
  const setValue = (id, value) => {
    const element = document.getElementById(id);
    if (element) element.value = value;
  };
  setValue("mcp-id", values.id || "custom");
  setValue("mcp-command", values.command || "python3");
  setValue("mcp-args", (values.args || []).join("\n"));
  setValue(
    "mcp-env",
    Object.entries(values.env || {})
      .map(([key, value]) => `${key}=${value}`)
      .join("\n")
  );
  setValue("mcp-sandbox", values.sandbox || "direct");
  const allowNetwork = document.getElementById("mcp-allow-network");
  if (allowNetwork) allowNetwork.checked = values.allow_network !== false;
  setValue("mcp-timeout", values.timeout_seconds ?? 20);
  setValue("mcp-image", values.sandbox_image || "python:3.12-slim");
  setValue("mcp-memory", values.memory_limit_mb ?? "");
  setValue("mcp-cpu", values.cpu_limit ?? "");
  setValue("mcp-pids", values.pids_limit ?? "");
  setValue("mcp-max-failures", values.max_failures ?? 3);
  setValue("mcp-cooldown", values.cooldown_seconds ?? 30);
  setValue("mcp-overrides", JSON.stringify(values.tool_overrides || {}, null, 2));
}

function mcpFormConfig() {
  const value = (id) => (document.getElementById(id)?.value || "").trim();
  const args = value("mcp-args")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  const env = {};
  for (const line of value("mcp-env").split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const index = trimmed.indexOf("=");
    if (index <= 0) throw new Error(`Invalid env line (expected KEY=VALUE): ${trimmed}`);
    env[trimmed.slice(0, index).trim()] = trimmed.slice(index + 1).trim();
  }
  let toolOverrides = {};
  const overridesRaw = value("mcp-overrides");
  if (overridesRaw) {
    try {
      toolOverrides = JSON.parse(overridesRaw);
    } catch (error) {
      throw new Error(`tool_overrides must be valid JSON: ${error.message}`);
    }
    if (!toolOverrides || typeof toolOverrides !== "object" || Array.isArray(toolOverrides)) {
      throw new Error("tool_overrides must be a JSON object");
    }
  }
  const optionalNumber = (id) => {
    const raw = value(id);
    return raw === "" ? null : Number(raw);
  };
  return {
    id: value("mcp-id"),
    command: value("mcp-command"),
    args,
    env,
    tool_overrides: toolOverrides,
    timeout_seconds: Number(value("mcp-timeout")) || 20,
    sandbox: value("mcp-sandbox") || "direct",
    allow_network: Boolean(document.getElementById("mcp-allow-network")?.checked),
    sandbox_image: value("mcp-image") || "python:3.12-slim",
    memory_limit_mb: optionalNumber("mcp-memory"),
    cpu_limit: optionalNumber("mcp-cpu"),
    pids_limit: optionalNumber("mcp-pids"),
    max_failures: Number(value("mcp-max-failures")) || 3,
    cooldown_seconds: Number(value("mcp-cooldown")) || 30,
  };
}

function renderMCPModal() {
  const config = state.mcpConfig;
  if (!config) return;
  const servers = config.servers || [];
  const health = config.health || [];
  const editing = state.mcpEditingId;
  const selectedServer = editing ? servers.find((item) => item.id === editing) : null;
  const templates = config.templates || [];
  const serversHtml = servers.map((server) => {
    const serverHealth = health.filter((item) => item.server_id === server.id);
    const overrides = Object.keys(server.tool_overrides || {});
    return `
      <div class="mcp-card">
        <div class="row wrap gap-sm">
          <span class="item-card-title">${esc(server.id)}</span>
          <span class="pill">${esc(server.sandbox || "direct")}</span>
          <span class="pill">${server.allow_network === false ? "network: none" : "network: allowed"}</span>
        </div>
        <div class="mcp-meta">
          ${esc(server.command)} ${esc((server.args || []).join(" "))}<br>
          env: ${esc(Object.keys(server.env || {}).join(", ") || "—")}
          · timeout ${esc(server.timeout_seconds || 20)}s
          · overrides: ${esc(overrides.length ? overrides.join(", ") : "—")}
          ${serverHealth.length ? `<br>health: ${esc(serverHealth.map((h) => `${h.tool_id.split(".").pop()} fail=${h.failures} ok=${h.successes}${h.circuit_open ? " CIRCUIT OPEN" : ""}`).join(" · "))}` : ""}
        </div>
        <div class="item-card-actions">
          <button class="btn btn-ghost btn-sm" data-mcp-test-server="${esc(server.id)}">Test server</button>
          <button class="btn btn-ghost btn-sm" data-mcp-edit="${esc(server.id)}">Edit</button>
          <button class="btn btn-danger btn-sm" data-mcp-delete="${esc(server.id)}">Remove</button>
        </div>
      </div>
    `;
  }).join("");
  const templateOptions = templates
    .map((template) => `<option value="${esc(template.id)}">${esc(template.name)} · ${esc(template.category)}</option>`)
    .join("");
  const initial = selectedServer || mcpFormDefaults();
  document.getElementById("modal-content").innerHTML = `
    <div class="mcp-grid">
      <div>
        <h3>Configured MCP servers (${servers.length})</h3>
        <div class="mcp-meta" style="margin-bottom:8px">
          UI config: ${esc(config.config_path)}
          ${config.using_ui_file ? "" : " (not saved yet; using env/default fallback)"}
          ${config.env_config_path ? `<br>env config path: ${esc(config.env_config_path)}` : ""}
        </div>
        <div class="stack">${serversHtml || `<div class="empty-note">No MCP servers configured.</div>`}</div>
        <h3 class="mt">Example templates</h3>
        <p class="hint">Templates are starting points only — no real OSINT data is bundled. Fill in your own server command/args and use ${"${ENV_VAR}"} references for secrets.</p>
        <div class="row wrap gap-sm">
          <select id="mcp-template-select">${templateOptions}</select>
          <button class="btn btn-ghost btn-sm" id="mcp-apply-template-btn">Apply template to form</button>
        </div>
        <div class="mcp-form-actions">
          <label class="btn btn-ghost btn-sm import-btn">Import JSON<input type="file" id="mcp-import-file" accept=".json,application/json" hidden></label>
          <button class="btn btn-ghost btn-sm" id="mcp-export-btn">Export JSON</button>
        </div>
        <pre id="mcp-test-result" class="raw mcp-result hidden"></pre>
      </div>
      <div>
        <h3>${editing ? `Edit server: ${esc(editing)}` : "Add / edit MCP server"}</h3>
        <div class="form-grid">
          <div class="field-row">
            <div class="field"><label for="mcp-id">Server ID</label><input id="mcp-id" value="${esc(initial.id)}"></div>
            <div class="field"><label for="mcp-sandbox">Sandbox</label>
              <select id="mcp-sandbox">
                ${["direct", "bubblewrap", "docker"].map((mode) => `<option value="${mode}" ${initial.sandbox === mode ? "selected" : ""}>${mode}</option>`).join("")}
              </select>
            </div>
          </div>
          <div class="field"><label for="mcp-command">Command</label><input id="mcp-command" value="${esc(initial.command)}"></div>
          <div class="field"><label for="mcp-args">Arguments (one per line)</label><textarea id="mcp-args">${esc((initial.args || []).join("\n"))}</textarea></div>
          <div class="field"><label for="mcp-env">Environment references (KEY=${"${ENV_VAR}"}, one per line)</label><textarea id="mcp-env">${esc(Object.entries(initial.env || {}).map(([k, v]) => `${k}=${v}`).join("\n"))}</textarea></div>
          <div class="field"><label for="mcp-overrides">Tool overrides JSON (class/noise/rate_limit)</label><textarea id="mcp-overrides">${esc(JSON.stringify(initial.tool_overrides || {}, null, 2))}</textarea></div>
          <div class="field-row">
            <div class="field"><label for="mcp-timeout">Timeout (s)</label><input id="mcp-timeout" type="number" min="1" value="${esc(initial.timeout_seconds ?? 20)}"></div>
            <div class="field"><label for="mcp-image">Docker image</label><input id="mcp-image" value="${esc(initial.sandbox_image || "python:3.12-slim")}"></div>
          </div>
          <div class="field-row">
            <div class="field"><label for="mcp-memory">Memory limit MB</label><input id="mcp-memory" type="number" min="16" value="${esc(initial.memory_limit_mb ?? "")}" placeholder="none"></div>
            <div class="field"><label for="mcp-cpu">CPU limit</label><input id="mcp-cpu" type="number" min="0.1" step="0.1" value="${esc(initial.cpu_limit ?? "")}" placeholder="none"></div>
          </div>
          <div class="field-row">
            <div class="field"><label for="mcp-pids">PIDs limit</label><input id="mcp-pids" type="number" min="1" value="${esc(initial.pids_limit ?? "")}" placeholder="none"></div>
            <div class="field"><label for="mcp-max-failures">Circuit max failures / cooldown s</label>
              <div class="row gap-sm">
                <input id="mcp-max-failures" type="number" min="1" value="${esc(initial.max_failures ?? 3)}">
                <input id="mcp-cooldown" type="number" min="0" value="${esc(initial.cooldown_seconds ?? 30)}">
              </div>
            </div>
          </div>
          <label class="checkbox-line"><input type="checkbox" id="mcp-allow-network" ${initial.allow_network === false ? "" : "checked"}> Allow network from sandbox</label>
          <div class="mcp-form-actions">
            <button class="btn btn-ghost btn-sm" id="mcp-test-form-btn">Test config</button>
            <button class="btn btn-primary btn-sm" id="mcp-save-btn">Save server</button>
            <button class="btn btn-ghost btn-sm" id="mcp-reset-btn">Reset form</button>
          </div>
        </div>
      </div>
    </div>
  `;
  const resultBox = document.getElementById("mcp-test-result");
  const showResult = (value) => {
    if (!resultBox) return;
    resultBox.classList.remove("hidden");
    resultBox.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  };
  const refreshMCPState = async (configResponse) => {
    state.mcpConfig = configResponse || (await api("/api/mcp/config"));
    await loadConfig();
    if (state.activeCaseId) await refreshCaseData(true);
    state.mcpEditingId = null;
    renderMCPModal();
  };
  document.querySelectorAll("[data-mcp-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const server = servers.find((item) => item.id === btn.dataset.mcpEdit);
      state.mcpEditingId = btn.dataset.mcpEdit;
      if (server) {
        state.mcpEditingId = server.id;
        state.mcpConfig = { ...state.mcpConfig };
        renderMCPModal();
        fillMCPForm(server);
      }
    });
  });
  document.querySelectorAll("[data-mcp-test-server]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const result = await api("/api/mcp/test", {
          method: "POST",
          body: { server_id: btn.dataset.mcpTestServer },
        });
        showResult(result);
        toast(result.ok ? `Server ok: ${result.tools.length} tool(s)` : `Server test failed: ${result.error}`, !result.ok);
      } catch (error) {
        toast(error.message, true);
      }
    });
  });
  document.querySelectorAll("[data-mcp-delete]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const serverId = btn.dataset.mcpDelete;
      if (!window.confirm(`Remove MCP server "${serverId}"?`)) return;
      try {
        const next = await api(`/api/mcp/servers/${encodeURIComponent(serverId)}`, {
          method: "DELETE",
        });
        toast(`Removed MCP server: ${serverId}`);
        await refreshMCPState(next);
      } catch (error) {
        toast(error.message, true);
      }
    });
  });
  const applyTemplateBtn = document.getElementById("mcp-apply-template-btn");
  if (applyTemplateBtn) {
    applyTemplateBtn.addEventListener("click", () => {
      const selected = document.getElementById("mcp-template-select")?.value;
      const template = templates.find((item) => item.id === selected);
      if (!template) return;
      state.mcpEditingId = null;
      fillMCPForm(template.config);
      toast(`Template applied: ${template.name}`);
    });
  }
  const exportBtn = document.getElementById("mcp-export-btn");
  if (exportBtn) {
    exportBtn.addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(servers, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "scout-mcp-servers.json";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    });
  }
  const importInput = document.getElementById("mcp-import-file");
  if (importInput) {
    importInput.addEventListener("change", async (event) => {
      const file = event.target.files && event.target.files[0];
      if (!file) return;
      try {
        const raw = JSON.parse(await file.text());
        const items = Array.isArray(raw) ? raw : raw.servers || [];
        if (!Array.isArray(items) || !items.length) throw new Error("no server configs in file");
        let latest = null;
        for (const item of items) {
          latest = await api("/api/mcp/servers", { method: "POST", body: item });
        }
        toast(`Imported ${items.length} MCP server config(s)`);
        await refreshMCPState(latest);
      } catch (error) {
        toast(error.message, true);
      } finally {
        event.target.value = "";
      }
    });
  }
  const testFormBtn = document.getElementById("mcp-test-form-btn");
  if (testFormBtn) {
    testFormBtn.addEventListener("click", async () => {
      try {
        const config = mcpFormConfig();
        const result = await api("/api/mcp/test", {
          method: "POST",
          body: { config },
        });
        showResult(result);
        toast(result.ok ? `Config ok: ${result.tools.length} tool(s)` : `Config test failed: ${result.error}`, !result.ok);
      } catch (error) {
        toast(error.message, true);
      }
    });
  }
  const saveBtn = document.getElementById("mcp-save-btn");
  if (saveBtn) {
    saveBtn.addEventListener("click", async () => {
      saveBtn.disabled = true;
      try {
        const config = mcpFormConfig();
        const next = await api("/api/mcp/servers", { method: "POST", body: config });
        toast(`Saved MCP server: ${config.id}`);
        await refreshMCPState(next);
      } catch (error) {
        toast(error.message, true);
      } finally {
        saveBtn.disabled = false;
      }
    });
  }
  const resetBtn = document.getElementById("mcp-reset-btn");
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      state.mcpEditingId = null;
      fillMCPForm(mcpFormDefaults());
      renderMCPModal();
    });
  }
  fillMCPForm(initial);
}

// ------------------------------------------------------------------ BYO AI providers

const PROVIDER_PRESETS = [
  {
    key: "deepseek",
    name: "DeepSeek",
    description: "DeepSeek API via OpenAI-compatible endpoint",
    profile: {
      id: "deepseek",
      label: "DeepSeek API",
      kind: "openai",
      model: "deepseek-chat",
      base_url: "https://api.deepseek.com/v1",
      api_key_env: "DEEPSEEK_API_KEY",
      timeout: 60,
      json_mode: true,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "openai-compatible",
    name: "OpenAI-compatible",
    description: "Any /v1 chat-completions compatible endpoint",
    profile: {
      id: "openai",
      label: "OpenAI-compatible",
      kind: "openai",
      model: "gpt-4o-mini",
      base_url: "",
      api_key_env: "OPENAI_API_KEY",
      timeout: 60,
      json_mode: true,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "anthropic",
    name: "Anthropic",
    description: "Claude API via the Anthropic Messages API",
    profile: {
      id: "anthropic",
      label: "Anthropic",
      kind: "anthropic",
      model: "claude-sonnet-4-5",
      base_url: "https://api.anthropic.com",
      api_key_env: "ANTHROPIC_API_KEY",
      timeout: 60,
      json_mode: false,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "opencode",
    name: "OpenCode",
    description: "Drive Scout with your local OpenCode CLI agent",
    profile: {
      id: "opencode",
      label: "OpenCode",
      kind: "opencode",
      model: "opencode",
      base_url: "",
      api_key_env: "",
      command: "opencode run {prompt}",
      timeout: 120,
      json_mode: false,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "ollama",
    name: "Local / Ollama",
    description: "Local OpenAI-compatible model server on 127.0.0.1",
    profile: {
      id: "ollama",
      label: "Local / Ollama",
      kind: "openai",
      model: "llama3.1",
      base_url: "http://127.0.0.1:11434/v1",
      api_key_env: "",
      timeout: 120,
      json_mode: true,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
];

function providerPayloadFromConfig() {
  const cfg = state.config || {};
  const raw = Array.isArray(cfg.provider_profiles) ? cfg.provider_profiles : [];
  const profiles = raw.map((profile) => ({ ...profile }));
  if (!profiles.some((profile) => profile.id === "default")) {
    const configured = Boolean(cfg.provider && cfg.provider.mode === "configured");
    profiles.unshift({
      id: "default",
      label: "Environment-configured provider",
      kind: "env",
      model: cfg.provider?.model || "",
      base_url: null,
      api_key_env: null,
      command: null,
      timeout: 60,
      json_mode: false,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
      api_key_set: false,
      available: configured,
    });
  }
  if (!profiles.some((profile) => profile.id === "demo")) {
    profiles.push({
      id: "demo",
      label: "Offline DemoProvider",
      kind: "demo",
      model: "fixture",
      base_url: null,
      api_key_env: null,
      command: null,
      timeout: 60,
      json_mode: false,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
      api_key_set: false,
      available: true,
    });
  }
  return {
    profiles,
    default_profile: cfg.default_provider_profile || "default",
    active_provider: cfg.provider || null,
  };
}

function applyProvidersPayload(payload) {
  const base = providerPayloadFromConfig();
  const profiles = Array.isArray(payload?.profiles) ? payload.profiles : base.profiles;
  const defaultProfile = payload?.default_profile || base.default_profile || "default";
  const active = payload?.active_provider || state.config?.provider || null;
  state.providers = {
    profiles,
    default_profile: defaultProfile,
    active_provider: active,
  };
  state.providersDefault = defaultProfile;
  state.providersActive = active;
  return state.providers;
}

async function loadProviders() {
  try {
    const payload = await api("/api/providers");
    state.providersError = null;
    return applyProvidersPayload(payload);
  } catch (error) {
    state.providersError = error.message;
    return applyProvidersPayload(providerPayloadFromConfig());
  }
}

function providerProfilesList() {
  const payload = state.providers || providerPayloadFromConfig();
  return Array.isArray(payload.profiles) ? payload.profiles : [];
}

function providerBuiltins() {
  const profiles = providerProfilesList();
  const defaultProfile = profiles.find((profile) => profile.id === "default") || {
    id: "default",
    label: "Environment-configured provider",
    kind: "env",
    available: false,
    api_key_set: false,
  };
  const demoProfile = profiles.find((profile) => profile.id === "demo") || {
    id: "demo",
    label: "Offline DemoProvider",
    kind: "demo",
    available: true,
    api_key_set: false,
  };
  const custom = profiles.filter((profile) => !["default", "demo"].includes(profile.id));
  return { defaultProfile, demoProfile, custom };
}

function providerEditingProfile() {
  if (!state.providersEditingId) return null;
  return providerProfilesList().find((profile) => profile.id === state.providersEditingId) || null;
}

function providerFormDefaults() {
  return {
    id: "",
    label: "",
    kind: "openai",
    model: "",
    base_url: "",
    api_key_env: "",
    command: "",
    timeout: 60,
    json_mode: true,
    input_cost_per_million: 0,
    output_cost_per_million: 0,
  };
}

function syncProviderFormState() {
  const kindEl = document.getElementById("provider-kind");
  const kind = kindEl?.value || "openai";
  const baseField = document.querySelector('[data-provider-field="base_url"]');
  const authField = document.querySelector('[data-provider-field="auth"]');
  const commandField = document.querySelector('[data-provider-field="command"]');
  const jsonField = document.querySelector('[data-provider-field="json_mode"]');
  if (baseField) baseField.classList.toggle("hidden", kind === "opencode");
  if (authField) authField.classList.toggle("hidden", kind === "opencode");
  if (commandField) commandField.classList.toggle("hidden", kind !== "opencode");
  if (jsonField) jsonField.classList.toggle("hidden", kind !== "openai");
  const baseUrl = document.getElementById("provider-base-url");
  const baseHint = document.getElementById("provider-base-url-hint");
  if (baseUrl) {
    baseUrl.placeholder = kind === "anthropic"
      ? "https://api.anthropic.com (optional)"
      : "https://.../v1";
  }
  if (baseHint) {
    baseHint.textContent = kind === "anthropic"
      ? "Optional — defaults to https://api.anthropic.com."
      : "Required for OpenAI-compatible endpoints (e.g. https://api.deepseek.com/v1 or http://127.0.0.1:11434/v1).";
  }
  const command = document.getElementById("provider-command");
  if (kind === "opencode" && command && !command.value.trim()) {
    command.value = "opencode run {prompt}";
  }
  const title = document.getElementById("provider-form-title");
  if (title) {
    title.textContent = state.providersEditingId
      ? `Edit profile: ${state.providersEditingId}`
      : "Add custom profile";
  }
  const idInput = document.getElementById("provider-id");
  if (idInput) idInput.disabled = Boolean(state.providersEditingId);
  const apiKeyInput = document.getElementById("provider-api-key");
  const apiKeyHint = document.getElementById("provider-api-key-hint");
  const existing = providerEditingProfile();
  if (apiKeyInput) {
    apiKeyInput.placeholder = existing && existing.api_key_set
      ? "Stored locally (0600) — never shown again"
      : "Optional — stored locally (0600) and never returned";
  }
  if (apiKeyHint) {
    apiKeyHint.textContent = existing && existing.api_key_set
      ? "A key is stored locally (0600) and never shown. Leave blank to keep it; type a new key to replace it."
      : "Write-only: stored locally (0600) and never returned by the API.";
  }
}

function fillProviderForm(profile) {
  const values = { ...providerFormDefaults(), ...(profile || {}) };
  const setValue = (id, value) => {
    const element = document.getElementById(id);
    if (element) element.value = value;
  };
  setValue("provider-id", values.id || "");
  setValue("provider-label", values.label || "");
  setValue(
    "provider-kind",
    ["openai", "anthropic", "opencode"].includes(values.kind) ? values.kind : "openai"
  );
  setValue("provider-model", values.model || "");
  setValue("provider-base-url", values.base_url || "");
  setValue("provider-api-key", "");
  setValue("provider-api-key-env", values.api_key_env || "");
  setValue("provider-command", values.command || "");
  setValue("provider-timeout", values.timeout ?? 60);
  setValue("provider-input-cost", values.input_cost_per_million ?? 0);
  setValue("provider-output-cost", values.output_cost_per_million ?? 0);
  const jsonMode = document.getElementById("provider-json-mode");
  if (jsonMode) jsonMode.checked = values.json_mode !== false;
  const setDefault = document.getElementById("provider-set-default");
  if (setDefault) {
    setDefault.checked = Boolean(profile && profile.id && profile.id === state.providersDefault);
  }
  syncProviderFormState();
}

function providerFormConfig() {
  const value = (id) => (document.getElementById(id)?.value || "").trim();
  const id = value("provider-id");
  const kind = value("provider-kind") || "openai";
  const label = value("provider-label") || id;
  const model = value("provider-model");
  const baseUrl = value("provider-base-url");
  const envName = value("provider-api-key-env");
  const command = value("provider-command");
  const timeoutRaw = value("provider-timeout");
  const timeout = timeoutRaw === "" ? 60 : Number(timeoutRaw);
  if (!Number.isFinite(timeout) || timeout <= 0) {
    throw new Error("Timeout must be a positive number of seconds");
  }
  const parseCost = (fieldId, labelText) => {
    const raw = value(fieldId);
    if (raw === "") return 0;
    const parsed = Number(raw);
    if (!Number.isFinite(parsed) || parsed < 0) {
      throw new Error(`${labelText} must be a non-negative number`);
    }
    return parsed;
  };
  return {
    id,
    label,
    kind,
    model,
    base_url: kind === "opencode" ? null : (baseUrl || null),
    api_key_env: kind === "opencode" ? null : (envName || null),
    command: kind === "opencode" ? (command || null) : null,
    timeout,
    json_mode: kind === "openai" ? Boolean(document.getElementById("provider-json-mode")?.checked) : false,
    input_cost_per_million: parseCost("provider-input-cost", "Input cost"),
    output_cost_per_million: parseCost("provider-output-cost", "Output cost"),
  };
}

function validateProviderProfile(profile, { requireId = true } = {}) {
  if (requireId) {
    if (!profile.id) throw new Error("Profile ID is required");
    if (!/^[a-z0-9_-]+$/.test(profile.id)) {
      throw new Error("Profile ID may only contain lowercase letters, numbers, hyphens and underscores");
    }
    if (!state.providersEditingId && ["default", "demo"].includes(profile.id)) {
      throw new Error("Profile ID 'default' and 'demo' are reserved for built-in profiles");
    }
  }
  if (profile.kind === "openai" && !profile.base_url) {
    throw new Error("Base URL is required for OpenAI-compatible profiles");
  }
  if (profile.kind === "opencode" && !profile.command) {
    throw new Error("Command is required for OpenCode profiles (include the {prompt} placeholder)");
  }
  return profile;
}

function renderProviderTestResult() {
  const box = document.getElementById("provider-test-result");
  if (!box) return;
  const entry = state.providersTestResult;
  if (!entry) {
    box.className = "provider-test-result hidden";
    box.innerHTML = "";
    return;
  }
  box.classList.remove("hidden");
  if (entry.testing) {
    box.className = "provider-test-result pending";
    box.innerHTML = `
      <div class="provider-test-head">
        <span class="pill status-awaiting_approval">testing…</span>
        <span class="muted small">${esc(entry.label || "Provider test")}</span>
      </div>
    `;
    return;
  }
  if (entry.error) {
    box.className = "provider-test-result fail";
    box.innerHTML = `
      <div class="provider-test-head">
        <span class="pill fail">test failed</span>
        <span class="muted small">${esc(entry.label || "Provider test")}</span>
      </div>
      <div class="fail small">${esc(entry.error)}</div>
    `;
    return;
  }
  const result = entry.result || {};
  const ok = Boolean(result.ok);
  const latency = result.latency_ms !== null && result.latency_ms !== undefined
    ? `${Number(result.latency_ms).toFixed(1)} ms`
    : "—";
  const capabilities = result.capabilities ? JSON.stringify(result.capabilities, null, 2) : "";
  const preview = result.response_preview ? String(result.response_preview) : "";
  box.className = `provider-test-result ${ok ? "ok" : "fail"}`;
  box.innerHTML = `
    <div class="provider-test-head">
      <span class="pill ${ok ? "pass" : "fail"}">${ok ? "connection ok" : "connection failed"}</span>
      <span class="muted small">${esc(entry.label || result.profile_id || "Provider test")}</span>
    </div>
    <div class="provider-test-grid">
      <div><span class="lbl">Provider</span><span class="val">${esc(result.provider || "—")}</span></div>
      <div><span class="lbl">Model</span><span class="val">${esc(result.model || "—")}</span></div>
      <div><span class="lbl">Latency</span><span class="val">${esc(latency)}</span></div>
      <div><span class="lbl">Profile</span><span class="val">${esc(result.profile_id || "—")}</span></div>
    </div>
    ${result.error ? `<div class="fail small">${esc(result.error)}</div>` : ""}
    ${capabilities ? `<span class="eyebrow">CAPABILITIES</span><pre class="raw">${esc(capabilities)}</pre>` : ""}
    ${preview ? `<span class="eyebrow">RESPONSE PREVIEW</span><pre class="raw">${esc(preview)}</pre>` : ""}
  `;
}

async function testProviderRequest(body, label, button) {
  if (button) button.disabled = true;
  state.providersTestResult = { testing: true, label };
  renderProviderTestResult();
  const box = document.getElementById("provider-test-result");
  if (box) box.scrollIntoView({ behavior: "smooth", block: "nearest" });
  try {
    const result = await api("/api/providers/test", { method: "POST", body });
    state.providersTestResult = { testing: false, label, result };
    toast(
      result.ok
        ? `Connection ok: ${result.provider || "provider"} · ${result.model || "model"}`
        : `Provider test failed: ${result.error || "unknown error"}`,
      !result.ok
    );
  } catch (error) {
    state.providersTestResult = { testing: false, label, error: error.message };
    toast(error.message, true);
  } finally {
    if (button) button.disabled = false;
    renderProviderTestResult();
  }
}

function renderProviderStatusPills(profile) {
  const pills = [];
  if (profile.id === "default") {
    if (profile.api_key_set) pills.push(`<span class="pill pass">API key set</span>`);
    if (profile.available) pills.push(`<span class="pill pass">ready</span>`);
    else pills.push(`<span class="pill fail">not configured</span>`);
    return pills.join("");
  }
  if (profile.id === "demo") {
    pills.push(`<span class="pill">offline</span>`);
    if (profile.available !== false) pills.push(`<span class="pill pass">ready</span>`);
    return pills.join("");
  }
  if (profile.api_key_set) pills.push(`<span class="pill pass">API key set</span>`);
  if (profile.api_key_env && !profile.api_key_set) {
    pills.push(
      profile.available
        ? `<span class="pill pass">env: ${esc(profile.api_key_env)} set</span>`
        : `<span class="pill fail">env: ${esc(profile.api_key_env)} missing</span>`
    );
  }
  if (profile.available) pills.push(`<span class="pill pass">ready</span>`);
  else if (!(profile.api_key_env && !profile.api_key_set)) {
    pills.push(`<span class="pill fail">not ready</span>`);
  }
  return pills.join("");
}

function renderProviderCard(profile, { builtin = false } = {}) {
  const isDefault = profile.id === state.providersDefault;
  const kind = profile.kind || (profile.id === "default" ? "env" : profile.id === "demo" ? "demo" : "custom");
  const label = profile.id === "default"
    ? "Environment-configured provider"
    : profile.id === "demo"
      ? "Offline DemoProvider"
      : (profile.label || profile.id);
  const description = profile.id === "default"
    ? "Uses provider settings from your local environment (env)."
    : profile.id === "demo"
      ? "Offline fixture planner — no internet sources; for tests/demos"
      : "Custom provider profile stored locally in Scout.";
  const meta = [];
  if (profile.id !== "default" && profile.id !== "demo") {
    meta.push(`id: ${profile.id}`);
  }
  if (profile.model) meta.push(`model: ${profile.model}`);
  if (profile.base_url) meta.push(`base URL: ${profile.base_url}`);
  if (profile.api_key_env && !profile.api_key_set) meta.push(`env: ${profile.api_key_env}`);
  if (profile.id === "default" && profile.label && profile.label !== label) meta.push(profile.label);
  const buttons = [
    `<button class="btn btn-ghost btn-sm" data-provider-default="${esc(profile.id)}" ${isDefault ? "disabled" : ""}>Make default</button>`,
    `<button class="btn btn-ghost btn-sm" data-provider-test="${esc(profile.id)}">Test</button>`,
  ];
  if (!builtin) {
    buttons.push(`<button class="btn btn-ghost btn-sm" data-provider-edit="${esc(profile.id)}">Edit</button>`);
    buttons.push(`<button class="btn btn-danger btn-sm" data-provider-delete="${esc(profile.id)}">Delete</button>`);
  }
  return `
    <article class="provider-card ${isDefault ? "is-default" : ""}">
      <div class="provider-card-head">
        <div>
          <div class="provider-card-title">${esc(label)}</div>
          <div class="provider-card-sub">${esc(profile.id)}${builtin ? "" : ` · kind ${esc(kind)}`}</div>
        </div>
        <div class="provider-pills">
          ${isDefault ? `<span class="pill pill-default">default</span>` : ""}
          <span class="pill provider-kind kind-${esc(kind)}">${esc(kind)}</span>
        </div>
      </div>
      <p class="provider-card-desc">${esc(description)}</p>
      <div class="provider-pills">${renderProviderStatusPills(profile)}</div>
      ${meta.length ? `<div class="provider-meta">${esc(meta.join(" · "))}</div>` : ""}
      <div class="provider-card-actions">${buttons.join("")}</div>
    </article>
  `;
}

function renderProviderActiveSummary(profiles, defaultId) {
  const defaultProfile = profiles.find((profile) => profile.id === defaultId) || {
    id: defaultId,
    label: defaultId,
    available: false,
  };
  const active = state.providersActive || state.config?.provider || {};
  const fallback = isFallbackProvider(active);
  const defaultLabel = defaultProfile.id === "default"
    ? "Environment-configured provider"
    : defaultProfile.id === "demo"
      ? "Offline DemoProvider"
      : (defaultProfile.label || defaultProfile.id);
  return `
    <div class="provider-active-summary">
      <div class="provider-summary-card">
        <span class="eyebrow">DEFAULT PROFILE</span>
        <div class="provider-summary-value">${esc(defaultLabel)} <span class="pill">${esc(defaultId)}</span></div>
        <div class="provider-pills">
          ${defaultProfile.available ? `<span class="pill pass">available</span>` : `<span class="pill">not available</span>`}
        </div>
      </div>
      <div class="provider-summary-card">
        <span class="eyebrow">ACTIVE PROVIDER</span>
        <div class="provider-summary-value">${esc(active.name || "—")} · ${esc(active.model || "—")}</div>
        <div class="provider-pills"><span class="pill">mode ${esc(active.mode || "—")}</span></div>
      </div>
      <div class="provider-summary-card">
        <span class="eyebrow">STATUS</span>
        <div class="provider-pills">
          ${fallback
            ? `<span class="pill status-awaiting_approval">local fallback</span>`
            : `<span class="pill pass">external AI connected</span>`}
        </div>
        <div class="hint">${fallback
          ? "No external AI yet — pick a real preset below or fill the form."
          : "Your model is driving Scout's tools, map, evidence and policy gates."}</div>
      </div>
    </div>
  `;
}

function renderProvidersModal() {
  if (state.modalMode !== "providers") return;
  const modal = document.getElementById("modal");
  if (modal) modal.classList.add("modal-wide");
  document.getElementById("modal-eyebrow").textContent = "BRING YOUR AI · SCOUT IS THE SHOVEL";
  document.getElementById("modal-title").textContent = "Connect your AI";
  const { defaultProfile, demoProfile, custom } = providerBuiltins();
  const profiles = [defaultProfile, demoProfile, ...custom];
  const activeSummary = renderProviderActiveSummary(profiles, state.providersDefault || "default");
  const defaultCard = renderProviderCard(defaultProfile, { builtin: true });
  const demoCard = renderProviderCard(demoProfile, { builtin: true });
  const customCards = custom.map((profile) => renderProviderCard(profile)).join("");
  const customEmpty = custom.length
    ? ""
    : `<div class="empty-note" style="margin:-8px 0 22px">No custom provider profiles yet. Pick a preset below or fill the form to connect your AI.</div>`;
  const presetsHtml = PROVIDER_PRESETS.map((preset) => `
    <button type="button" class="preset-card" data-provider-preset="${esc(preset.key)}">
      <span class="preset-kind">${esc(preset.profile.kind)}</span>
      <span class="preset-name">${esc(preset.name)}</span>
      <span class="preset-desc">${esc(preset.description)}</span>
    </button>
  `).join("");
  const editing = providerEditingProfile();
  const formValues = editing || providerFormDefaults();
  document.getElementById("modal-content").innerHTML = `
    <div class="providers-modal">
      <div class="provider-intro">
        Scout doesn't ship a model. Connect your provider — OpenCode, DeepSeek API, OpenAI-compatible endpoint, or Anthropic. Your key stays local; the agent gets only real registered MCP tools, the research map, evidence and policy gates.
      </div>
      ${state.providersError ? `<div class="provider-notice">Provider management API unavailable (${esc(state.providersError)}). Showing local config fallback; saving changes requires the backend provider routes.</div>` : ""}
      ${activeSummary}
      <div id="provider-test-result" class="provider-test-result hidden"></div>
      <div class="provider-section-head">
        <div>
          <div class="eyebrow">YOUR PROVIDERS</div>
          <h3>Profiles &amp; built-ins</h3>
        </div>
        <div class="muted small">Secrets are write-only and stay on this machine.</div>
      </div>
      <div class="provider-cards-grid">
        ${defaultCard}
        ${demoCard}
        ${customCards}
      </div>
      ${customEmpty}
      <div class="provider-section-head">
        <div>
          <div class="eyebrow">QUICK PRESETS</div>
          <h3>Start from a provider preset</h3>
        </div>
        <div class="muted small">Presets only prefill the form — nothing is saved until you click Save profile.</div>
      </div>
      <div class="preset-grid">${presetsHtml}</div>
      <div class="provider-form-card">
        <div class="provider-form-head">
          <div>
            <div class="eyebrow">CUSTOM PROFILE</div>
            <h3 id="provider-form-title">${editing ? `Edit profile: ${esc(editing.id)}` : "Add custom profile"}</h3>
          </div>
          <span class="pill">write-only keys</span>
        </div>
        <div class="form-grid">
          <div class="field-row">
            <div class="field">
              <label for="provider-id">Profile ID</label>
              <input id="provider-id" placeholder="e.g. deepseek" autocomplete="off" spellcheck="false">
              <span class="hint">Lowercase letters, numbers, - and _ only. Shown as the profile id.</span>
            </div>
            <div class="field">
              <label for="provider-label">Label</label>
              <input id="provider-label" placeholder="e.g. DeepSeek API">
            </div>
          </div>
          <div class="field-row">
            <div class="field">
              <label for="provider-kind">Kind</label>
              <select id="provider-kind">
                <option value="openai">openai · OpenAI-compatible</option>
                <option value="anthropic">anthropic</option>
                <option value="opencode">opencode · CLI command</option>
              </select>
              <span class="hint">Built-in env and demo profiles stay in Scout's built-in list.</span>
            </div>
            <div class="field">
              <label for="provider-model">Model</label>
              <input id="provider-model" placeholder="deepseek-chat">
            </div>
          </div>
          <div class="field" data-provider-field="base_url">
            <label for="provider-base-url">Base URL</label>
            <input id="provider-base-url" placeholder="https://.../v1" spellcheck="false">
            <span class="hint" id="provider-base-url-hint">Required for OpenAI-compatible endpoints (e.g. https://api.deepseek.com/v1 or http://127.0.0.1:11434/v1).</span>
          </div>
          <div class="field-row" data-provider-field="auth">
            <div class="field">
              <label for="provider-api-key">API key (write-only)</label>
              <input id="provider-api-key" type="password" autocomplete="new-password" placeholder="Optional — stored locally (0600) and never returned">
              <span class="hint" id="provider-api-key-hint">Write-only: stored locally (0600) and never returned by the API.</span>
            </div>
            <div class="field">
              <label for="provider-api-key-env">Environment variable for key</label>
              <input id="provider-api-key-env" placeholder="DEEPSEEK_API_KEY" spellcheck="false">
              <span class="hint">Optional env var name (e.g. DEEPSEEK_API_KEY or ANTHROPIC_API_KEY). If both key and env are set, the stored key takes precedence.</span>
            </div>
          </div>
          <div class="field" data-provider-field="command">
            <label for="provider-command">Command (opencode only)</label>
            <input id="provider-command" placeholder="opencode run {prompt}" spellcheck="false">
            <span class="hint">OpenCode CLI command template; include the {prompt} placeholder. For example: opencode run {prompt}</span>
          </div>
          <div class="field-row provider-small-grid">
            <div class="field"><label for="provider-timeout">Timeout (seconds)</label><input id="provider-timeout" type="number" min="1" value="60"></div>
            <div class="field"><label for="provider-input-cost">Input $ / 1M tokens</label><input id="provider-input-cost" type="number" min="0" step="0.0001" placeholder="0"></div>
            <div class="field"><label for="provider-output-cost">Output $ / 1M tokens</label><input id="provider-output-cost" type="number" min="0" step="0.0001" placeholder="0"></div>
          </div>
          <label class="checkbox-line" data-provider-field="json_mode"><input type="checkbox" id="provider-json-mode" checked> JSON mode (request structured JSON from OpenAI-compatible endpoints)</label>
          <label class="checkbox-line"><input type="checkbox" id="provider-set-default"> Use as default AI</label>
          <div class="provider-form-actions">
            <button type="button" class="btn btn-ghost btn-sm" id="provider-test-form-btn">Test connection</button>
            <button type="button" class="btn btn-primary btn-sm" id="provider-save-btn">Save profile</button>
            <button type="button" class="btn btn-ghost btn-sm" id="provider-reset-btn">Reset</button>
          </div>
        </div>
      </div>
    </div>
  `;
  fillProviderForm(formValues);
  renderProviderTestResult();
  document.querySelectorAll("[data-provider-preset]").forEach((button) => {
    button.addEventListener("click", () => {
      const preset = PROVIDER_PRESETS.find((item) => item.key === button.dataset.providerPreset);
      if (!preset) return;
      state.providersEditingId = null;
      state.providersTestResult = null;
      fillProviderForm(preset.profile);
      renderProviderTestResult();
      toast(`Preset loaded: ${preset.name}`);
    });
  });
  document.querySelectorAll("[data-provider-default]").forEach((button) => {
    button.addEventListener("click", () => setDefaultProviderProfile(button.dataset.providerDefault));
  });
  document.querySelectorAll("[data-provider-test]").forEach((button) => {
    button.addEventListener("click", () => {
      const profileId = button.dataset.providerTest;
      testProviderRequest(
        { profile_id: profileId, profile: null, api_key: null },
        `profile ${profileId}`,
        button
      );
    });
  });
  document.querySelectorAll("[data-provider-edit]").forEach((button) => {
    button.addEventListener("click", () => {
      state.providersEditingId = button.dataset.providerEdit;
      state.providersTestResult = null;
      renderProvidersModal();
    });
  });
  document.querySelectorAll("[data-provider-delete]").forEach((button) => {
    button.addEventListener("click", () => deleteProviderProfile(button.dataset.providerDelete));
  });
  const kindSelect = document.getElementById("provider-kind");
  if (kindSelect) kindSelect.addEventListener("change", syncProviderFormState);
  const testFormBtn = document.getElementById("provider-test-form-btn");
  if (testFormBtn) testFormBtn.addEventListener("click", testProviderForm);
  const saveBtn = document.getElementById("provider-save-btn");
  if (saveBtn) saveBtn.addEventListener("click", saveProviderProfile);
  const resetBtn = document.getElementById("provider-reset-btn");
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      state.providersEditingId = null;
      state.providersTestResult = null;
      fillProviderForm(providerFormDefaults());
      renderProviderTestResult();
    });
  }
}

async function openProvidersModal() {
  state.modalMode = "providers";
  state.providersEditingId = null;
  state.providersTestResult = null;
  state.providersError = null;
  openModal(
    "BRING YOUR AI · SCOUT IS THE SHOVEL",
    "Connect your AI",
    `<div class="muted">Loading provider profiles…</div>`
  );
  const modal = document.getElementById("modal");
  if (modal) modal.classList.add("modal-wide");
  await loadProviders();
  if (state.modalMode !== "providers") return;
  renderProvidersModal();
}

async function refreshProvidersAfterChange() {
  await loadConfig();
  if (state.activeCaseId) await refreshCaseData(true);
}

async function setDefaultProviderProfile(profileId) {
  try {
    const next = await api(`/api/providers/${encodeURIComponent(profileId)}/default`, {
      method: "POST",
    });
    applyProvidersPayload(next);
    await refreshProvidersAfterChange();
    renderProvidersModal();
    toast(`Default AI profile: ${profileId}`);
  } catch (error) {
    toast(error.message, true);
  }
}

async function deleteProviderProfile(profileId) {
  if (!window.confirm(`Delete provider profile "${profileId}"?`)) return;
  try {
    const next = await api(`/api/providers/${encodeURIComponent(profileId)}`, {
      method: "DELETE",
    });
    if (state.providersEditingId === profileId) state.providersEditingId = null;
    state.providersTestResult = null;
    applyProvidersPayload(next);
    await refreshProvidersAfterChange();
    renderProvidersModal();
    toast(`Profile deleted: ${profileId}`);
  } catch (error) {
    toast(error.message, true);
  }
}

async function saveProviderProfile() {
  let profile;
  try {
    profile = providerFormConfig();
    validateProviderProfile(profile, { requireId: true });
  } catch (error) {
    toast(error.message, true);
    return;
  }
  const editingId = state.providersEditingId;
  if (editingId) profile.id = editingId;
  const apiKey = (document.getElementById("provider-api-key")?.value || "").trim();
  const setDefault = Boolean(document.getElementById("provider-set-default")?.checked);
  const button = document.getElementById("provider-save-btn");
  if (button) button.disabled = true;
  try {
    const body = { profile, set_default: setDefault };
    if (apiKey) body.api_key = apiKey;
    const next = editingId
      ? await api(`/api/providers/${encodeURIComponent(editingId)}`, { method: "PUT", body })
      : await api("/api/providers", { method: "POST", body });
    applyProvidersPayload(next);
    await refreshProvidersAfterChange();
    state.providersEditingId = null;
    state.providersTestResult = null;
    renderProvidersModal();
    toast(editingId ? `Profile updated: ${editingId}` : `Profile saved: ${profile.id}`);
  } catch (error) {
    toast(error.message, true);
  } finally {
    if (button) button.disabled = false;
  }
}

async function testProviderForm() {
  let profile;
  try {
    profile = providerFormConfig();
    validateProviderProfile(profile, { requireId: true });
  } catch (error) {
    toast(error.message, true);
    return;
  }
  const editingId = state.providersEditingId;
  if (editingId) profile.id = editingId;
  const apiKey = (document.getElementById("provider-api-key")?.value || "").trim();
  const button = document.getElementById("provider-test-form-btn");
  await testProviderRequest(
    { profile_id: null, profile, api_key: apiKey || null },
    `form · ${profile.id}`,
    button
  );
}

async function init() {
  document.getElementById("new-case-btn").addEventListener("click", resetToNewChat);
  document.getElementById("empty-new-case-btn").addEventListener("click", openNewCaseModal);
  const chatNewInput = document.getElementById("chat-new-input");
  const chatNewSend = document.getElementById("chat-new-send-btn");
  if (chatNewInput) {
    chatNewInput.addEventListener("input", () => autoResizeTextarea(chatNewInput));
    chatNewInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        sendNewChat();
      }
    });
  }
  if (chatNewSend) chatNewSend.addEventListener("click", sendNewChat);
  document.querySelectorAll("[data-new-suggestion]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!chatNewInput) return;
      chatNewInput.value = btn.dataset.newSuggestion || "";
      autoResizeTextarea(chatNewInput);
      chatNewInput.focus();
    });
  });
  const chatMessageInput = document.getElementById("chat-message-input");
  const chatMessageSend = document.getElementById("chat-message-send-btn");
  if (chatMessageInput) {
    chatMessageInput.addEventListener("input", () => autoResizeTextarea(chatMessageInput));
    chatMessageInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        sendChatMessage();
      }
    });
  }
  if (chatMessageSend) chatMessageSend.addEventListener("click", sendChatMessage);
  document.getElementById("close-modal-btn").addEventListener("click", closeModal);
  document.getElementById("modal-overlay").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeModal();
  });
  document.getElementById("open-config-btn").addEventListener("click", openConfigModal);
  document.getElementById("open-providers-btn").addEventListener("click", openProvidersModal);
  const bannerProvidersBtn = document.getElementById("open-providers-banner-btn");
  if (bannerProvidersBtn) bannerProvidersBtn.addEventListener("click", openProvidersModal);
  const providerBadge = document.getElementById("provider-badge");
  if (providerBadge) {
    providerBadge.addEventListener("click", openProvidersModal);
    providerBadge.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openProvidersModal();
      }
    });
  }
  document.getElementById("open-mcp-btn").addEventListener("click", openMCPModal);
  document.getElementById("refresh-btn").addEventListener("click", async () => {
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(false);
    toast("Refreshed");
  });
  document.getElementById("export-btn").addEventListener("click", exportCase);
  document.getElementById("start-run-btn").addEventListener("click", startRun);
  document.getElementById("close-replay-btn").addEventListener("click", () => {
    state.replay = null;
    renderReplay();
  });
  document.getElementById("refresh-report-btn").addEventListener("click", () => loadReport(false));
  document.getElementById("generate-report-btn").addEventListener("click", generateReport);
  document.querySelectorAll("[data-download-report]").forEach((btn) => {
    btn.addEventListener("click", () => downloadReport(btn.dataset.downloadReport));
  });
  document.getElementById("run-benchmark-btn").addEventListener("click", runBenchmark);
  document.getElementById("run-live-benchmark-btn").addEventListener("click", runLiveBenchmark);
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  document.querySelectorAll("[data-map-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.mapView = btn.dataset.mapView;
      renderMap();
    });
  });
  document.getElementById("steer-btn").addEventListener("click", steerActiveRun);
  document.getElementById("case-search").addEventListener("input", (event) => {
    state.caseSearch = event.target.value || "";
    renderCaseList();
  });
  document.getElementById("import-file").addEventListener("change", (event) => {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    importCaseBundle(file).finally(() => {
      event.target.value = "";
    });
  });

  await loadConfig();
  await loadMe();
  await loadCases();
  await loadBenchmark();
  if (!state.cases.length) {
    document.getElementById("empty-state").classList.remove("hidden");
    document.getElementById("case-view").classList.add("hidden");
  } else {
    document.getElementById("empty-state").classList.add("hidden");
    document.getElementById("case-view").classList.remove("hidden");
    await selectCase(state.cases[0].id);
  }
}

init().catch((error) => toast(error.message, true));
