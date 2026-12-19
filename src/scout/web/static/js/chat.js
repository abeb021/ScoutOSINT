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
      "Map public profiles and linked accounts for @username.",
      "Check domain example.com for DNS, WHOIS and infrastructure.",
      "Assess whether an email sender is legitimate: sender@example.com",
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
  updateArtifactVisibility();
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
  // Textareas resize natively with the vertical drag handle. Never overwrite a
  // user-chosen height with a forced inline `height` on input.
  if (!textarea.dataset.resizeHintShown) {
    textarea.title = "Drag the bottom-right corner to resize";
    textarea.dataset.resizeHintShown = "1";
  }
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
  state.identityCandidates = [];
  state.chatEvents = [];
  state.chatSignature = "";
  state.activeTab = "dossier";
  resetArtifactVisibility();
  updateArtifactVisibility();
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
