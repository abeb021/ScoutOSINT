import { loadReport, resolveApproval } from "./actions.js";
import { api, canWrite, esc, externalAnchor, prefersReducedMotion, readOnlyMessage, requireWrite, resetRenderCache, signatureHash, state, syncRoute, toast } from "./core.js";
import { renderEvidenceDetail } from "./evidence.js";
import { renderMarkdown } from "./markdown.js";
import { composerModelOptions, providerLabelForRun, selectedComposerModel } from "./providers.js";
import { closeSidebarDrawer } from "./resize.js";
import { cancelCaseRefresh, closeModal, hasActiveRun, loadCases, refreshCaseData, renderCaseList, resetArtifactVisibility, schedulePoll, selectCase, updateArtifactVisibility } from "./shell.js";
import { stopLiveUpdates } from "./stream.js";
import { leaveWatchlistsView, updateWatchlistsNavState } from "./watchlists.js";

function payloadOf(event) {
  return event && typeof event.payload === "object" && event.payload ? event.payload : {};
}

function toolErrorText(raw, max = 240) {
  const value = String(raw ?? "").trim();
  if (!value) return "";
  try {
    const parsed = JSON.parse(value);
    if (parsed && typeof parsed === "object" && typeof parsed.error === "string") {
      return shortText(parsed.error, max);
    }
  } catch (_) {
    // plain-text tool error
  }
  return shortText(value, max);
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

function selectedRunModelOptions() {
  const choice = typeof selectedComposerModel === "function" ? selectedComposerModel() : null;
  const payload = {};
  if (choice && choice.profileId) payload.provider_profile = choice.profileId;
  if (choice && choice.model) payload.model = choice.model;
  return payload;
}

function readRunOptions(message) {
  const mode = document.getElementById("run-mode")?.value || "restricted";
  const payload = { mode, playbook: "auto", ...selectedRunModelOptions() };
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
      if (Number(p.repair_attempts || 0) > 0) bits.push(tag(`repaired x${p.repair_attempts}`, "tag-amber"));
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
        meta.length ? `<div class="chat-step-detail">${esc(meta.join(", "))}</div>` : "");
    }
    case "finding_proposed":
    case "finding_confirmed":
    case "finding_rejected": {
      const status = String(p.status || type.replace("finding_", ""));
      const cls = status === "confirmed" ? "tag-green" : (status === "rejected" ? "tag-red" : "tag-amber");
      const confidenceDetail = p.confidence ? `<div class="chat-step-detail">confidence: ${esc(p.confidence)}</div>` : "";
      return wrap("finding", `${tag("finding", cls)}<span class="chat-step-label">${esc(shortText(p.claim || p.finding_id || "finding", 240))}</span>`, confidenceDetail);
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

function chatUserBubble(text) {
  if (!String(text || "").trim()) return "";
  return `
    <div class="chat-msg user">
      <div class="chat-msg-stack">
        <div class="chat-bubble user-bubble">${esc(String(text).trim())}</div>
      </div>
    </div>
  `;
}

function chatSteerBubble(text) {
  const clean = String(text || "").trim();
  if (!clean) return "";
  return `
    <div class="chat-msg user chat-steer-msg">
      <div class="chat-msg-stack">
        <div class="chat-bubble user-bubble"><span class="chat-message-tag">Steer</span>${esc(clean)}</div>
        <div class="chat-msg-meta">Analyst steering note</div>
      </div>
    </div>
  `;
}

function chatQueuedBubble(entry) {
  const text = String(entry && entry.content || "").trim();
  if (!text) return "";
  const id = String(entry.id || "");
  return `
    <div class="chat-msg user chat-queued-msg" data-queued-id="${esc(id)}" data-chat-key="queued:${esc(id)}">
      <div class="chat-msg-stack">
        <div class="chat-bubble user-bubble queued-bubble"><span class="chat-message-tag">Queued</span>${esc(text)}</div>
        <div class="chat-msg-meta">
          <span>sends after current run</span>
          ${id ? `<button type="button" class="queued-remove-btn" data-remove-queued="${esc(id)}">Remove</button>` : ""}
        </div>
      </div>
    </div>
  `;
}

function queuedMessagesFor(caseId) {
  if (!caseId) return [];
  if (!state.queuedMessages || typeof state.queuedMessages !== "object") {
    state.queuedMessages = {};
  }
  const existing = state.queuedMessages[caseId];
  if (Array.isArray(existing)) return existing;
  const created = [];
  state.queuedMessages[caseId] = created;
  return created;
}

const DELIVERY_MODE_STORAGE_KEY = "scout.deliveryMode";

function composerDeliveryMode() {
  return state.messageDeliveryMode === "queue" ? "queue" : "steer";
}

function updateDeliveryMenuSelection() {
  const menu = document.getElementById("delivery-menu");
  if (!menu) return;
  const mode = composerDeliveryMode();
  menu.querySelectorAll("[data-delivery-mode]").forEach((btn) => {
    const active = btn.dataset.deliveryMode === mode;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-checked", active ? "true" : "false");
  });
  const trigger = document.getElementById("composer-delivery-btn");
  if (trigger) {
    const label = mode === "queue" ? "Queue" : "Steer";
    trigger.textContent = label;
    trigger.setAttribute("aria-label", `Delivery mode: ${label}. Change message delivery mode`);
  }
}

let deliveryMenuTrigger = null;

function closeDeliveryMenu(returnFocus = false) {
  const menu = document.getElementById("delivery-menu");
  if (!menu) return;
  const send = document.getElementById("chat-message-send-btn");
  const trigger = document.getElementById("composer-delivery-btn");
  if (menu.classList.contains("hidden")) {
    send?.setAttribute("aria-expanded", "false");
    trigger?.setAttribute("aria-expanded", "false");
    deliveryMenuTrigger = null;
    return;
  }
  menu.classList.add("hidden");
  send?.setAttribute("aria-expanded", "false");
  trigger?.setAttribute("aria-expanded", "false");
  if (returnFocus) {
    const target = deliveryMenuTrigger || trigger || send;
    if (target && typeof target.focus === "function") target.focus({ preventScroll: true });
  }
  deliveryMenuTrigger = null;
}

function openDeliveryMenu(clientX, clientY, trigger = null) {
  const menu = document.getElementById("delivery-menu");
  if (!menu) return;
  const send = document.getElementById("chat-message-send-btn");
  updateDeliveryMenuSelection();
  deliveryMenuTrigger = trigger || send;
  const anchor = trigger || send;
  const usePointer = Number.isFinite(clientX) && Number.isFinite(clientY) && (clientX !== 0 || clientY !== 0);
  menu.classList.remove("hidden");
  const rect = menu.getBoundingClientRect();
  let left = usePointer ? clientX : 0;
  let top = usePointer ? clientY : 0;
  if (!usePointer && anchor) {
    const anchorRect = anchor.getBoundingClientRect();
    left = anchorRect.left;
    top = anchorRect.bottom + 6;
  }
  const viewport = window.visualViewport;
  const viewWidth = viewport && viewport.width ? viewport.width : window.innerWidth;
  const viewHeight = viewport && viewport.height ? viewport.height : window.innerHeight;
  const offsetLeft = viewport && Number.isFinite(viewport.offsetLeft) ? viewport.offsetLeft : 0;
  const offsetTop = viewport && Number.isFinite(viewport.offsetTop) ? viewport.offsetTop : 0;
  const minLeft = offsetLeft + 8;
  const minTop = offsetTop + 8;
  const maxLeft = Math.max(minLeft, offsetLeft + viewWidth - rect.width - 8);
  const maxTop = Math.max(minTop, offsetTop + viewHeight - rect.height - 8);
  left = Math.max(minLeft, Math.min(left, maxLeft));
  top = Math.max(minTop, Math.min(top, maxTop));
  menu.style.left = `${left}px`;
  menu.style.top = `${top}px`;
  send?.setAttribute("aria-expanded", "true");
  const deliveryBtn = document.getElementById("composer-delivery-btn");
  if (deliveryBtn) deliveryBtn.setAttribute("aria-expanded", "true");
  const active = menu.querySelector(".delivery-menu-item.is-active") || menu.querySelector(".delivery-menu-item");
  if (active && typeof active.focus === "function") active.focus({ preventScroll: true });
}

function setDeliveryMode(mode) {
  state.messageDeliveryMode = mode === "queue" ? "queue" : "steer";
  try {
    window.localStorage.setItem(DELIVERY_MODE_STORAGE_KEY, state.messageDeliveryMode);
  } catch (_) {
    // preference remains in memory
  }
  updateDeliveryMenuSelection();
  closeDeliveryMenu(true);
  updateComposerState();
}

function initComposerDeliveryMenu() {
  try {
    const stored = window.localStorage.getItem(DELIVERY_MODE_STORAGE_KEY);
    if (stored === "queue" || stored === "steer") state.messageDeliveryMode = stored;
  } catch (_) {
    state.messageDeliveryMode = "steer";
  }
  const menu = document.getElementById("delivery-menu");
  if (!menu) return;
  const items = () => [...menu.querySelectorAll(".delivery-menu-item")];
  menu.querySelectorAll("[data-delivery-mode]").forEach((btn) => {
    btn.addEventListener("click", () => setDeliveryMode(btn.dataset.deliveryMode));
  });
  menu.addEventListener("keydown", (event) => {
    const list = items();
    const index = list.indexOf(document.activeElement);
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeDeliveryMenu(true);
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      list[(index + 1) % list.length]?.focus({ preventScroll: true });
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      list[(index - 1 + list.length) % list.length]?.focus({ preventScroll: true });
    } else if (event.key === "Home") {
      event.preventDefault();
      list[0]?.focus({ preventScroll: true });
    } else if (event.key === "End") {
      event.preventDefault();
      list[list.length - 1]?.focus({ preventScroll: true });
    } else if (event.key === "Tab") {
      closeDeliveryMenu(false);
    }
  });
  const send = document.getElementById("chat-message-send-btn");
  if (send) {
    send.setAttribute("aria-haspopup", "menu");
    send.setAttribute("aria-controls", "delivery-menu");
    send.setAttribute("aria-expanded", "false");
    send.addEventListener("contextmenu", (event) => {
      if (send.classList.contains("is-stop")) return;
      event.preventDefault();
      const keyboard = event.clientX === 0 && event.clientY === 0;
      openDeliveryMenu(keyboard ? 0 : event.clientX, keyboard ? 0 : event.clientY, send);
    });
  }
  const deliveryBtn = document.getElementById("composer-delivery-btn");
  if (deliveryBtn) {
    deliveryBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      if (!menu.classList.contains("hidden") && deliveryMenuTrigger === deliveryBtn) {
        closeDeliveryMenu(true);
        return;
      }
      openDeliveryMenu(0, 0, deliveryBtn);
    });
    deliveryBtn.addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown" || event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        event.stopPropagation();
        openDeliveryMenu(0, 0, deliveryBtn);
      }
    });
  }
  document.addEventListener("click", (event) => {
    if (menu.classList.contains("hidden") || menu.contains(event.target)) return;
    if (deliveryBtn && deliveryBtn.contains(event.target)) return;
    closeDeliveryMenu(false);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !menu.classList.contains("hidden")) closeDeliveryMenu(true);
  });
  window.addEventListener("resize", () => closeDeliveryMenu(false), { passive: true });
  window.addEventListener("scroll", () => {
    if (!menu.classList.contains("hidden")) closeDeliveryMenu(false);
  }, { capture: true, passive: true });
  updateDeliveryMenuSelection();
}

function queueChatMessage() {
  if (!state.activeCaseId || !requireWrite()) return;
  const input = document.getElementById("chat-message-input");
  const text = (input?.value || "").trim();
  if (!text) {
    if (input) input.focus();
    return;
  }
  const options = readRunOptions();
  const entry = {
    id: `queued_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    content: text,
    options: {
      mode: options.mode,
      playbook: options.playbook,
      ...(options.provider_profile ? { provider_profile: options.provider_profile } : {}),
      ...(options.model ? { model: options.model } : {}),
    },
    at: new Date().toISOString(),
  };
  queuedMessagesFor(state.activeCaseId).push(entry);
  if (input) {
    input.value = "";
    autoResizeTextarea(input);
  }
  renderChat({ force: true, forceScroll: true });
  toast("Message queued");
}

function removeQueuedMessage(id) {
  const caseId = state.activeCaseId;
  if (!caseId || !id) return;
  const list = queuedMessagesFor(caseId);
  const index = list.findIndex((item) => String(item.id) === String(id));
  if (index >= 0) list.splice(index, 1);
  renderChat({ force: true });
}

async function steerActiveRunFromComposer() {
  if (!state.activeCaseId || !requireWrite()) return;
  const activeRun = (state.runs || []).find((run) => (
    run && ["running", "awaiting_approval"].includes(run.status)
  ));
  if (!activeRun) return;
  const input = document.getElementById("chat-message-input");
  const text = (input?.value || "").trim();
  if (!text) {
    if (input) input.focus();
    return;
  }
  const send = document.getElementById("chat-message-send-btn");
  if (send) send.disabled = true;
  try {
    await api(`/api/cases/${state.activeCaseId}/runs/${activeRun.id}/steer`, {
      method: "POST",
      body: { note: text },
    });
    if (input) {
      input.value = "";
      autoResizeTextarea(input);
    }
    toast("Steering note sent");
    await refreshCaseData(true);
    if (hasActiveRun()) schedulePoll();
  } catch (error) {
    toast(error.message, true);
  } finally {
    updateComposerState();
  }
}

async function processQueuedMessages() {
  const caseId = state.activeCaseId;
  if (!caseId || !canWrite() || hasActiveRun()) return;
  if (state._processingQueueCase === caseId) return;
  const list = queuedMessagesFor(caseId);
  if (!list.length) return;
  state._processingQueueCase = caseId;
  const entry = list.shift();
  const localList = state.localMessages[caseId] || (state.localMessages[caseId] = []);
  const localEntry = { content: entry.content, at: new Date().toISOString() };
  localList.push(localEntry);
  let failed = false;
  renderChat({ force: true, forceScroll: true });
  try {
    await api(`/api/cases/${caseId}/runs`, {
      method: "POST",
      body: { ...(entry.options || {}), message: entry.content },
    });
    await refreshCaseData(true);
    await loadCases();
    if (hasActiveRun()) schedulePoll();
  } catch (error) {
    failed = true;
    const idx = localList.indexOf(localEntry);
    if (idx >= 0) localList.splice(idx, 1);
    list.unshift(entry);
    toast(`Queued message failed: ${error.message}`, true);
  } finally {
    if (state._processingQueueCase === caseId) state._processingQueueCase = null;
    if (state.activeCaseId === caseId) renderChat({ force: true });
    if (!failed && state.activeCaseId === caseId && !hasActiveRun() && queuedMessagesFor(caseId).length) {
      void processQueuedMessages();
    }
  }
}

async function handleComposerSend() {
  if (!state.activeCaseId || !canWrite()) return;
  const input = document.getElementById("chat-message-input");
  const text = (input?.value || "").trim();
  if (!hasActiveRun()) {
    await sendChatMessage();
    return;
  }
  if (!text) {
    await stopActiveRun();
    return;
  }
  if (composerDeliveryMode() === "queue") {
    queueChatMessage();
  } else {
    await steerActiveRunFromComposer();
  }
}

function summarizeToolArgs(args) {
  if (!args || typeof args !== "object") return "";
  const entries = Object.entries(args)
    .filter(([, value]) => value !== undefined && value !== null && value !== "")
    .slice(0, 3)
    .map(([key, value]) => {
      const rendered = typeof value === "string" ? value : JSON.stringify(value);
      return `${key}=${shortText(rendered, 70)}`;
    });
  return shortText(entries.join(", "), 170);
}

function activityItemsFromEvents(runEvents) {
  const items = [];
  const toolsById = new Map();
  for (const event of runEvents) {
    const p = payloadOf(event);
    if (event.type === "tool_call_requested") {
      const id = String(p.tool_call_id || "");
      const item = {
        kind: "tool",
        id,
        name: String(p.tool_name || p.tool_id || "tool"),
        args: summarizeToolArgs(p.arguments),
        rationale: shortText(String(p.rationale || ""), 240),
        status: "running",
        duration: null,
        error: "",
      };
      if (id) toolsById.set(id, item);
      items.push(item);
    } else if (event.type === "tool_call_executed") {
      const id = String(p.tool_call_id || "");
      let item = id ? toolsById.get(id) : null;
      if (!item) {
        item = {
          kind: "tool",
          id,
          name: String(p.tool_name || p.tool_id || "tool"),
          args: "",
          rationale: "",
          status: "running",
          duration: null,
          error: "",
        };
        if (id) toolsById.set(id, item);
        items.push(item);
      }
      const status = String(p.status || "ok").toLowerCase();
      item.status = ["ok", "success", "completed", "cached"].includes(status) ? "ok" : "error";
      item.duration = p.duration_ms ?? null;
      if (p.error) item.error = toolErrorText(p.error, 240);
    } else if (event.type === "tool_call_denied") {
      const id = String(p.tool_call_id || "");
      const item = id ? toolsById.get(id) : null;
      if (item) {
        item.status = "denied";
        item.error = shortText(String(p.reason || "denied"), 200);
      } else {
        items.push({
          kind: "tool",
          id,
          name: String(p.tool_name || p.tool_id || "tool"),
          args: "",
          rationale: "",
          status: "denied",
          duration: null,
          error: shortText(String(p.reason || "denied"), 200),
        });
      }
    } else if (event.type === "finding_proposed") {
      items.push({
        kind: "finding",
        text: shortText(String(p.claim || ""), 240),
        rationale: shortText(String(p.rationale || ""), 200),
        status: String(p.status || "proposed"),
      });
    } else if (event.type === "gap_recorded") {
      const question = String(p.question || "");
      const reason = String(p.reason || "");
      if (question.toLowerCase().includes("why was a proposed finding rejected")) {
        items.push({
          kind: "rejected",
          text: shortText(reason || "Finding rejected by verifier", 260),
        });
      } else {
        items.push({
          kind: "gap",
          text: shortText(question, 190),
          detail: shortText(reason, 240),
        });
      }
    }
  }
  return items;
}

function renderActivityItem(item) {
  if (item.kind === "tool") {
    const labels = { running: "…", ok: "done", error: "error", denied: "denied" };
    const label = labels[item.status] || item.status;
    const duration = item.duration !== null && item.duration !== undefined
      ? `<span class="activity-duration">${Math.round(Number(item.duration))} ms</span>`
      : "";
    return `
      <div class="activity-item activity-tool status-${esc(item.status)}">
        <div class="activity-line">
          <span class="activity-dot" aria-hidden="true"></span>
          <span class="activity-name">${esc(item.name)}</span>
          ${item.args ? `<span class="activity-args">${esc(item.args)}</span>` : ""}
          <span class="activity-result">${esc(label)}</span>
          ${duration}
        </div>
        ${item.rationale ? `<div class="activity-thought">${esc(item.rationale)}</div>` : ""}
        ${item.error ? `<div class="activity-error">${esc(item.error)}</div>` : ""}
      </div>
    `;
  }
  if (item.kind === "finding") {
    return `
      <div class="activity-item activity-finding">
        <div class="activity-line">
          <span class="activity-dot" aria-hidden="true"></span>
          <span class="activity-kind">Finding</span>
          <span class="activity-text">${esc(item.text)}</span>
        </div>
        ${item.rationale ? `<div class="activity-thought">${esc(item.rationale)}</div>` : ""}
      </div>
    `;
  }
  if (item.kind === "rejected") {
    return `
      <div class="activity-item activity-rejected">
        <div class="activity-line">
          <span class="activity-dot" aria-hidden="true"></span>
          <span class="activity-kind">Rejected</span>
          <span class="activity-text">${esc(item.text)}</span>
        </div>
      </div>
    `;
  }
  return `
    <div class="activity-item activity-gap">
      <div class="activity-line">
        <span class="activity-dot" aria-hidden="true"></span>
        <span class="activity-kind">Gap</span>
        <span class="activity-text">${esc(item.text)}</span>
      </div>
      ${item.detail ? `<div class="activity-thought">${esc(item.detail)}</div>` : ""}
    </div>
  `;
}

function renderRunActivity(run, runEvents, status) {
  const completed = [...runEvents].some((event) => event.type === "run_completed");
  const running = ["running", "awaiting_approval"].includes(status) && !completed;
  const items = activityItemsFromEvents(runEvents);
  if (!running) {
    for (const item of items) {
      if (item.kind === "tool" && item.status === "running") {
        item.status = "error";
        item.error = item.error || "Interrupted";
      }
    }
  }
  if (!items.length && !running) return "";
  const toolCount = items.filter((item) => item.kind === "tool").length;
  const key = String(run.id || "run");
  const openKeys = state._chatOpenActivity || (state._chatOpenActivity = new Set());
  const isOpen = running || openKeys.has(key);
  const spinner = running ? `<span class="activity-spinner" aria-hidden="true"></span>` : "";
  const label = running ? "Working" : (toolCount ? `Used ${toolCount} tool${toolCount === 1 ? "" : "s"}` : "Activity");
  const body = items.length
    ? items.map(renderActivityItem).join("")
    : `<div class="activity-wait">Thinking…</div>`;
  return `
    <div class="chat-activity-wrap" data-chat-key="activity:${esc(key)}">
      <details class="chat-activity" data-activity-key="${esc(key)}" ${isOpen ? "open" : ""}>
        <summary>
          ${spinner}
          <span class="activity-summary-label">${esc(label)}</span>
          <svg class="icon activity-chevron" aria-hidden="true" focusable="false"><use href="#i-arrow-right"></use></svg>
        </summary>
        <div class="chat-activity-body">${body}</div>
      </details>
    </div>
  `;
}

function chatAssistantRun(run, runEvents) {
  const completed = [...runEvents].reverse().find((event) => event.type === "run_completed");
  const cp = completed ? payloadOf(completed) : {};
  const summary = cp.summary || run.summary || "";
  let status = run.status || "unknown";
  if (status === "unknown" && completed) status = "completed";
  let body = "";
  if (summary) {
    body = `<div class="chat-summary-text md">${renderMarkdown(summary)}</div>`;
  } else if (status === "failed") {
    body = `<div class="muted">Failed</div>`;
  } else if (status === "cancelled") {
    body = `<div class="muted">Stopped</div>`;
  } else if (status === "paused") {
    body = `<div class="muted">Paused</div>`;
  }
  if (!body) return "";
  const providerSource = typeof providerLabelForRun === "function" ? providerLabelForRun(run) : "";
  return `
    <div class="chat-msg assistant" data-chat-key="assistant:${esc(run.id || "run")}">
      <div class="chat-msg-stack">
        <div class="chat-bubble assistant-bubble">${body}</div>
        ${providerSource ? `<div class="chat-msg-meta" title="LLM provider and model used for this response">${esc(providerSource)}</div>` : ""}
      </div>
    </div>
  `;
}

function chatChildKey(node) {
  if (node.dataset && node.dataset.chatKey) return node.dataset.chatKey;
  const queued = node.querySelector("[data-queued-id]");
  if (queued) return `queued:${queued.dataset.queuedId}`;
  const approval = node.querySelector("[data-chat-approve]");
  if (approval) return `approval:${approval.dataset.chatApprove}`;
  const activity = node.querySelector(".chat-activity");
  if (activity && activity.dataset.activityKey) return `activity:${activity.dataset.activityKey}`;
  const role = node.classList.contains("user") ? "user" : (node.classList.contains("assistant") ? "assistant" : "node");
  return `${role}:${(node.textContent || "").trim()}`;
}

function markNewChatChildren(thread, caseId) {
  const sameCase = state._chatSeenCaseId === caseId && state._chatSeenKeys instanceof Set;
  const seen = sameCase ? state._chatSeenKeys : new Set();
  const nextSeen = new Set();
  const counts = new Map();
  const reduce = typeof prefersReducedMotion === "function" && prefersReducedMotion();
  let newIndex = 0;
  Array.from(thread.children).forEach((child) => {
    const base = chatChildKey(child);
    const count = (counts.get(base) || 0) + 1;
    counts.set(base, count);
    const key = `${base}#${count}`;
    nextSeen.add(key);
    if (!seen.has(key) && !reduce) {
      child.classList.add("scout-enter");
      child.style.setProperty("--scout-enter-index", String(Math.min(newIndex, 5)));
      newIndex += 1;
    }
  });
  state._chatSeenCaseId = caseId;
  state._chatSeenKeys = nextSeen;
}

function renderChat(options = {}) {
  if (!state.activeCaseId) return;
  const thread = document.getElementById("chat-thread");
  if (!thread) return;
  const events = (Array.isArray(state.chatEvents) ? state.chatEvents.slice() : [])
    .sort((a, b) => Number(a.seq ?? 0) - Number(b.seq ?? 0));
  const localMessages = state.localMessages[state.activeCaseId] || [];
  const queuedMessages = queuedMessagesFor(state.activeCaseId);
  const pendingApprovals = (state.approvals || []).filter((item) => item.status === "pending");
  const runsKey = (state.runs || []).map((run) => [
    run.id,
    run.status,
    run.mode || "",
    run.playbook || "",
    run.branch_id || "",
    run.parent_run_id || "",
    run.ended_at || "",
    run.error || "",
    run.summary || "",
    run.provider_profile || "",
    run.provider_name || "",
    run.model_name || "",
    typeof providerLabelForRun === "function" ? providerLabelForRun(run) : "",
  ]);
  const signature = JSON.stringify({
    caseId: state.activeCaseId,
    question: state.activeCase?.question || "",
    events: events.map((event) => [
      event.seq,
      event.type,
      event.run_id,
      event.payload ? signatureHash(JSON.stringify(event.payload)) : "",
    ]),
    runs: runsKey,
    approvals: pendingApprovals.map((item) => [
      item.id,
      item.status || "",
      item.tool_id || "",
      item.tool_name || "",
    ]),
    local: localMessages.map((item) => item.content),
    queued: queuedMessages.map((item) => [item.id, item.content]),
  });
  if (signature === state.chatSignature && !options.force) return;

  const wasNearBottom = !state.chatSignature
    || (thread.scrollHeight - thread.scrollTop - thread.clientHeight < 90)
    || Boolean(options.forceScroll);
  state.chatSignature = signature;

  const parts = [];
  const question = String(state.activeCase?.question || "").trim();
  let skippedQuestionEvent = false;
  if (question) parts.push(chatUserBubble(question));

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
      if (event.type === "run_steered") {
        const note = String(payloadOf(event).note ?? "").trim();
        if (note) parts.push(chatSteerBubble(note));
        continue;
      }
      if (event.type !== "user_message") continue;
      const p = payloadOf(event);
      const content = String(p.content ?? p.message ?? p.text ?? "").trim();
      if (!content) continue;
      if (!skippedQuestionEvent && runId === orderedRunIds[0] && question && content === question) {
        skippedQuestionEvent = true;
        continue;
      }
      parts.push(chatUserBubble(content));
    }
    if ((state.runs || []).some((item) => item.id === runId)) {
      const completedEvent = [...runEvents].reverse().find((event) => event.type === "run_completed");
      const runStatus = run.status || (completedEvent ? "completed" : "unknown");
      parts.push(renderRunActivity(run, runEvents, runStatus));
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
      parts.push(chatUserBubble(content));
    }
  }

  for (const item of queuedMessages) {
    parts.push(chatQueuedBubble(item));
  }

  for (const item of pendingApprovals) {
    const toolName = item.tool_name || item.tool_id || "tool";
    const decisionControls = canWrite()
      ? `<div class="chat-approval-note">
            <label class="sr-only" for="chat-approval-note-${esc(item.id)}">Decision note for ${esc(toolName)}</label>
            <input id="chat-approval-note-${esc(item.id)}" type="text" placeholder="Optional decision note…" autocomplete="off">
          </div>
          <div class="chat-approval-actions">
            <button class="btn btn-green btn-sm" type="button" data-chat-approve="${esc(item.id)}">Approve</button>
            <button class="btn btn-danger btn-sm" type="button" data-chat-deny="${esc(item.id)}">Deny</button>
          </div>`
      : `<div class="chat-approval-note muted small">Read-only role: approval decisions require an Analyst role.</div>`;
    parts.push(`
      <div class="chat-approval-wrap" data-chat-key="approval:${esc(item.id)}">
        <div class="chat-approval">
          <div class="chat-approval-head">
            <span class="chat-approval-title">Approve ${esc(toolName)}?</span>
          </div>
          ${decisionControls}
        </div>
      </div>
    `);
  }

  const previousNodes = state._chatRenderedNodes instanceof Map ? state._chatRenderedNodes : new Map();
  const nextNodes = new Map();
  const template = document.createElement("template");
  const occurrences = new Map();
  const orderedNodes = [];
  const createdNodes = [];
  for (const html of parts) {
    if (!html) continue;
    const occurrence = occurrences.get(html) || 0;
    occurrences.set(html, occurrence + 1);
    const key = `${occurrence}\u0000${html}`;
    let node = previousNodes.get(key);
    if (!node || !node.isConnected) {
      template.innerHTML = html;
      node = template.content.firstElementChild;
      if (!node) continue;
      createdNodes.push(node);
    }
    nextNodes.set(key, node);
    orderedNodes.push(node);
  }
  let cursor = thread.firstElementChild;
  for (const node of orderedNodes) {
    if (node === cursor) {
      cursor = cursor.nextElementSibling;
      continue;
    }
    thread.insertBefore(node, cursor);
  }
  while (cursor) {
    const next = cursor.nextElementSibling;
    cursor.remove();
    cursor = next;
  }
  state._chatRenderedNodes = nextNodes;
  for (const node of createdNodes) bindChatEvents(node);
  markNewChatChildren(thread, state.activeCaseId);
  if (wasNearBottom) thread.scrollTop = thread.scrollHeight;
  updateChatJumpLatest();
  const activeNow = typeof hasActiveRun === "function" && hasActiveRun();
  if (activeNow && state._announcedBusy !== true) {
    state._announcedBusy = true;
    const announcer = document.getElementById("chat-announcer");
    if (announcer) announcer.textContent = "Scout is working on this session.";
  } else if (!activeNow && state._announcedBusy === true) {
    state._announcedBusy = false;
    const announcer = document.getElementById("chat-announcer");
    if (announcer) announcer.textContent = "Scout finished working.";
  }
  updateArtifactVisibility();
}

function updateChatJumpLatest() {
  const thread = document.getElementById("chat-thread");
  const button = document.getElementById("chat-jump-latest");
  if (!thread || !button) return;
  const caseView = document.getElementById("case-view");
  const visible = Boolean(state.activeCaseId) && !(caseView && caseView.classList.contains("hidden"));
  const distance = thread.scrollHeight - thread.scrollTop - thread.clientHeight;
  button.classList.toggle("hidden", !visible || distance <= 140);
}

function initChatJumpLatest() {
  const thread = document.getElementById("chat-thread");
  const button = document.getElementById("chat-jump-latest");
  if (!thread || !button) return;
  let jumpFrame = 0;
  const scheduleJumpUpdate = () => {
    if (jumpFrame) return;
    jumpFrame = requestAnimationFrame(() => {
      jumpFrame = 0;
      updateChatJumpLatest();
    });
  };
  thread.addEventListener("scroll", scheduleJumpUpdate, { passive: true });
  window.addEventListener("resize", scheduleJumpUpdate, { passive: true });
  button.addEventListener("click", () => {
    const reduce = typeof prefersReducedMotion === "function" && prefersReducedMotion();
    thread.scrollTo({ top: thread.scrollHeight, behavior: reduce ? "auto" : "smooth" });
    updateChatJumpLatest();
  });
  updateChatJumpLatest();
}

function bindChatEvents(thread) {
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
  thread.querySelectorAll("[data-remove-queued]").forEach((btn) => {
    btn.addEventListener("click", () => removeQueuedMessage(btn.dataset.removeQueued));
  });
  thread.querySelectorAll(".chat-activity").forEach((details) => {
    const key = details.dataset.activityKey;
    if (!key) return;
    details.addEventListener("toggle", () => {
      const openKeys = state._chatOpenActivity || (state._chatOpenActivity = new Set());
      if (details.open) openKeys.add(key);
      else openKeys.delete(key);
    });
  });
}

function updateComposerState() {
  const writable = canWrite();
  const readOnlyReason = readOnlyMessage();
  const active = hasActiveRun();
  const input = document.getElementById("chat-message-input");
  const send = document.getElementById("chat-message-send-btn");
  const start = document.getElementById("start-run-btn");
  const modelSelect = document.getElementById("run-model-select");
  const deliveryBtn = document.getElementById("composer-delivery-btn");
  const deliveryMode = composerDeliveryMode();
  const hasText = Boolean((input?.value || "").trim());
  const stopping = Boolean(state._stopping);
  const showStop = active && !hasText && writable;
  if (input) {
    input.disabled = !writable;
    input.placeholder = !writable
      ? "Read-only role"
      : active
        ? (deliveryMode === "steer" ? "Steer the active agent…" : "Queue after current run…")
        : "Message";
    input.title = !writable ? readOnlyReason : "";
  }
  if (send) {
    send.disabled = stopping || !writable;
    send.classList.toggle("is-idle", !active && !hasText);
    send.classList.toggle("is-stop", showStop);
    send.title = !writable
      ? readOnlyReason
      : stopping
        ? "Stopping…"
        : showStop
          ? "Stop agent"
          : active
            ? (deliveryMode === "steer"
              ? "Steer agent. Right-click to choose Queue."
              : "Queue message. Right-click to choose Steer.")
            : (hasText ? "Send message" : "Type a message to send");
    send.setAttribute("aria-label", !writable
      ? readOnlyReason
      : stopping
        ? "Stopping agent"
        : showStop
          ? "Stop agent"
          : active
            ? (deliveryMode === "steer" ? "Steer agent" : "Queue message")
            : "Send");
    const use = send.querySelector("use");
    if (use) use.setAttribute("href", showStop ? "#i-stop" : "#i-arrow-up");
  }
  if (deliveryBtn) {
    deliveryBtn.classList.toggle("hidden", !(writable && active && hasText && !stopping));
    updateDeliveryMenuSelection();
  }
  if (modelSelect) {
    const hasOptions = typeof composerModelOptions === "function" ? composerModelOptions().length > 0 : true;
    modelSelect.disabled = !writable || active || !hasOptions;
    if (!writable) {
      modelSelect.title = readOnlyReason;
    } else if (active) {
      modelSelect.title = "Model is fixed while the agent is running";
    } else if (!hasOptions) {
      modelSelect.title = "No provider models available";
    } else {
      const chosen = typeof selectedComposerModel === "function" ? selectedComposerModel() : null;
      modelSelect.title = chosen
        ? `LLM provider: ${chosen.label}${chosen.profileId ? ` (${chosen.profileId})` : ""}`
        : "LLM provider and model";
    }
  }
  const newInput = document.getElementById("chat-new-input");
  const newSend = document.getElementById("chat-new-send-btn");
  const newMode = document.getElementById("new-run-mode");
  const newModel = document.getElementById("new-run-model-select");
  if (newInput) {
    newInput.disabled = !writable;
    newInput.placeholder = writable ? "Ask a question" : "Read-only role";
    newInput.title = writable ? "Drag the bottom-right corner to resize" : readOnlyReason;
  }
  if (newSend) {
    newSend.disabled = !writable;
    newSend.title = writable ? "Send message" : readOnlyReason;
  }
  if (newMode) newMode.disabled = !writable;
  if (newModel) {
    newModel.disabled = !writable || (typeof composerModelOptions === "function" && composerModelOptions().length === 0);
    if (!writable) newModel.title = readOnlyReason;
  }
  if (start) start.disabled = !writable || active;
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

function resetToNewChat(options = {}) {
  if (state.watchlistsOpen && typeof leaveWatchlistsView === "function") {
    leaveWatchlistsView({ skipRouteSync: true });
  }
  if (typeof updateWatchlistsNavState === "function") updateWatchlistsNavState(false);
  if (typeof cancelCaseRefresh === "function") cancelCaseRefresh();
  if (typeof stopLiveUpdates === "function") stopLiveUpdates();
  else if (state.pollTimer) {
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
  state.diagram = null;
  state.dossierLoading = false;
  state.dossierError = "";
  state.identityError = "";
  state.diagramError = "";
  state.identityCandidates = [];
  state.selectedEvidenceId = null;
  state.selectedEvidenceDetail = null;
  state.selectedRunId = null;
  state.replay = null;
  state._dossierRequestSeq = (Number(state._dossierRequestSeq) || 0) + 1;
  state._replayRequestSeq = (Number(state._replayRequestSeq) || 0) + 1;
  state._replayLoadingRunId = null;
  state._replayObservedSignature = "";
  state.evidenceCompareIds = [];
  state.evidenceCompareData = {};
  state.evidenceCompareOpen = false;
  state.evidenceCompareLoading = false;
  state.evidenceCompareError = "";
  state.reviewSelectedApprovals = [];
  state.reviewSelectedFindings = [];
  state.reviewSelectionCaseId = null;
  state.branchDiff = null;
  state.chatEvents = [];
  state.chatSignature = "";
  state._chatSeenKeys = null;
  state._chatSeenCaseId = null;
  state._chatRenderedNodes = null;
  state._chatOpenActivity = new Set();
  resetRenderCache();
  state.activeTab = "dossier";
  state.forcedArtifactsTab = null;
  state.mapTimelineFilters = { query: "", type: "all", from: "", to: "" };
  resetArtifactVisibility();
  updateArtifactVisibility();
  closeModal();
  const bulkResultBox = document.getElementById("bulk-review-result");
  if (bulkResultBox) {
    bulkResultBox.classList.add("hidden");
    bulkResultBox.innerHTML = "";
  }
  const statusPill = document.getElementById("active-run-status");
  if (statusPill) statusPill.className = "run-status-pill hidden";
  if (typeof renderEvidenceDetail === "function") renderEvidenceDetail();
  renderCaseList();
  const empty = document.getElementById("empty-state");
  const caseView = document.getElementById("case-view");
  if (empty) empty.classList.remove("hidden");
  if (caseView) caseView.classList.add("hidden");
  const topbar = document.getElementById("topbar-case-label");
  if (topbar) {
    topbar.textContent = "New chat";
    topbar.title = "New chat";
  }
  const messageInput = document.getElementById("chat-message-input");
  if (messageInput) messageInput.value = "";
  state._stopping = false;
  state._announcedBusy = false;
  const announcer = document.getElementById("chat-announcer");
  if (announcer) announcer.textContent = "";
  const jumpBtn = document.getElementById("chat-jump-latest");
  if (jumpBtn) jumpBtn.classList.add("hidden");
  updateComposerState();
  if (!options.skipRouteSync) syncRoute();
  if (typeof closeSidebarDrawer === "function") closeSidebarDrawer(false);
  const newInput = document.getElementById("chat-new-input");
  if (newInput && options.focusNew !== false) {
    const focusNewInput = () => {
      if (document.getElementById("chat-new-input") !== newInput) return;
      const workspace = document.querySelector(".workspace");
      if (workspace && workspace.hasAttribute("inert")) return;
      if (typeof newInput.focus === "function") newInput.focus({ preventScroll: true });
    };
    if (typeof window !== "undefined" && typeof requestAnimationFrame === "function") {
      requestAnimationFrame(focusNewInput);
    } else {
      focusNewInput();
    }
  }
}

async function sendNewChat() {
  if (!requireWrite()) return;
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
    const mode = document.getElementById("new-run-mode")?.value || "restricted";
    const payload = {
      title: deriveTitleFromMessage(text),
      question: text,
      selector: deriveSelectorFromMessage(text) || text.slice(0, 200),
      scope: "Public web and configured MCP sources; local session",
      authorization: "User-provided session request; analyst authorized local investigation",
    };
    const created = await api("/api/cases", { method: "POST", body: payload });
    await api(`/api/cases/${created.id}/runs`, {
      method: "POST",
      body: { mode, playbook: "auto", ...selectedRunModelOptions(), message: text },
    });
    if (input) {
      input.value = "";
      autoResizeTextarea(input);
    }
    document.getElementById("run-mode").value = mode;
    await loadCases();
    await selectCase(created.id);
    if (hasActiveRun()) schedulePoll();
  } catch (error) {
    toast(error.message, true);
  } finally {
    if (button) button.disabled = false;
  }
}

async function stopActiveRun() {
  if (!state.activeCaseId || !requireWrite()) return;
  const activeRun = (state.runs || []).find((run) => (
    run && ["running", "awaiting_approval"].includes(run.status)
  ));
  if (!activeRun) return;
  const button = document.getElementById("chat-message-send-btn");
  state._stopping = true;
  if (button) button.title = "Stopping…";
  updateComposerState();
  try {
    await api(`/api/cases/${state.activeCaseId}/runs/${activeRun.id}/cancel`, {
      method: "POST",
    });
    toast("Agent stopped");
    if (typeof stopLiveUpdates === "function") stopLiveUpdates();
    else if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    await refreshCaseData(false);
    await loadCases();
    if (state.activeTab === "report") await loadReport(true);
    if (hasActiveRun()) schedulePoll();
  } catch (error) {
    toast(error.message, true);
  } finally {
    state._stopping = false;
    updateComposerState();
  }
}

async function sendChatMessage() {
  if (!state.activeCaseId || !requireWrite()) return;
  if (hasActiveRun()) {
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
    await api(`/api/cases/${caseId}/runs`, {
      method: "POST",
      body: readRunOptions(text),
    });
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

export { payloadOf, toolErrorText, shortText, deriveTitleFromMessage, deriveSelectorFromMessage, runBudgetDefaults, selectedRunModelOptions, readRunOptions, chatStepHtml, runStatsFromEvents, chatUserBubble, chatSteerBubble, chatQueuedBubble, queuedMessagesFor, DELIVERY_MODE_STORAGE_KEY, composerDeliveryMode, updateDeliveryMenuSelection, deliveryMenuTrigger, closeDeliveryMenu, openDeliveryMenu, setDeliveryMode, initComposerDeliveryMenu, queueChatMessage, removeQueuedMessage, steerActiveRunFromComposer, processQueuedMessages, handleComposerSend, summarizeToolArgs, activityItemsFromEvents, renderActivityItem, renderRunActivity, chatAssistantRun, chatChildKey, markNewChatChildren, renderChat, updateChatJumpLatest, initChatJumpLatest, bindChatEvents, updateComposerState, autoResizeTextarea, resetToNewChat, sendNewChat, stopActiveRun, sendChatMessage };
