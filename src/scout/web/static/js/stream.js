import { loadReport } from "./actions.js";
import { TOKEN, mergeEventLists, resetRenderCache, state } from "./core.js";
import { renderDossier } from "./dossier.js";
import { hasActiveRun, loadCases, markCaseDataDirtyFromEvent, refreshCaseData, startPollTimer, stopPollTimer } from "./shell.js";
import { refreshSelectedReplayIfNeeded } from "./runs.js";

// Live updates: authenticated fetch SSE stream with automatic reconnect and
// graceful fallback to the existing polling loop when streaming is unavailable.

function latestCaseEventSeq() {
  let latest = 0;
  const events = Array.isArray(state.chatEvents) ? state.chatEvents : [];
  events.forEach((event) => {
    const seq = Number(event && event.seq);
    if (Number.isFinite(seq) && seq > latest) latest = seq;
  });
  return latest;
}

function stopStreamRetryWait() {
  if (state.streamReconnectTimer) clearTimeout(state.streamReconnectTimer);
  state.streamReconnectTimer = null;
  if (typeof state.streamReconnectResolve === "function") {
    const resolve = state.streamReconnectResolve;
    state.streamReconnectResolve = null;
    resolve();
  }
}

function waitStreamRetry(generation, delayMs) {
  return new Promise((resolve) => {
    if (generation !== state.streamGeneration) {
      resolve();
      return;
    }
    state.streamReconnectResolve = resolve;
    state.streamReconnectTimer = setTimeout(() => {
      state.streamReconnectTimer = null;
      state.streamReconnectResolve = null;
      resolve();
    }, delayMs);
  });
}

function stopEventStream() {
  state.streamGeneration += 1;
  if (state.streamAbort) {
    try {
      state.streamAbort.abort();
    } catch (_) {
      // abort is best-effort
    }
    state.streamAbort = null;
  }
  state.streamActive = false;
  state.streamConnecting = false;
  if (state.streamRefreshTimer) clearTimeout(state.streamRefreshTimer);
  state.streamRefreshTimer = null;
  stopStreamRetryWait();
}

function stopLiveUpdates() {
  stopEventStream();
  state.streamCaseId = null;
  state.streamAfterSeq = 0;
  if (typeof stopPollTimer === "function") stopPollTimer();
  else if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
    state.pollFallbackActive = false;
  }
}

function ensureLiveStream() {
  const caseId = state.activeCaseId;
  if (!caseId) {
    stopLiveUpdates();
    return;
  }
  if (state.streamUnsupported) {
    if (typeof startPollTimer === "function") startPollTimer();
    return;
  }
  if (state.streamCaseId !== caseId) {
    state.streamCaseId = caseId;
    state.streamAfterSeq = state._eventsSyncCaseId === caseId ? (Number(state._eventsAfterSeq) || 0) : 0;
    state.streamUnsupported = false;
  }
  if (state.streamActive || state.streamConnecting) return;
  const generation = state.streamGeneration;
  runEventStreamLoop(caseId, generation);
}

function startStreamPollingFallback() {
  if (typeof startPollTimer === "function") startPollTimer();
}

function activeStreamRunId() {
  const activeRuns = (Array.isArray(state.runs) ? state.runs : []).filter((run) => (
    run && ["running", "awaiting_approval"].includes(run.status) && run.id
  ));
  return activeRuns.length === 1 ? String(activeRuns[0].id) : "";
}

async function runEventStreamLoop(caseId, generation) {
  state.streamConnecting = true;
  while (generation === state.streamGeneration && state.activeCaseId === caseId && !state.streamUnsupported) {
    if (typeof hasActiveRun === "function" && !hasActiveRun()) break;
    state.streamConnecting = true;
    const controller = new AbortController();
    state.streamAbort = controller;
    const serverCursor = state._eventsSyncCaseId === caseId ? (Number(state._eventsAfterSeq) || 0) : 0;
    const afterSeq = Math.max(Number(state.streamAfterSeq) || 0, serverCursor);
    state.streamAfterSeq = afterSeq;
    const streamRunId = activeStreamRunId();
    const streamUrl = `/api/cases/${encodeURIComponent(caseId)}/events/stream?after_seq=${encodeURIComponent(String(afterSeq))}&timeout_seconds=25${streamRunId ? `&run_id=${encodeURIComponent(streamRunId)}` : ""}`;
    let response = null;
    try {
      response = await fetch(streamUrl, {
        method: "GET",
        headers: {
          "X-Scout-Token": TOKEN,
          "Accept": "text/event-stream",
        },
        cache: "no-store",
        signal: controller.signal,
      });
    } catch (error) {
      if (generation !== state.streamGeneration || state.activeCaseId !== caseId) break;
      state.streamActive = false;
      state.streamAbort = null;
      startStreamPollingFallback();
      if (typeof hasActiveRun === "function" && !hasActiveRun()) break;
      await waitStreamRetry(generation, 3000);
      continue;
    }
    if (generation !== state.streamGeneration || state.activeCaseId !== caseId) break;
    if (response.status === 404 || response.status === 405 || response.status === 501) {
      state.streamUnsupported = true;
      state.streamActive = false;
      state.streamAbort = null;
      startStreamPollingFallback();
      break;
    }
    if (!response.ok) {
      state.streamActive = false;
      state.streamAbort = null;
      if (response.status >= 400 && response.status < 500) {
        state.streamUnsupported = true;
        startStreamPollingFallback();
        break;
      }
      startStreamPollingFallback();
      if (typeof hasActiveRun === "function" && !hasActiveRun()) break;
      await waitStreamRetry(generation, 3000);
      continue;
    }
    if (!response.body || typeof response.body.getReader !== "function") {
      state.streamUnsupported = true;
      state.streamActive = false;
      state.streamAbort = null;
      startStreamPollingFallback();
      break;
    }
    state.streamConnecting = false;
    state.streamActive = true;
    if (typeof stopPollTimer === "function") stopPollTimer();
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let sawTerminal = false;
    const consumeFrames = () => {
      let separator = buffer.match(/\r?\n\r?\n/);
      while (separator) {
        const index = buffer.search(/\r?\n\r?\n/);
        if (index < 0) break;
        const frame = buffer.slice(0, index);
        buffer = buffer.slice(index + separator[0].length);
        if (handleSseFrame(frame, caseId, generation)) sawTerminal = true;
        if (generation !== state.streamGeneration || state.activeCaseId !== caseId) break;
        separator = buffer.match(/\r?\n\r?\n/);
      }
    };
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        consumeFrames();
        if (generation !== state.streamGeneration || state.activeCaseId !== caseId) break;
      }
      if (generation === state.streamGeneration && state.activeCaseId === caseId) {
        buffer += decoder.decode();
        consumeFrames();
        if (buffer.trim() && handleSseFrame(buffer, caseId, generation)) sawTerminal = true;
      }
    } catch (error) {
      if (generation !== state.streamGeneration || state.activeCaseId !== caseId) {
        try { reader.cancel(); } catch (_) {}
        break;
      }
      state.streamActive = false;
      startStreamPollingFallback();
    } finally {
      try { reader.releaseLock(); } catch (_) {}
    }
    if (generation !== state.streamGeneration || state.activeCaseId !== caseId) break;
    state.streamActive = false;
    state.streamAbort = null;
    if (state.streamUnsupported) break;
    if (typeof hasActiveRun === "function" && !hasActiveRun()) break;
    if (sawTerminal) {
      // A terminal event already scheduled a refresh; wait for it instead of
      // reconnecting in a tight loop while the run status catches up.
      break;
    }
    state.streamConnecting = true;
    await waitStreamRetry(generation, 300);
  }
  if (generation === state.streamGeneration) {
    state.streamConnecting = false;
    state.streamActive = false;
    state.streamAbort = null;
  }
}

function handleSseFrame(frame, caseId, generation) {
  if (!frame || generation !== state.streamGeneration || state.activeCaseId !== caseId) return false;
  const lines = frame.split(/\r?\n/);
  let eventName = "message";
  const dataLines = [];
  lines.forEach((line) => {
    if (!line || line.startsWith(":")) return;
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "event") eventName = value;
    else if (field === "data") dataLines.push(value);
  });
  if (!dataLines.length) return false;
  const raw = dataLines.join("\n");
  if (eventName === "heartbeat") {
    try {
      const beat = JSON.parse(raw);
      const seq = Number(beat && beat.seq);
      if (Number.isFinite(seq) && seq > (Number(state.streamAfterSeq) || 0)) {
        state.streamAfterSeq = seq;
      }
    } catch (_) {
      // ignore malformed heartbeat frames
    }
    return false;
  }
  if (eventName !== "event" && eventName !== "message") return false;
  let parsed = null;
  try {
    parsed = JSON.parse(raw);
  } catch (_) {
    return false;
  }
  const seq = Number(parsed && parsed.seq);
  if (Number.isFinite(seq)) {
    state.streamAfterSeq = Math.max(Number(state.streamAfterSeq) || 0, seq);
  }
  onStreamEvent(caseId, parsed);
  const eventType = String((parsed && parsed.type) || "");
  return eventType === "run_completed" || eventType === "run_cancelled";
}

function onStreamEvent(caseId, eventData) {
  if (!eventData || state.activeCaseId !== caseId) return;
  if (Number.isFinite(Number(eventData.seq))) {
    state.chatEvents = mergeEventLists(state.chatEvents, [eventData]);
  }
  if (typeof markCaseDataDirtyFromEvent === "function") {
    markCaseDataDirtyFromEvent(eventData, caseId);
  }
  scheduleStreamRefresh(caseId);
}

function scheduleStreamRefresh(caseId) {
  if (state.streamRefreshTimer) return;
  state.streamRefreshTimer = setTimeout(async () => {
    state.streamRefreshTimer = null;
    if (state.activeCaseId !== caseId) return;
    const wasActive = typeof hasActiveRun === "function" ? hasActiveRun() : false;
    await refreshCaseData(true, { eventDirty: true });
    if (state.activeCaseId !== caseId) return;
    if (wasActive && typeof hasActiveRun === "function" && !hasActiveRun()) {
      stopLiveUpdates();
      await refreshCaseData(false);
      if (state.activeCaseId !== caseId) return;
      await refreshSelectedReplayIfNeeded();
      if (state.activeCaseId !== caseId) return;
      await loadCases();
      if (state.activeCaseId !== caseId) return;
      if (state.activeTab === "report") await loadReport(true);
      if (state.activeCaseId !== caseId) return;
      if (state.activeTab === "dossier") {
        if (state.artifactsOpen) renderDossier();
        else resetRenderCache("dossier");
      }
    } else if (typeof hasActiveRun === "function" && hasActiveRun()
      && !state.streamActive && !state.streamConnecting) {
      ensureLiveStream();
    }
  }, 120);
}

export { latestCaseEventSeq, stopStreamRetryWait, waitStreamRetry, stopEventStream, stopLiveUpdates, ensureLiveStream, startStreamPollingFallback, activeStreamRunId, runEventStreamLoop, handleSseFrame, onStreamEvent, scheduleStreamRefresh };
