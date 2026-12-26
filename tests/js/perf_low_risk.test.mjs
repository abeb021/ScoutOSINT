import test from "node:test";
import assert from "node:assert/strict";

import { resetRenderCache, state } from "../../src/scout/web/static/js/core.js";
import { loadProviderModels } from "../../src/scout/web/static/js/providers.js";
import { reportRenderSignature } from "../../src/scout/web/static/js/report.js";
import { evidenceDetailRenderKey, swapEvidenceDetail } from "../../src/scout/web/static/js/evidence.js";
import { runEventStreamLoop, stopLiveUpdates } from "../../src/scout/web/static/js/stream.js";

function jsonResponse(payload) {
  return {
    ok: true,
    status: 200,
    headers: { get: () => "application/json" },
    async json() { return payload; },
    async text() { return JSON.stringify(payload); },
  };
}

function errorResponse(status, detail) {
  return {
    ok: false,
    status,
    headers: { get: () => "application/json" },
    async json() { return { detail }; },
    async text() { return JSON.stringify({ detail }); },
  };
}

function fakeElement(id) {
  const classes = new Set();
  return {
    id,
    textContent: "",
    innerHTML: "",
    className: "",
    title: "",
    disabled: false,
    dataset: {},
    style: {},
    classList: {
      add(...names) { names.forEach((name) => classes.add(name)); },
      remove(...names) { names.forEach((name) => classes.delete(name)); },
      toggle(name, force) {
        const next = force === undefined ? !classes.has(name) : Boolean(force);
        if (next) classes.add(name);
        else classes.delete(name);
        return next;
      },
      contains(name) { return classes.has(name); },
    },
    setAttribute() {},
    removeAttribute() {},
    getAttribute() { return null; },
    addEventListener() {},
    querySelector() { return null; },
    querySelectorAll() { return []; },
    closest() { return null; },
  };
}

function snapshotState(keys) {
  return Object.fromEntries(keys.map((key) => [key, state[key]]));
}

function restoreState(keys, snapshot) {
  Object.keys(snapshot).forEach((key) => {
    state[key] = snapshot[key];
  });
  resetRenderCache();
}

test("failed provider model lookup is retried on the next selector load", async () => {
  const snapshot = {
    providerModels: state.providerModels,
    providers: state.providers,
    providersDefault: state.providersDefault,
    providersActive: state.providersActive,
    selectedModelSelection: state.selectedModelSelection,
    actor: state.actor,
    config: state.config,
  };
  const previousDocument = globalThis.document;
  const previousFetch = globalThis.fetch;
  try {
    globalThis.document = { getElementById: () => null };
    state.actor = { id: "analyst", role: "analyst" };
    state.config = null;
    state.providersDefault = "p1";
    state.providersActive = null;
    state.selectedModelSelection = null;
    state.providers = {
      profiles: [{
        id: "p1",
        label: "Provider One",
        kind: "openai",
        model: "m1",
        base_url: "https://api.example.org/v1",
        available: true,
      }],
      default_profile: "p1",
      active_provider: null,
    };
    state.providerModels = {};
    let calls = 0;
    globalThis.fetch = async () => {
      calls += 1;
      if (calls === 1) return errorResponse(503, "temporarily unavailable");
      return jsonResponse({ models: [{ id: "m1", name: "Model 1" }, { id: "m2", name: "Model 2" }] });
    };

    await loadProviderModels();
    assert.equal(calls, 1);
    assert.equal(state.providerModels.p1.status, "error");
    assert.equal(state.providerModels.p1.attempts, 1);

    await loadProviderModels();
    assert.equal(calls, 2);
    assert.equal(state.providerModels.p1.status, "ready");
    assert.equal(state.providerModels.p1.models.length, 2);
    assert.equal(state.providerModels.p1.attempts, 0);
  } finally {
    globalThis.document = previousDocument;
    globalThis.fetch = previousFetch;
    Object.assign(state, snapshot);
  }
});

test("terminal SSE event stops reconnect spin while refresh is pending", async () => {
  const keys = [
    "activeCaseId", "runs", "chatEvents", "streamGeneration", "streamActive",
    "streamConnecting", "streamAbort", "streamAfterSeq", "streamCaseId",
    "streamRefreshTimer", "streamReconnectTimer", "streamUnsupported", "_eventsSyncCaseId",
    "_eventsAfterSeq", "_dataDirty",
  ];
  const snapshot = snapshotState(keys);
  const previousFetch = globalThis.fetch;
  const caseId = "case_sse_terminal";
  try {
    stopLiveUpdates();
    state.activeCaseId = caseId;
    state.runs = [{ id: "run_1", status: "running" }];
    state.chatEvents = [];
    state.streamGeneration = 1;
    state.streamActive = false;
    state.streamConnecting = false;
    state.streamAbort = null;
    state.streamAfterSeq = 0;
    state.streamCaseId = caseId;
    state.streamRefreshTimer = null;
    state.streamReconnectTimer = null;
    state.streamUnsupported = false;
    state._eventsSyncCaseId = caseId;
    state._eventsAfterSeq = 0;
    state._dataDirty = null;
    let fetchCalls = 0;
    const frame = "event: event\ndata: {\"seq\":1,\"type\":\"run_completed\",\"run_id\":\"run_1\"}\n\n";
    const encoder = new TextEncoder();
    globalThis.fetch = async () => {
      fetchCalls += 1;
      let sent = false;
      return {
        ok: true,
        status: 200,
        headers: { get: () => "text/event-stream" },
        body: {
          getReader() {
            return {
              async read() {
                if (sent) return { done: true, value: undefined };
                sent = true;
                return { done: false, value: encoder.encode(frame) };
              },
              releaseLock() {},
              async cancel() {},
            };
          },
        },
      };
    };

    const outcome = await Promise.race([
      runEventStreamLoop(caseId, state.streamGeneration).then(() => "returned"),
      new Promise((resolve) => setTimeout(() => resolve("timeout"), 80)),
    ]);
    stopLiveUpdates();
    assert.equal(outcome, "returned");
    assert.equal(fetchCalls, 1);
    assert.equal(state.runs[0].status, "running");
  } finally {
    stopLiveUpdates();
    globalThis.fetch = previousFetch;
    restoreState(keys, snapshot);
  }
});

test("report signature stays compact and detects visible changes", () => {
  const report = {
    id: "rep_1",
    event_chain_valid: true,
    generated_at: "2026-01-01T00:00:00Z",
    summary: {
      confirmed_findings: 1,
      findings_needing_review: 0,
      rejected_findings: 0,
      gaps: 0,
      evidence_items: 1,
      runs: 1,
    },
    confirmed_findings: [{
      id: "fnd_1",
      claim: "Alice owns account",
      status: "confirmed",
      confidence: "high",
      evidence: [{
        id: "ev1",
        source_url: "https://example.org/a",
        sha256: "abc",
        tool_call_id: "call_1",
        retrieved_at: "t1",
      }],
    }],
    findings_needing_review: [],
    gaps: [],
    hypotheses: [],
    contradictions: [],
    source_appendix: [{
      id: "ev1",
      source_url: "https://example.org/a",
      sha256: "abc",
      blob_ref: "blob",
      tool_call_id: "call_1",
      parser_version: "1",
      retrieved_at: "t1",
    }],
    runs: [{ id: "run_1", status: "completed", mode: "quick", playbook: "default", created_at: "t0" }],
    event_log: [{ seq: 1, type: "run_completed", actor: "system", timestamp: "t0", run_id: "run_1" }],
    excluded_findings: [],
    hidden_raw_payload: "x".repeat(50000),
  };
  const base = reportRenderSignature(report);
  assert.ok(base.length < 80);
  assert.equal(reportRenderSignature({ ...report }), base);
  assert.equal(
    reportRenderSignature({ ...report, hidden_raw_payload: "y".repeat(50000) }),
    base
  );
  assert.notEqual(
    reportRenderSignature({
      ...report,
      confirmed_findings: [{ ...report.confirmed_findings[0], claim: "Changed" }],
    }),
    base
  );
  assert.equal(reportRenderSignature(null), "empty");
});

test("evidence detail render key tracks metadata and raw text without innerHTML comparison", () => {
  const previousWindow = globalThis.window;
  globalThis.window = { matchMedia: () => ({ matches: true }) };
  const detail = {
    id: "ev1",
    source_url: "https://example.org/a",
    retrieved_at: "t1",
    content_type: "text/html",
    sha256: "abc",
    size_bytes: 128,
    blob_ref: "blob",
    blob_exists: true,
    tool_call_id: "call_1",
    tool_inputs: { url: "https://example.org/a" },
    parser_version: "1",
    run_id: "run_1",
    branch_id: "main",
    retention_policy: "default",
    redactions: [],
    truncated: false,
    raw_text: "aaaa",
  };
  const detailKey = evidenceDetailRenderKey(detail);
  assert.equal(evidenceDetailRenderKey({ ...detail }), detailKey);
  assert.notEqual(evidenceDetailRenderKey({ ...detail, raw_text: "bbbb" }), detailKey);
  assert.notEqual(evidenceDetailRenderKey({ ...detail, sha256: "def" }), detailKey);
  assert.equal(evidenceDetailRenderKey(null), "empty");

  const staleMarkup = "large stale markup".repeat(1000);
  const box = fakeElement("evidence-detail");
  swapEvidenceDetail(box, "<div>first</div>", detailKey);
  assert.equal(box.innerHTML, "<div>first</div>");
  box.innerHTML = staleMarkup;
  swapEvidenceDetail(box, "<div>first</div>", detailKey);
  assert.equal(box.innerHTML, staleMarkup);
  swapEvidenceDetail(box, "<div>updated</div>", `${detailKey}:next`);
  assert.equal(box.innerHTML, "<div>updated</div>");
  globalThis.window = previousWindow;
});
