import test from "node:test";
import assert from "node:assert/strict";

import {
  SINGLE_FLIGHT_NO_MERGE,
  createSingleFlight,
  humanizeStatusLabel,
  resetRenderCache,
  state,
} from "../../src/scout/web/static/js/core.js";
import { loadReport } from "../../src/scout/web/static/js/actions.js";
import { modalRequestToken, isCurrentModalRequest } from "../../src/scout/web/static/js/modals.js";
import { reviewRenderSignature } from "../../src/scout/web/static/js/review.js";
import { inspectRun, refreshSelectedReplayIfNeeded, runsListRenderSignature, selectedRunReplaySignature } from "../../src/scout/web/static/js/runs.js";
import { contiguousEventCursor, fetchCaseEventsIncremental } from "../../src/scout/web/static/js/shell.js";

function jsonResponse(payload) {
  return {
    ok: true,
    headers: { get: () => "application/json" },
    async json() { return payload; },
    async text() { return JSON.stringify(payload); },
  };
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("createSingleFlight queues incompatible jobs separately when mergeArgs returns sentinel", async () => {
  const calls = [];
  const pending = [];
  const flight = createSingleFlight((args) => {
    calls.push(args);
    return new Promise((resolve) => pending.push(resolve));
  }, {
    mergeArgs: (previous, next) => (
      previous.caseId === next.caseId ? { ...next, silent: Boolean(previous.silent && next.silent) } : SINGLE_FLIGHT_NO_MERGE
    ),
  });
  const p1 = flight.run({ caseId: "c1", silent: true });
  const p2 = flight.run({ caseId: "c2", silent: true });
  const p3 = flight.run({ caseId: "c3", silent: true });
  const p4 = flight.run({ caseId: "c3", silent: true });
  assert.deepEqual(calls, [{ caseId: "c1", silent: true }]);
  assert.equal(flight.pendingCount(), 2);
  pending[0]("first");
  assert.equal(await p1, "first");
  assert.deepEqual(calls, [
    { caseId: "c1", silent: true },
    { caseId: "c2", silent: true },
  ]);
  pending[1]("second");
  assert.equal(await p2, "second");
  assert.deepEqual(calls, [
    { caseId: "c1", silent: true },
    { caseId: "c2", silent: true },
    { caseId: "c3", silent: true },
  ]);
  pending[2]("third");
  assert.equal(await p3, "third");
  assert.equal(await p4, "third");
  assert.equal(flight.isRunning(), false);
});

test("humanizeStatusLabel renders status tokens without underscores", () => {
  assert.equal(humanizeStatusLabel("awaiting_approval"), "Awaiting approval");
  assert.equal(humanizeStatusLabel("needs_review"), "Needs review");
  assert.equal(humanizeStatusLabel("run_completed"), "Run completed");
  assert.equal(humanizeStatusLabel("completed"), "Completed");
  assert.equal(humanizeStatusLabel(""), "");
});

test("contiguousEventCursor does not skip missing sequence gaps", () => {
  assert.equal(contiguousEventCursor(8, [{ seq: 10 }]), 8);
  assert.equal(contiguousEventCursor(8, [{ seq: 9 }, { seq: 10 }]), 10);
  assert.equal(contiguousEventCursor(0, [{ seq: 1 }, { seq: 2 }]), 2);
});

test("incremental event sync fetches missing seq 9 even when chatEvents already has seq 10", async () => {
  const previousFetch = globalThis.fetch;
  const snapshot = {
    activeCaseId: state.activeCaseId,
    eventsSyncCaseId: state._eventsSyncCaseId,
    eventsAfterSeq: state._eventsAfterSeq,
    chatEvents: state.chatEvents,
  };
  const urls = [];
  try {
    state.activeCaseId = "case_sync";
    state._eventsSyncCaseId = "case_sync";
    state._eventsAfterSeq = 8;
    state.chatEvents = [{ seq: 10, type: "node_added", run_id: "run_1" }];
    globalThis.fetch = async (url) => {
      urls.push(String(url));
      return jsonResponse({
        items: [{ seq: 9, type: "evidence_stored", run_id: "run_1" }],
        next_after_seq: 9,
        has_more: false,
      });
    };
    const collected = await fetchCaseEventsIncremental("case_sync");
    assert.equal(urls.length, 1);
    assert.match(urls[0], /after_seq=8(?:&|$)/);
    assert.deepEqual(collected.map((event) => event.seq), [9]);
    assert.equal(state._eventsAfterSeq, 9);
    assert.deepEqual(state.chatEvents.map((event) => event.seq), [9, 10]);
  } finally {
    globalThis.fetch = previousFetch;
    state.activeCaseId = snapshot.activeCaseId;
    state._eventsSyncCaseId = snapshot.eventsSyncCaseId;
    state._eventsAfterSeq = snapshot.eventsAfterSeq;
    state.chatEvents = snapshot.chatEvents;
  }
});

test("stale loadReport response does not overwrite newly selected case report", async () => {
  const previousFetch = globalThis.fetch;
  const snapshot = {
    activeCaseId: state.activeCaseId,
    report: state.report,
  };
  const pending = deferred();
  try {
    state.activeCaseId = "case_a";
    state.report = { id: "report_a" };
    globalThis.fetch = () => pending.promise;
    const request = loadReport(true);
    state.activeCaseId = "case_b";
    state.report = { id: "report_b" };
    pending.resolve(jsonResponse({ id: "report_a", summary: {}, generated_at: "t" }));
    await request;
    assert.equal(state.report.id, "report_b");
  } finally {
    globalThis.fetch = previousFetch;
    state.activeCaseId = snapshot.activeCaseId;
    state.report = snapshot.report;
  }
});

test("stale inspectRun response does not overwrite a newer run selection", async () => {
  const previousFetch = globalThis.fetch;
  const snapshot = {
    activeCaseId: state.activeCaseId,
    selectedRunId: state.selectedRunId,
    replay: state.replay,
    replayRequestSeq: state._replayRequestSeq,
    replayLoadingRunId: state._replayLoadingRunId,
    replayObservedSignature: state._replayObservedSignature,
  };
  const pending = deferred();
  try {
    state.activeCaseId = "case_replay";
    state.selectedRunId = null;
    state.replay = null;
    globalThis.fetch = () => pending.promise;
    const request = inspectRun("run_a", { skipRouteSync: true, scroll: false });
    state.selectedRunId = "run_b";
    state.replay = { run_id: "run_b", steps: [], event_count: 0, chain_valid: true };
    pending.resolve(jsonResponse({ run_id: "run_a", steps: [], event_count: 0, chain_valid: true }));
    await request;
    assert.equal(state.selectedRunId, "run_b");
    assert.equal(state.replay.run_id, "run_b");
  } finally {
    globalThis.fetch = previousFetch;
    state.activeCaseId = snapshot.activeCaseId;
    state.selectedRunId = snapshot.selectedRunId;
    state.replay = snapshot.replay;
    state._replayRequestSeq = snapshot.replayRequestSeq;
    state._replayLoadingRunId = snapshot.replayLoadingRunId;
    state._replayObservedSignature = snapshot.replayObservedSignature;
  }
});


test("refreshSelectedReplayIfNeeded only reloads when the selected run changes", async () => {
  const previousFetch = globalThis.fetch;
  const previousDocument = globalThis.document;
  const snapshot = {
    activeCaseId: state.activeCaseId,
    selectedRunId: state.selectedRunId,
    runs: state.runs,
    chatEvents: state.chatEvents,
    replay: state.replay,
    replayRequestSeq: state._replayRequestSeq,
    replayLoadingRunId: state._replayLoadingRunId,
    replayObservedSignature: state._replayObservedSignature,
  };
  let calls = 0;
  try {
    resetRenderCache();
    globalThis.document = {
      getElementById: (id) => {
        if (id === "replay-panel") return { classList: { add() {}, remove() {} } };
        if (id === "replay-title") return { textContent: "" };
        if (id === "replay-summary" || id === "replay-steps") return { innerHTML: "" };
        return null;
      },
    };
    state.activeCaseId = "case_r";
    state.selectedRunId = "run_r";
    state.runs = [{ id: "run_r", status: "running" }];
    state.chatEvents = [{ seq: 1, type: "run_started", run_id: "run_r" }];
    state.replay = { run_id: "run_r", steps: [], event_count: 1, chain_valid: true, run: { status: "running" } };
    state._replayObservedSignature = selectedRunReplaySignature("case_r", "run_r");
    state._replayLoadingRunId = null;
    state._replayRequestSeq = 0;
    globalThis.fetch = async () => {
      calls += 1;
      return jsonResponse({
        run_id: "run_r",
        steps: [],
        event_count: 2,
        chain_valid: true,
        run: { status: "completed" },
      });
    };
    assert.equal(await refreshSelectedReplayIfNeeded(), false);
    assert.equal(calls, 0);
    state.runs = [{ id: "run_r", status: "completed" }];
    assert.equal(await refreshSelectedReplayIfNeeded(), true);
    assert.equal(calls, 1);
    assert.equal(await refreshSelectedReplayIfNeeded(), false);
    assert.equal(calls, 1);
  } finally {
    globalThis.fetch = previousFetch;
    globalThis.document = previousDocument;
    Object.assign(state, {
      activeCaseId: snapshot.activeCaseId,
      selectedRunId: snapshot.selectedRunId,
      runs: snapshot.runs,
      chatEvents: snapshot.chatEvents,
      replay: snapshot.replay,
      _replayRequestSeq: snapshot.replayRequestSeq,
      _replayLoadingRunId: snapshot.replayLoadingRunId,
      _replayObservedSignature: snapshot.replayObservedSignature,
    });
    resetRenderCache();
  }
});

test("stale inspectRun failure does not clear the current run selection", async () => {
  const previousFetch = globalThis.fetch;
  const snapshot = {
    activeCaseId: state.activeCaseId,
    selectedRunId: state.selectedRunId,
    replay: state.replay,
    replayRequestSeq: state._replayRequestSeq,
    replayLoadingRunId: state._replayLoadingRunId,
  };
  const pending = deferred();
  try {
    state.activeCaseId = "case_replay";
    state.selectedRunId = null;
    state.replay = null;
    globalThis.fetch = () => pending.promise;
    const request = inspectRun("run_a", { skipRouteSync: true, scroll: false });
    state.selectedRunId = "run_b";
    state.replay = { run_id: "run_b", steps: [], event_count: 0, chain_valid: true };
    pending.reject(new Error("network down"));
    await request;
    assert.equal(state.selectedRunId, "run_b");
    assert.equal(state.replay.run_id, "run_b");
  } finally {
    globalThis.fetch = previousFetch;
    state.activeCaseId = snapshot.activeCaseId;
    state.selectedRunId = snapshot.selectedRunId;
    state.replay = snapshot.replay;
    state._replayRequestSeq = snapshot.replayRequestSeq;
    state._replayLoadingRunId = snapshot.replayLoadingRunId;
  }
});

test("review render signature tracks resolution fields and signal explanations", () => {
  const snapshot = {
    approvals: state.approvals,
    map: state.map,
    identityCandidates: state.identityCandidates,
    identityError: state.identityError,
    bulkReviewRunning: state.bulkReviewRunning,
  };
  try {
    state.approvals = [{
      id: "appr_1",
      status: "approved",
      tool_id: "fetch",
      run_id: "run_1",
      resolved_at: "t1",
      resolved_by: "analyst",
      resolution_note: "first",
      arguments: { url: "https://example.org" },
    }];
    state.map = { nodes: [], edges: [] };
    state.identityCandidates = [{
      source_id: "a",
      target_id: "b",
      score: 0.5,
      signals: [{ id: "same_name", category: "name", effective: 0.5, explanation: "first reason" }],
    }];
    state.identityError = "";
    state.bulkReviewRunning = false;
    const base = reviewRenderSignature();
    state.approvals[0].resolution_note = "second";
    const noteChanged = reviewRenderSignature();
    assert.notEqual(base, noteChanged);
    state.approvals[0].resolution_note = "first";
    state.identityCandidates[0].signals[0].explanation = "second reason";
    assert.notEqual(base, reviewRenderSignature());
  } finally {
    state.approvals = snapshot.approvals;
    state.map = snapshot.map;
    state.identityCandidates = snapshot.identityCandidates;
    state.identityError = snapshot.identityError;
    state.bulkReviewRunning = snapshot.bulkReviewRunning;
  }
});

test("runs list signature changes when provider profile labels change", () => {
  const snapshot = {
    runs: state.runs,
    providers: state.providers,
    providersDefault: state.providersDefault,
    providersActive: state.providersActive,
    providerModels: state.providerModels,
    config: state.config,
  };
  try {
    state.config = { provider: { name: "openai", model: "m" } };
    state.providersDefault = "p1";
    state.providersActive = null;
    state.providerModels = {};
    state.providers = {
      profiles: [{
        id: "p1",
        label: "Old label",
        kind: "openai",
        model: "m",
        base_url: "https://api.openai.com/v1",
        provider_label: "OpenAI",
        available: true,
      }],
    };
    state.runs = [{ id: "run_1", status: "completed", provider_profile: "p1", provider_name: "openai", model_name: "m" }];
    const before = runsListRenderSignature();
    state.providers = {
      ...state.providers,
      profiles: [{ ...state.providers.profiles[0], label: "New label" }],
    };
    assert.notEqual(before, runsListRenderSignature());
  } finally {
    Object.assign(state, snapshot);
  }
});

test("modal request guard rejects closed, reopened, or different-mode modals", () => {
  const previousDocument = globalThis.document;
  const snapshot = {
    modalMode: state.modalMode,
    modalRequestSeq: state._modalRequestSeq,
  };
  let hidden = false;
  try {
    globalThis.document = {
      getElementById: (id) => (id === "modal-overlay" ? { classList: { contains: (name) => name === "hidden" && hidden } } : null),
    };
    state.modalMode = "config";
    state._modalRequestSeq = 5;
    const token = modalRequestToken();
    assert.equal(isCurrentModalRequest(token, "config"), true);
    state._modalRequestSeq = 6;
    assert.equal(isCurrentModalRequest(token, "config"), false);
    state._modalRequestSeq = 5;
    state.modalMode = "mcp";
    assert.equal(isCurrentModalRequest(token, "config"), false);
    state.modalMode = "config";
    hidden = true;
    assert.equal(isCurrentModalRequest(token, "config"), false);
  } finally {
    globalThis.document = previousDocument;
    state.modalMode = snapshot.modalMode;
    state._modalRequestSeq = snapshot.modalRequestSeq;
  }
});
