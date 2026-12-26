import test from "node:test";
import assert from "node:assert/strict";

import { resetRenderCache, state } from "../../src/scout/web/static/js/core.js";
import {
  artifactAvailability,
  hasDirtyForTab,
  loadDossier,
  markCaseDataDirtyFromEvent,
  refreshCaseData,
  resetDataDirty,
  switchTab,
} from "../../src/scout/web/static/js/shell.js";

function jsonResponse(payload) {
  return {
    ok: true,
    status: 200,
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

function installFakeDocument(skipIds = ["chat-thread", "dossier-body"]) {
  const elements = new Map();
  const skip = new Set(skipIds);
  const document = {
    documentElement: { getAttribute: () => "dark" },
    getElementById(id) {
      if (skip.has(id)) return null;
      if (!elements.has(id)) elements.set(id, fakeElement(id));
      return elements.get(id);
    },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    addEventListener() {},
  };
  globalThis.document = document;
  return { document, elements };
}

function waitFor(predicate, timeoutMs = 500) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const tick = () => {
      if (predicate()) {
        resolve();
        return;
      }
      if (Date.now() - started > timeoutMs) {
        reject(new Error("waitFor timed out"));
        return;
      }
      setTimeout(tick, 0);
    };
    tick();
  });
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

const GATED_STATE_KEYS = [
  "activeCaseId", "activeCase", "activeTab", "artifactsOpen", "forcedArtifactsTab",
  "map", "evidence", "approvals", "runs", "identityCandidates", "dossier", "diagram",
  "report", "selectedEvidenceId", "selectedEvidenceDetail", "selectedRunId", "replay",
  "dossierLoading", "dossierError", "identityError", "diagramError",
  "_dataDirty", "_eventsSyncCaseId", "_eventsAfterSeq", "chatEvents",
  "_dossierRequestSeq", "_refreshEpoch", "_refreshAbort",
];

function mockCaseApi(caseId, payloads) {
  const calls = [];
  globalThis.fetch = async (url) => {
    const raw = String(url);
    calls.push(raw);
    const parsed = new URL(raw, "http://localhost");
    const path = parsed.pathname;
    if (path === `/api/cases/${caseId}/events`) {
      return jsonResponse({
        items: [],
        next_after_seq: Number(parsed.searchParams.get("after_seq")) || 0,
        has_more: false,
      });
    }
    if (path === `/api/cases/${caseId}`) return jsonResponse(payloads.activeCase);
    if (path === `/api/cases/${caseId}/map`) return jsonResponse(payloads.map);
    if (path === `/api/cases/${caseId}/evidence`) return jsonResponse(payloads.evidence);
    if (path === `/api/cases/${caseId}/approvals`) return jsonResponse(payloads.approvals || []);
    if (path === `/api/cases/${caseId}/runs`) return jsonResponse(payloads.runs || []);
    if (path === `/api/cases/${caseId}/identity/candidates`) return jsonResponse(payloads.identity || { candidates: [] });
    if (path === `/api/cases/${caseId}/dossier`) return jsonResponse(payloads.dossier);
    if (path === `/api/cases/${caseId}/diagram`) return jsonResponse(payloads.diagram);
    throw new Error(`unexpected request ${raw}`);
  };
  const count = (suffix) => calls.filter((raw) => {
    const path = new URL(raw, "http://localhost").pathname;
    return path === `/api/cases/${caseId}/${suffix}`;
  }).length;
  return { calls, count };
}

function basePayloads(caseId) {
  return {
    activeCase: {
      id: caseId,
      title: "Gating case",
      question: "Who is Alice?",
      selector: "Alice",
      scope: "permitted",
      authorization: "authorized",
      status: "running",
      created_at: "2026-01-01T00:00:00Z",
    },
    map: {
      nodes: [
        { id: "n1", kind: "evidence", evidence_id: "ev1", status: "confirmed" },
        { id: "n2", kind: "entity", name: "Alice", status: "confirmed" },
      ],
      edges: [],
    },
    evidence: [
      { id: "ev1", source_url: "https://example.org/a", sha256: "abc123", size_bytes: 128 },
    ],
    approvals: [],
    runs: [
      { id: "run_1", status: "completed", mode: "quick", playbook: "default", created_at: "2026-01-01T00:01:00Z" },
    ],
    identity: {
      candidates: [
        { source_id: "n1", target_id: "n2", score: 0.9, confidence: "high" },
      ],
    },
    dossier: {
      case_id: caseId,
      summary: { entities: 1, sources: 1, findings: 1 },
      profiles: [{ id: "n2", name: "Alice" }],
      generated_at: "2026-01-01T00:02:00Z",
    },
    diagram: {
      summary: { entities: 2, relationships: 1 },
      nodes: [{ id: "n2", name: "Alice" }],
      edges: [],
    },
  };
}

function installFakeWindow() {
  globalThis.window = {
    location: { pathname: "/", search: "" },
    history: { pushState() {}, replaceState() {} },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  };
}

function resetGatedState(caseId, { activeTab, artifactsOpen }) {
  resetRenderCache();
  state.activeCaseId = caseId;
  state.activeCase = basePayloads(caseId).activeCase;
  state.activeTab = activeTab;
  state.artifactsOpen = artifactsOpen;
  state.forcedArtifactsTab = activeTab;
  state.map = null;
  state.evidence = [];
  state.approvals = [];
  state.runs = [];
  state.identityCandidates = [];
  state.dossier = null;
  state.diagram = null;
  state.report = null;
  state.selectedEvidenceId = null;
  state.selectedEvidenceDetail = null;
  state.selectedRunId = null;
  state.replay = null;
  state.dossierLoading = false;
  state.dossierError = "";
  state.identityError = "";
  state.diagramError = "";
  state._eventsSyncCaseId = caseId;
  state._eventsAfterSeq = 0;
  state.chatEvents = [];
  state._refreshAbort = null;
}

test("streamed events keep hidden dossier/diagram/identity dirty until their tab opens", async () => {
  const snapshot = snapshotState(GATED_STATE_KEYS);
  const previousDocument = globalThis.document;
  const previousWindow = globalThis.window;
  const caseId = "case_gate_hidden";
  try {
    const { elements } = installFakeDocument(["chat-thread", "dossier-body", "diagram-body"]);
    installFakeWindow();
    resetGatedState(caseId, { activeTab: "dossier", artifactsOpen: false });
    const api = mockCaseApi(caseId, basePayloads(caseId));
    resetDataDirty(caseId);
    markCaseDataDirtyFromEvent("evidence_stored", caseId);
    markCaseDataDirtyFromEvent("node_added", caseId);

    await refreshCaseData(true, { eventDirty: true });

    assert.equal(api.count("map"), 1);
    assert.equal(api.count("evidence"), 1);
    assert.equal(api.count("runs"), 1);
    assert.equal(api.count("dossier"), 0);
    assert.equal(api.count("diagram"), 0);
    assert.equal(api.count("identity/candidates"), 0);
    assert.equal(state.evidence.length, 1);
    assert.equal(state.map.nodes.length, 2);
    assert.equal(state.runs.length, 1);
    assert.equal(state.dossier, null);
    assert.equal(elements.get("tab-count-evidence").textContent, 1);
    assert.equal(elements.get("tab-count-map").textContent, 2);
    assert.equal(elements.get("tab-count-runs").textContent, 1);
    assert.equal(elements.get("tab-count-dossier").textContent, 0);
    assert.ok(Number(elements.get("artifact-count-badge").textContent) > 0);
    assert.equal(hasDirtyForTab("dossier"), true);
    assert.equal(hasDirtyForTab("diagram"), true);
    assert.equal(hasDirtyForTab("review"), true);
    const availability = artifactAvailability();
    assert.equal(availability.evidence, true);
    assert.equal(availability.map, true);
    assert.equal(availability.dossier, true);

    switchTab("dossier");
    assert.equal(state.artifactsOpen, true);
    assert.equal(state.activeTab, "dossier");
    await waitFor(() => Boolean(state.dossier) && !hasDirtyForTab("dossier"));
    assert.equal(api.count("dossier"), 1);
    assert.equal(api.count("diagram"), 0);
    assert.equal(api.count("identity/candidates"), 0);
    assert.equal(state.dossier.summary.entities, 1);
    assert.equal(elements.get("tab-count-dossier").textContent, 3);
    assert.equal(hasDirtyForTab("dossier"), false);
    assert.equal(hasDirtyForTab("diagram"), true);

    switchTab("diagram");
    await waitFor(() => Boolean(state.diagram) && !hasDirtyForTab("diagram"));
    assert.equal(api.count("diagram"), 1);
    assert.equal(api.count("identity/candidates"), 0);
    assert.equal(elements.get("tab-count-diagram").textContent, 2);

    switchTab("review");
    await waitFor(() => state.identityCandidates.length === 1 && !hasDirtyForTab("review"));
    assert.equal(api.count("identity/candidates"), 1);
    assert.equal(api.count("dossier"), 1);
    assert.equal(api.count("diagram"), 1);
  } finally {
    globalThis.document = previousDocument;
    globalThis.window = previousWindow;
    restoreState(GATED_STATE_KEYS, snapshot);
  }
});

test("visible active tab refreshes its gated slice normally without fetching siblings", async () => {
  const snapshot = snapshotState(GATED_STATE_KEYS);
  const previousDocument = globalThis.document;
  const previousWindow = globalThis.window;
  const caseId = "case_gate_visible";
  try {
    installFakeDocument(["chat-thread", "dossier-body", "diagram-body"]);
    installFakeWindow();
    resetGatedState(caseId, { activeTab: "evidence", artifactsOpen: true });
    const api = mockCaseApi(caseId, basePayloads(caseId));
    resetDataDirty(caseId);

    await refreshCaseData(true, { eventDirty: true });

    assert.equal(api.count("evidence"), 1);
    assert.equal(api.count("map"), 1);
    assert.equal(api.count("runs"), 1);
    assert.equal(api.count("dossier"), 0);
    assert.equal(api.count("diagram"), 0);
    assert.equal(api.count("identity/candidates"), 0);
    assert.equal(state.evidence.length, 1);
    assert.equal(hasDirtyForTab("dossier"), true);
    assert.equal(hasDirtyForTab("diagram"), true);
    assert.equal(hasDirtyForTab("review"), true);

    markCaseDataDirtyFromEvent("evidence_stored", caseId);
    await refreshCaseData(true, { eventDirty: true });
    assert.equal(api.count("evidence"), 2);
    assert.equal(api.count("dossier"), 0);
    assert.equal(api.count("diagram"), 0);
    assert.equal(api.count("identity/candidates"), 0);
    assert.equal(hasDirtyForTab("dossier"), true);
  } finally {
    globalThis.document = previousDocument;
    globalThis.window = previousWindow;
    restoreState(GATED_STATE_KEYS, snapshot);
  }
});

test("overlapping refresh, loadDossier, and tab switch share one in-flight slice request", async () => {
  const snapshot = snapshotState(GATED_STATE_KEYS);
  const previousDocument = globalThis.document;
  const previousWindow = globalThis.window;
  const caseId = "case_gate_singleflight";
  try {
    installFakeDocument(["chat-thread", "dossier-body", "diagram-body"]);
    installFakeWindow();
    resetGatedState(caseId, { activeTab: "dossier", artifactsOpen: true });
    resetDataDirty(caseId);
    Object.keys(state._dataDirty.counters).forEach((key) => {
      state._dataDirty.counters[key] = key === "dossier" ? 1 : 0;
    });
    const dossierDeferred = deferred();
    let dossierCalls = 0;
    let eventsCalls = 0;
    globalThis.fetch = async (url) => {
      const raw = String(url);
      const parsed = new URL(raw, "http://localhost");
      if (parsed.pathname === `/api/cases/${caseId}/events`) {
        eventsCalls += 1;
        return jsonResponse({ items: [], next_after_seq: 0, has_more: false });
      }
      if (parsed.pathname === `/api/cases/${caseId}/dossier`) {
        dossierCalls += 1;
        return dossierDeferred.promise;
      }
      throw new Error(`unexpected request ${raw}`);
    };

    const first = refreshCaseData(true, { eventDirty: true });
    await waitFor(() => dossierCalls === 1);
    const load = loadDossier(true);
    const queued = refreshCaseData(true, { eventDirty: true });
    const queuedOverlap = refreshCaseData(true, { eventDirty: true });
    assert.equal(dossierCalls, 1);

    dossierDeferred.resolve(jsonResponse(basePayloads(caseId).dossier));
    await Promise.all([first, load, queued, queuedOverlap]);
    assert.equal(dossierCalls, 1);
    assert.equal(state.dossier.summary.entities, 1);
    assert.equal(hasDirtyForTab("dossier"), false);
    assert.ok(eventsCalls >= 1);
  } finally {
    globalThis.document = previousDocument;
    globalThis.window = previousWindow;
    restoreState(GATED_STATE_KEYS, snapshot);
  }
});
