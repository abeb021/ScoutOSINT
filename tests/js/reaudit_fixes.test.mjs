import test from "node:test";
import assert from "node:assert/strict";

import {
  humanizeStatusLabel,
  resetRenderCache,
  state,
  statusExceptionClass,
  statusMarkup,
} from "../../src/scout/web/static/js/core.js";
import { generateReport, loadReport } from "../../src/scout/web/static/js/actions.js";
import {
  loadBenchmark,
  renderBenchmark,
  runBenchmark,
  runLiveBenchmark,
} from "../../src/scout/web/static/js/benchmark.js";
import { diagramUi, renderDiagram } from "../../src/scout/web/static/js/diagram.js";
import { openConfigModal } from "../../src/scout/web/static/js/modals.js";
import { loadProviders, testProviderRequest } from "../../src/scout/web/static/js/providers.js";
import { closeModal } from "../../src/scout/web/static/js/shell.js";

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

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("statusMarkup humanizes labels and only pills exception statuses", () => {
  assert.equal(statusExceptionClass("awaiting_approval"), "status-awaiting_approval");
  assert.equal(statusExceptionClass("confirmed"), "");
  assert.equal(
    statusMarkup("awaiting_approval"),
    '<span class="pill status-awaiting_approval">Awaiting approval</span>'
  );
  assert.equal(statusMarkup("confirmed"), '<span class="muted small">Confirmed</span>');
  assert.equal(
    statusMarkup("confirmed", { normalClass: (key) => `status-${key}` }),
    '<span class="muted small status-confirmed">Confirmed</span>'
  );
  assert.equal(
    statusMarkup("excluded", {
      exception: (key) => key === "excluded",
      normalClass: (key) => `status-${key}`,
      pillClass: (key) => `identity-status-pill status-${key}`,
    }),
    '<span class="pill identity-status-pill status-excluded">Excluded</span>'
  );
  assert.equal(
    statusMarkup("", { fallback: "Not checked", label: "Not checked" }),
    '<span class="muted small">Not checked</span>'
  );
  assert.equal(statusMarkup(""), "");
  assert.equal(
    statusMarkup("needs_review", { fallback: "open" }),
    '<span class="pill status-awaiting_approval">Needs review</span>'
  );
  assert.equal(humanizeStatusLabel("needs_review"), "Needs review");
});

test("stale same-case loadReport response does not overwrite newer report", async () => {
  const previousFetch = globalThis.fetch;
  const previousDocument = globalThis.document;
  const snapshot = {
    activeCaseId: state.activeCaseId,
    report: state.report,
    reportRequestSeq: state._reportRequestSeq,
  };
  const first = deferred();
  const second = deferred();
  let calls = 0;
  const container = { innerHTML: "", querySelectorAll: () => [] };
  try {
    resetRenderCache();
    globalThis.document = {
      getElementById: (id) => (id === "report-body" ? container : null),
    };
    state.activeCaseId = "case_same";
    state.report = null;
    state._reportRequestSeq = 0;
    globalThis.fetch = () => {
      calls += 1;
      return calls === 1 ? first.promise : second.promise;
    };
    const firstRequest = loadReport(true);
    const secondRequest = loadReport(true);
    second.resolve(jsonResponse({
      id: "report_new",
      generated_at: "t2",
      event_chain_valid: true,
      summary: {},
      confirmed_findings: [],
      findings_needing_review: [],
      gaps: [],
      hypotheses: [],
      contradictions: [],
      source_appendix: [],
      runs: [],
      event_log: [],
      excluded_findings: [],
    }));
    await secondRequest;
    assert.equal(state.report.id, "report_new");
    first.resolve(jsonResponse({ id: "report_old", summary: {}, generated_at: "t1" }));
    await firstRequest;
    assert.equal(state.report.id, "report_new");
  } finally {
    globalThis.fetch = previousFetch;
    globalThis.document = previousDocument;
    state.activeCaseId = snapshot.activeCaseId;
    state.report = snapshot.report;
    state._reportRequestSeq = snapshot.reportRequestSeq;
    resetRenderCache();
  }
});

test("generateReport still reports refresh failures after loading the report", async () => {
  const previousFetch = globalThis.fetch;
  const previousDocument = globalThis.document;
  const previousWindow = globalThis.window;
  const previousSetTimeout = globalThis.setTimeout;
  const snapshot = {
    activeCaseId: state.activeCaseId,
    report: state.report,
    reportRequestSeq: state._reportRequestSeq,
    reportGenerateRequestSeq: state._reportGenerateRequestSeq,
    dataDirty: state._dataDirty,
    actor: state.actor,
  };
  const reportContainer = { innerHTML: "", querySelectorAll: () => [] };
  const classes = new Set();
  const toastNode = {
    textContent: "",
    offsetWidth: 0,
    classList: {
      add(name) { classes.add(name); },
      remove(name) { classes.delete(name); },
      toggle(name, force) {
        const next = force === undefined ? !classes.has(name) : Boolean(force);
        if (next) classes.add(name);
        else classes.delete(name);
        return next;
      },
      contains(name) { return classes.has(name); },
    },
    setAttribute(name, value) { this[name] = value; },
  };
  try {
    resetRenderCache();
    globalThis.window = { matchMedia: () => ({ matches: true }) };
    globalThis.setTimeout = () => 0;
    globalThis.document = {
      getElementById: (id) => {
        if (id === "report-body") return reportContainer;
        if (id === "toast") return toastNode;
        return null;
      },
    };
    state.actor = { id: "analyst", role: "analyst" };
    state.activeCaseId = "case_generate";
    state.report = null;
    state._reportRequestSeq = 0;
    state._reportGenerateRequestSeq = 0;
    state._dataDirty = {
      caseId: "case_generate",
      counters: new Proxy({}, {
        has: () => true,
        get: () => 0,
        set() { throw new Error("refresh failed"); },
      }),
    };
    globalThis.fetch = async (url, options = {}) => {
      const raw = String(url);
      if (raw === "/api/cases/case_generate/report/generate" && options.method === "POST") {
        return jsonResponse({ ok: true });
      }
      if (raw === "/api/cases/case_generate/report?format=json") {
        return jsonResponse({
          id: "report_generated",
          generated_at: "t2",
          event_chain_valid: true,
          summary: {},
          confirmed_findings: [],
          findings_needing_review: [],
          gaps: [],
          hypotheses: [],
          contradictions: [],
          source_appendix: [],
          runs: [],
          event_log: [],
          excluded_findings: [],
        });
      }
      throw new Error(`unexpected request: ${raw}`);
    };
    await generateReport();
    assert.equal(state.report.id, "report_generated");
    assert.match(reportContainer.innerHTML, /report_generated/);
    assert.equal(toastNode.textContent, "refresh failed");
    assert.equal(toastNode.role, "alert");
    assert.equal(classes.has("error"), true);
  } finally {
    globalThis.fetch = previousFetch;
    globalThis.document = previousDocument;
    globalThis.window = previousWindow;
    globalThis.setTimeout = previousSetTimeout;
    state.activeCaseId = snapshot.activeCaseId;
    state.report = snapshot.report;
    state._reportRequestSeq = snapshot.reportRequestSeq;
    state._reportGenerateRequestSeq = snapshot.reportGenerateRequestSeq;
    state._dataDirty = snapshot.dataDirty;
    state.actor = snapshot.actor;
    resetRenderCache();
  }
});

test("config retry ignores stale load response after modal close and reopen", async () => {
  const previousFetch = globalThis.fetch;
  const previousDocument = globalThis.document;
  const previousWindow = globalThis.window;
  const snapshot = {
    actor: state.actor,
    config: state.config,
    modalMode: state.modalMode,
    modalRequestSeq: state._modalRequestSeq,
  };
  const pending = deferred();
  const elements = new Map();
  const makeElement = (id) => {
    const classes = new Set();
    return {
      id,
      textContent: "",
      innerHTML: "",
      hidden: false,
      disabled: false,
      style: {},
      dataset: {},
      handlers: {},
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
      addEventListener(type, handler) {
        this.handlers[type] = handler;
      },
      querySelector: () => null,
      querySelectorAll: () => [],
      focus() {},
    };
  };
  const getElement = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  try {
    globalThis.window = {
      matchMedia: () => ({ matches: true }),
      requestAnimationFrame: () => 0,
    };
    globalThis.document = {
      documentElement: { getAttribute: () => "dark" },
      activeElement: null,
      getElementById: getElement,
      querySelector: () => null,
      querySelectorAll: () => [],
    };
    state.actor = { id: "admin", role: "admin" };
    state.config = null;
    state.modalMode = null;
    state._modalRequestSeq = 0;
    let fetchCalls = 0;
    globalThis.fetch = () => {
      fetchCalls += 1;
      return pending.promise;
    };
    await openConfigModal();
    const retry = getElement("config-retry-load-btn");
    assert.equal(typeof retry.handlers.click, "function");
    const firstRetry = retry.handlers.click;
    const retryDone = firstRetry();

    closeModal();
    await openConfigModal();
    const modalContent = getElement("modal-content");
    const modalTitle = getElement("modal-title");
    const reopenedContent = modalContent.innerHTML;
    const reopenedTitle = modalTitle.textContent;

    pending.resolve(jsonResponse({
      provider: { name: "demo", model: "demo", mode: "local", capabilities: {} },
      data_dir: "/tmp/scout",
      local_first: true,
      telemetry: false,
      retention_policy: "30d",
      redaction_presets: [],
      redaction_rules: [],
      playbooks: [],
      tools: [],
    }));
    await retryDone;
    assert.equal(state.config, null);
    assert.equal(state.modalMode, "config");
    assert.equal(modalContent.innerHTML, reopenedContent);
    assert.equal(modalTitle.textContent, reopenedTitle);
    assert.equal(fetchCalls, 1);
  } finally {
    globalThis.fetch = previousFetch;
    globalThis.document = previousDocument;
    globalThis.window = previousWindow;
    state.actor = snapshot.actor;
    state.config = snapshot.config;
    state.modalMode = snapshot.modalMode;
    state._modalRequestSeq = snapshot.modalRequestSeq;
  }
});

test("renderDiagram shows error state and retry before empty chart state", () => {
  const previousDocument = globalThis.document;
  const snapshot = {
    activeCaseId: state.activeCaseId,
    diagram: state.diagram,
    diagramError: state.diagramError,
    caseId: diagramUi.caseId,
  };
  const listeners = [];
  const retryBtn = { addEventListener: (type, handler) => listeners.push({ type, handler }) };
  const container = {
    innerHTML: "",
    querySelector: (selector) => (selector === "#diagram-retry-btn" ? retryBtn : null),
  };
  const stats = { textContent: "" };
  const legend = { innerHTML: "" };
  try {
    resetRenderCache("diagram");
    globalThis.document = {
      documentElement: { getAttribute: () => "dark" },
      getElementById: (id) => {
        if (id === "diagram-body") return container;
        if (id === "diagram-stats") return stats;
        if (id === "diagram-legend") return legend;
        return null;
      },
    };
    state.activeCaseId = "case_diagram_error";
    state.diagram = null;
    state.diagramError = "Network down";
    diagramUi.caseId = "other_case";
    renderDiagram();
    assert.match(container.innerHTML, /role="alert"/);
    assert.match(container.innerHTML, /Could not load link chart: Network down/);
    assert.match(container.innerHTML, /id="diagram-retry-btn"/);
    assert.equal(listeners.length, 1);
    assert.equal(stats.textContent, "0 identities, 0 relationships");

    state.diagramError = "";
    renderDiagram();
    assert.doesNotMatch(container.innerHTML, /Could not load link chart/);
    assert.match(container.innerHTML, /No identities in this link chart yet/);
  } finally {
    globalThis.document = previousDocument;
    state.activeCaseId = snapshot.activeCaseId;
    state.diagram = snapshot.diagram;
    state.diagramError = snapshot.diagramError;
    diagramUi.caseId = snapshot.caseId;
    resetRenderCache("diagram");
  }
});

test("benchmark errors distinguish load and run failures and label stale results", async () => {
  const previousFetch = globalThis.fetch;
  const previousDocument = globalThis.document;
  const snapshot = {
    benchmark: state.benchmark,
    benchmarkAvailable: state.benchmarkAvailable,
    benchmarkError: state.benchmarkError,
    benchmarkErrorKind: state.benchmarkErrorKind,
    benchmarkSuite: state.benchmarkSuite,
    actor: state.actor,
  };
  const container = {
    innerHTML: "",
    removeAttribute() {},
    setAttribute() {},
    querySelector: () => null,
  };
  const runButton = { disabled: false, textContent: "" };
  const liveButton = { disabled: false, textContent: "" };
  try {
    resetRenderCache();
    globalThis.document = {
      getElementById: (id) => {
        if (id === "benchmark-body") return container;
        if (id === "run-benchmark-btn") return runButton;
        if (id === "run-live-benchmark-btn") return liveButton;
        return null;
      },
    };
    state.benchmark = null;
    state.benchmarkAvailable = false;
    state.benchmarkError = "";
    state.benchmarkErrorKind = "";
    state.benchmarkSuite = "hermetic";
    state.actor = { id: "test-admin", name: "Test Admin", role: "admin", owner: true };
    globalThis.fetch = async () => errorResponse(503, "service unavailable");
    await loadBenchmark();
    assert.match(container.innerHTML, /Could not load benchmark: service unavailable/);

    state.benchmark = {
      id: "bench_old",
      benchmark: "hermetic",
      suite: "hermetic",
      version: "1",
      tools_source: "local",
      generated_at: "2026-01-01T00:00:00Z",
      methodology: "method",
      metrics: { task_pass_rate: 0.5 },
      tasks: [],
    };
    state.benchmarkAvailable = true;
    state.benchmarkError = "";
    state.benchmarkErrorKind = "";
    resetRenderCache();
    await runBenchmark();
    assert.match(container.innerHTML, /Could not run benchmark: service unavailable/);
    assert.match(container.innerHTML, /Stale result/);
    assert.match(container.innerHTML, /Task pass rate/);

    resetRenderCache();
    await runLiveBenchmark();
    assert.match(container.innerHTML, /Could not run live benchmark: service unavailable/);
    assert.match(container.innerHTML, /Stale result/);

    state.benchmark = null;
    state.benchmarkAvailable = false;
    state.benchmarkError = "";
    state.benchmarkErrorKind = "";
    resetRenderCache();
    await runBenchmark();
    assert.match(container.innerHTML, /Could not run benchmark: service unavailable/);
    assert.doesNotMatch(container.innerHTML, /Stale result/);
    renderBenchmark();
  } finally {
    globalThis.fetch = previousFetch;
    globalThis.document = previousDocument;
    Object.assign(state, {
      benchmark: snapshot.benchmark,
      benchmarkAvailable: snapshot.benchmarkAvailable,
      benchmarkError: snapshot.benchmarkError,
      benchmarkErrorKind: snapshot.benchmarkErrorKind,
      benchmarkSuite: snapshot.benchmarkSuite,
      actor: snapshot.actor,
    });
    resetRenderCache();
  }
});

test("loadProviders ignores stale modal responses", async () => {
  const previousFetch = globalThis.fetch;
  const snapshot = {
    providers: state.providers,
    providersError: state.providersError,
  };
  const pending = deferred();
  try {
    state.providers = { profiles: [{ id: "sentinel" }], default_profile: "sentinel", active_provider: null };
    state.providersError = "previous error";
    globalThis.fetch = () => pending.promise;
    const request = loadProviders({ isCurrent: () => false });
    pending.resolve(jsonResponse({
      profiles: [{ id: "stale", label: "Stale", kind: "openai", model: "m" }],
      default_profile: "stale",
      active_provider: null,
    }));
    const result = await request;
    assert.equal(result, null);
    assert.equal(state.providersError, "previous error");
    assert.equal(state.providers.profiles[0].id, "sentinel");
  } finally {
    globalThis.fetch = previousFetch;
    state.providers = snapshot.providers;
    state.providersError = snapshot.providersError;
  }
});

test("testProviderRequest ignores stale response after modal request changes", async () => {
  const previousFetch = globalThis.fetch;
  const previousDocument = globalThis.document;
  const previousWindow = globalThis.window;
  const snapshot = {
    modalMode: state.modalMode,
    modalRequestSeq: state._modalRequestSeq,
    providersTestResult: state.providersTestResult,
  };
  const pending = deferred();
  const box = {
    className: "",
    innerHTML: "",
    classList: { remove() {}, add() {} },
    scrollIntoView() {},
  };
  const button = { disabled: false };
  try {
    globalThis.window = { matchMedia: () => ({ matches: true }) };
    globalThis.document = {
      getElementById: (id) => {
        if (id === "modal-overlay") return { classList: { contains: () => false } };
        if (id === "provider-test-result") return box;
        return null;
      },
    };
    state.modalMode = "providers";
    state._modalRequestSeq = 20;
    state.providersTestResult = null;
    globalThis.fetch = () => pending.promise;
    const request = testProviderRequest({ profile_id: null }, "form test", button);
    assert.equal(state.providersTestResult.testing, true);
    state._modalRequestSeq = 21;
    const sentinel = { testing: false, label: "new modal" };
    state.providersTestResult = sentinel;
    box.innerHTML = "untouched";
    pending.resolve(jsonResponse({ ok: true, provider: "p", model: "m" }));
    await request;
    assert.equal(state.providersTestResult, sentinel);
    assert.equal(box.innerHTML, "untouched");
  } finally {
    globalThis.fetch = previousFetch;
    globalThis.document = previousDocument;
    globalThis.window = previousWindow;
    state.modalMode = snapshot.modalMode;
    state._modalRequestSeq = snapshot.modalRequestSeq;
    state.providersTestResult = snapshot.providersTestResult;
  }
});
