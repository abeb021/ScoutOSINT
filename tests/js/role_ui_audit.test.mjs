import test from "node:test";
import assert from "node:assert/strict";

import {
  actorRole,
  canWrite,
  isAdmin,
  isAnalyst,
  isViewer,
  readApiError,
  readOnlyMessage,
  resetRenderCache,
  state,
} from "../../src/scout/web/static/js/core.js";
import { mcpSandboxLabel } from "../../src/scout/web/static/js/modals.js";
import { nodeMeta } from "../../src/scout/web/static/js/map.js";
import { diagramIdentityStatusMarkup } from "../../src/scout/web/static/js/diagram.js";
import {
  loadBenchmark,
  selectBenchmarkResult,
} from "../../src/scout/web/static/js/benchmark.js";
import {
  watchlistChangeEntryMarkup,
  watchlistSkipMessage,
} from "../../src/scout/web/static/js/watchlists.js";

function jsonResponse(payload) {
  return {
    ok: true,
    status: 200,
    headers: { get: () => "application/json" },
    async json() { return payload; },
    async text() { return JSON.stringify(payload); },
  };
}

test("role helpers map actor roles to UI permissions", () => {
  const snapshot = state.actor;
  try {
    state.actor = null;
    assert.equal(actorRole(), "");
    assert.equal(isAdmin(), false);
    assert.equal(isAnalyst(), false);
    assert.equal(isViewer(), false);
    assert.equal(canWrite(), false);
    assert.match(readOnlyMessage(), /Role is unavailable/);

    state.actor = { id: "v1", name: "Viewer", role: "viewer" };
    assert.equal(isViewer(), true);
    assert.equal(isAnalyst(), false);
    assert.equal(isAdmin(), false);
    assert.equal(canWrite(), false);
    assert.equal(readOnlyMessage(), "Viewer role is read-only.");

    state.actor = { id: "a1", name: "Analyst", role: "analyst" };
    assert.equal(isViewer(), false);
    assert.equal(isAnalyst(), true);
    assert.equal(isAdmin(), false);
    assert.equal(canWrite(), true);

    state.actor = { id: "admin", name: "Owner", role: "admin", owner: true };
    assert.equal(isAnalyst(), true);
    assert.equal(isAdmin(), true);
    assert.equal(canWrite(), true);
  } finally {
    state.actor = snapshot;
  }
});

test("readApiError extracts backend detail from JSON and plain responses", async () => {
  const jsonDetail = await readApiError({
    ok: false,
    status: 403,
    async text() { return JSON.stringify({ detail: "requires analyst role" }); },
  });
  assert.equal(jsonDetail, "requires analyst role");
  const plainDetail = await readApiError({
    ok: false,
    status: 500,
    async text() { return "server exploded"; },
  });
  assert.equal(plainDetail, "server exploded");
  const fallback = await readApiError({
    ok: false,
    status: 503,
    async text() { throw new Error("body unavailable"); },
  });
  assert.equal(fallback, "HTTP 503");
});

test("status helpers humanize labels and only pill exceptions", () => {
  assert.equal(
    nodeMeta({ kind: "finding", status: "needs_review", evidence_ids: ["e1"] }),
    "Needs review, 1 evidence"
  );
  assert.equal(nodeMeta({ kind: "question", status: "open" }), "");
  assert.equal(nodeMeta({ kind: "hypothesis", status: "open" }), "");
  assert.equal(nodeMeta({ kind: "gap", status: "open" }), "");
  assert.equal(nodeMeta({ kind: "entity", status: "open" }), "Open");
  assert.equal(
    diagramIdentityStatusMarkup({ status: "confirmed" }),
    '<span class="muted small identity-status-pill status-confirmed">Confirmed</span>'
  );
  assert.equal(
    diagramIdentityStatusMarkup({ status: "excluded" }),
    '<span class="pill identity-status-pill status-excluded">Excluded</span>'
  );
  const changed = watchlistChangeEntryMarkup("finding", {
    id: "fnd_1",
    before: { status: "needs_review" },
    after: { status: "confirmed" },
  }, "changed");
  assert.match(changed, /Status changed from Needs review to Confirmed/);
  assert.doesNotMatch(changed, /needs_review/);
  const added = watchlistChangeEntryMarkup("finding", {
    id: "fnd_2",
    claim: "Claim",
    status: "needs_review",
  }, "added");
  assert.match(added, /status Needs review/);
  assert.doesNotMatch(added, /needs_review/);
  assert.equal(
    watchlistSkipMessage("active_run"),
    "A check is already active for this watchlist."
  );
  const unknownSkip = watchlistSkipMessage("some_internal_reason");
  assert.equal(unknownSkip, "Watchlist check skipped.");
  assert.doesNotMatch(unknownSkip, /some_internal_reason/);
});

test("MCP sandbox labels keep raw values and use friendly text", () => {
  assert.equal(mcpSandboxLabel("direct"), "No sandbox (host)");
  assert.equal(mcpSandboxLabel("bubblewrap"), "Bubblewrap sandbox (recommended)");
  assert.equal(mcpSandboxLabel("docker"), "Docker container");
  assert.equal(mcpSandboxLabel("custom"), "custom");
});

test("benchmark selection picks newest result and honors tie preference", () => {
  const hermetic = {
    available: true,
    suite: "hermetic",
    generated_at: "2026-01-01T10:00:00Z",
    benchmark: "hermetic",
  };
  const live = {
    available: true,
    suite: "live-web",
    generated_at: "2026-01-01T12:00:00Z",
    benchmark: "live",
  };
  assert.equal(selectBenchmarkResult(hermetic, live).suite, "live");
  assert.equal(selectBenchmarkResult(live, hermetic).suite, "hermetic");
  assert.equal(selectBenchmarkResult({ available: false }, live).suite, "live");
  assert.equal(selectBenchmarkResult({ available: false }, { available: false }), null);
  const tiedHermetic = { ...hermetic, generated_at: live.generated_at };
  assert.equal(selectBenchmarkResult(tiedHermetic, live, "hermetic").suite, "hermetic");
  assert.equal(selectBenchmarkResult(tiedHermetic, live, "live").suite, "live");
});

test("loadBenchmark fetches both suites and displays the newer saved result", async () => {
  const previousFetch = globalThis.fetch;
  const previousDocument = globalThis.document;
  const snapshot = {
    benchmark: state.benchmark,
    benchmarkAvailable: state.benchmarkAvailable,
    benchmarkError: state.benchmarkError,
    benchmarkErrorKind: state.benchmarkErrorKind,
    benchmarkSuite: state.benchmarkSuite,
  };
  const urls = [];
  const container = {
    innerHTML: "",
    removeAttribute() {},
    setAttribute() {},
    querySelector: () => null,
  };
  try {
    resetRenderCache();
    globalThis.document = {
      getElementById: (id) => (id === "benchmark-body" ? container : null),
    };
    state.benchmark = null;
    state.benchmarkAvailable = false;
    state.benchmarkError = "";
    state.benchmarkErrorKind = "";
    state.benchmarkSuite = "hermetic";
    globalThis.fetch = async (url) => {
      urls.push(String(url));
      if (String(url).includes("/api/benchmarks/live/latest")) {
        return jsonResponse({
          available: true,
          suite: "live-web",
          benchmark: "live",
          version: "1",
          generated_at: "2026-02-01T00:00:00Z",
          metrics: {},
          tasks: [],
        });
      }
      return jsonResponse({
        available: true,
        suite: "hermetic",
        benchmark: "hermetic",
        version: "1",
        generated_at: "2026-01-01T00:00:00Z",
        metrics: {},
        tasks: [],
      });
    };
    await loadBenchmark();
    assert.deepEqual(
      [...urls].sort(),
      ["/api/benchmarks/latest", "/api/benchmarks/live/latest"]
    );
    assert.equal(state.benchmarkAvailable, true);
    assert.equal(state.benchmark.suite, "live-web");
    assert.equal(state.benchmarkSuite, "live");
  } finally {
    globalThis.fetch = previousFetch;
    globalThis.document = previousDocument;
    Object.assign(state, snapshot);
    resetRenderCache();
  }
});
