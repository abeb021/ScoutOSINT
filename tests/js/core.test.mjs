import test from "node:test";
import assert from "node:assert/strict";

import {
  esc,
  icon,
  safeUrl,
  externalAnchor,
  fmtTime,
  prefersReducedMotion,
  isEditableTarget,
  routeDecodeSegment,
  routeEncodeSegment,
  parseAppRoute,
  routeUrlForState,
  state,
  isRenderUnchanged,
  resetRenderCache,
  mediaProxyUrl,
  loadProxiedMediaUrl,
  PROXIED_MEDIA_CACHE,
} from "../../src/scout/web/static/js/core.js";

test("esc escapes markup and attribute characters", () => {
  assert.equal(esc(`<a href="x">'&`), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;");
  assert.equal(esc(null), "");
  assert.equal(esc(42), "42");
});

test("icon builds a sprite reference with escaped class names", () => {
  assert.match(icon("search"), /href="#i-search"/);
  assert.match(icon("search", "a\"b"), /class="icon a&quot;b"/);
});

test("safeUrl allows only http and https", () => {
  assert.equal(safeUrl("https://example.org/a?b=1"), "https://example.org/a?b=1");
  assert.equal(safeUrl("http://example.org/"), "http://example.org/");
  assert.equal(safeUrl("javascript:alert(1)"), "");
  assert.equal(safeUrl("data:text/html,<b>x</b>"), "");
  assert.equal(safeUrl("  "), "");
});

test("externalAnchor falls back to escaped text for unsafe URLs", () => {
  const link = externalAnchor("https://example.org/x?a=1&b=2", "Open");
  assert.match(link, /target="_blank" rel="noopener noreferrer"/);
  assert.match(link, /href="https:\/\/example\.org\/x\?a=1&amp;b=2"/);
  const plain = externalAnchor("javascript:alert(1)", "<script>");
  assert.equal(plain, '<span class="link-plain ">&lt;script&gt;</span>');
});

test("fmtTime formats dates and tolerates empty or invalid values", () => {
  assert.equal(fmtTime(""), "—");
  assert.equal(fmtTime(null), "—");
  assert.equal(fmtTime("not-a-date"), "not-a-date");
  assert.equal(typeof fmtTime("2026-01-02T03:04:05Z"), "string");
  assert.notEqual(fmtTime("2026-01-02T03:04:05Z"), "not-a-date");
});

test("prefersReducedMotion reads the media query safely", () => {
  const previous = globalThis.window;
  try {
    globalThis.window = { matchMedia: () => ({ matches: true }) };
    assert.equal(prefersReducedMotion(), true);
    globalThis.window = { matchMedia: () => ({ matches: false }) };
    assert.equal(prefersReducedMotion(), false);
    globalThis.window = {};
    assert.equal(prefersReducedMotion(), false);
  } finally {
    globalThis.window = previous;
  }
});

test("isEditableTarget identifies form fields and contenteditable nodes", () => {
  assert.equal(isEditableTarget({ tagName: "INPUT" }), true);
  assert.equal(isEditableTarget({ tagName: "textarea" }), true);
  assert.equal(isEditableTarget({ tagName: "SELECT" }), true);
  assert.equal(isEditableTarget({ tagName: "DIV", isContentEditable: true }), true);
  assert.equal(isEditableTarget({ tagName: "BUTTON" }), false);
  assert.equal(isEditableTarget(null), false);
});

test("route segment encode/decode rejects unsafe and empty segments", () => {
  assert.equal(routeEncodeSegment("case_123"), "case_123");
  assert.equal(routeEncodeSegment("../evil"), "");
  assert.equal(routeEncodeSegment(""), "");
  assert.equal(routeDecodeSegment("case_123"), "case_123");
  assert.equal(routeDecodeSegment("%2e%2e"), null);
  assert.equal(routeDecodeSegment(null), null);
});

test("parseAppRoute handles new, case, artifact, evidence, run, watchlist and search routes", () => {
  assert.deepEqual(parseAppRoute({ pathname: "/", search: "" }), { kind: "new", malformed: false });
  assert.deepEqual(parseAppRoute({ pathname: "/cases/case_1", search: "" }), {
    kind: "case",
    caseId: "case_1",
    tab: null,
    evidenceId: null,
    runId: null,
    malformed: false,
  });
  const artifact = parseAppRoute({ pathname: "/cases/case_1/artifacts/map", search: "" });
  assert.equal(artifact.kind, "case");
  assert.equal(artifact.tab, "map");
  assert.equal(parseAppRoute({ pathname: "/cases/case_1/artifacts/nope", search: "" }).malformed, true);
  const evidence = parseAppRoute({ pathname: "/cases/case_1/evidence/ev_1", search: "" });
  assert.equal(evidence.tab, "evidence");
  assert.equal(evidence.evidenceId, "ev_1");
  const run = parseAppRoute({ pathname: "/cases/case_1/runs/run_1", search: "" });
  assert.equal(run.tab, "runs");
  assert.equal(run.runId, "run_1");
  assert.equal(parseAppRoute({ pathname: "/watchlists", search: "" }).kind, "watchlists");
  const watchlist = parseAppRoute({ pathname: "/watchlists/wl_1", search: "" });
  assert.equal(watchlist.kind, "watchlists");
  assert.equal(watchlist.watchlistId, "wl_1");
  const search = parseAppRoute({ pathname: "/search", search: "?q=alice" });
  assert.equal(search.kind, "search");
  assert.equal(search.query, "alice");
  assert.equal(parseAppRoute("https://localhost/cases/case_2").caseId, "case_2");
  assert.equal(parseAppRoute({ pathname: "/unknown", search: "" }).malformed, true);
});

test("routeUrlForState reflects case, artifacts, evidence, run, search and watchlists state", () => {
  const snapshot = {
    searchOpen: state.searchOpen,
    searchQuery: state.searchQuery,
    watchlistsOpen: state.watchlistsOpen,
    watchlistRouteId: state.watchlistRouteId,
    activeCaseId: state.activeCaseId,
    activeTab: state.activeTab,
    artifactsOpen: state.artifactsOpen,
    selectedEvidenceId: state.selectedEvidenceId,
    selectedRunId: state.selectedRunId,
    replay: state.replay,
  };
  try {
    state.searchOpen = false;
    state.watchlistsOpen = false;
    state.watchlistsOpen = true;
    state.watchlistRouteId = "wl_1";
    assert.equal(routeUrlForState(), "/watchlists/wl_1");
    state.watchlistsOpen = false;
    state.watchlistsOpen = true;
    state.watchlistRouteId = null;
    assert.equal(routeUrlForState(), "/watchlists");
    state.watchlistsOpen = false;
    state.activeCaseId = "case_1";
    state.artifactsOpen = false;
    assert.equal(routeUrlForState(), "/cases/case_1");
    state.artifactsOpen = true;
    state.activeTab = "map";
    assert.equal(routeUrlForState(), "/cases/case_1/artifacts/map");
    state.activeTab = "evidence";
    state.selectedEvidenceId = "ev_1";
    assert.equal(routeUrlForState(), "/cases/case_1/evidence/ev_1");
    state.activeTab = "runs";
    state.selectedRunId = "run_1";
    state.replay = { run_id: "run_1" };
    assert.equal(routeUrlForState(), "/cases/case_1/runs/run_1");
    state.activeCaseId = null;
    state.artifactsOpen = false;
    state.searchOpen = true;
    state.searchQuery = "alice";
    assert.equal(routeUrlForState(), "/search?q=alice");
  } finally {
    Object.assign(state, snapshot);
    resetRenderCache();
  }
});

test("isRenderUnchanged caches by case and signature", () => {
  const previousCase = state.activeCaseId;
  try {
    state.activeCaseId = "case_a";
    resetRenderCache();
    assert.equal(isRenderUnchanged("panel", "one"), false);
    assert.equal(isRenderUnchanged("panel", "one"), true);
    assert.equal(isRenderUnchanged("panel", "two"), false);
    state.activeCaseId = "case_b";
    assert.equal(isRenderUnchanged("panel", "two"), false);
    assert.equal(isRenderUnchanged("panel", "two"), true);
  } finally {
    state.activeCaseId = previousCase;
    resetRenderCache();
  }
});

test("mediaProxyUrl includes encoded active case context and rejects unsafe URLs", () => {
  const previousCase = state.activeCaseId;
  try {
    state.activeCaseId = null;
    assert.equal(
      mediaProxyUrl("https://cdn.example.org/a.png"),
      "/api/media?url=https%3A%2F%2Fcdn.example.org%2Fa.png",
    );
    assert.equal(mediaProxyUrl("javascript:alert(1)"), "");
    state.activeCaseId = "case_1";
    assert.equal(
      mediaProxyUrl("https://cdn.example.org/a.png"),
      "/api/media?url=https%3A%2F%2Fcdn.example.org%2Fa.png&case_id=case_1",
    );
    const injected = mediaProxyUrl("https://cdn.example.org/a.png", "case&x=1");
    assert.match(injected, /&case_id=case%26x%3D1$/);
    assert.ok(!injected.includes("token"));
  } finally {
    state.activeCaseId = previousCase;
  }
});

test("loadProxiedMediaUrl scopes cache and request by active case", async () => {
  const previousCase = state.activeCaseId;
  const previousFetch = globalThis.fetch;
  const previousCreate = URL.createObjectURL;
  const previousRevoke = URL.revokeObjectURL;
  const previousEntries = [...PROXIED_MEDIA_CACHE.entries()];
  PROXIED_MEDIA_CACHE.clear();
  const calls = [];
  let sequence = 0;
  URL.createObjectURL = () => `blob:media-${++sequence}`;
  URL.revokeObjectURL = () => {};
  globalThis.fetch = async (url, options = {}) => {
    calls.push({ url: String(url), options });
    return {
      ok: true,
      status: 200,
      async blob() {
        return { type: "image/png" };
      },
    };
  };
  try {
    const href = "https://cdn.example.org/shared.png";
    state.activeCaseId = "case_a";
    assert.equal(await loadProxiedMediaUrl(href), "blob:media-1");
    assert.equal(await loadProxiedMediaUrl(href), "blob:media-1");
    assert.equal(calls.length, 1);
    assert.match(calls[0].url, /\?url=.*&case_id=case_a$/);
    assert.equal(calls[0].options.headers["X-Scout-Token"], "");
    assert.ok(!calls[0].url.includes("token"));

    state.activeCaseId = "case_b";
    assert.equal(await loadProxiedMediaUrl(href), "blob:media-2");
    assert.equal(calls.length, 2);
    assert.match(calls[1].url, /\?url=.*&case_id=case_b$/);

    state.activeCaseId = null;
    assert.equal(await loadProxiedMediaUrl(href), "blob:media-3");
    assert.equal(calls.length, 3);
    assert.ok(!calls[2].url.includes("case_id="));
  } finally {
    globalThis.fetch = previousFetch;
    state.activeCaseId = previousCase;
    if (previousCreate === undefined) delete URL.createObjectURL;
    else URL.createObjectURL = previousCreate;
    if (previousRevoke === undefined) delete URL.revokeObjectURL;
    else URL.revokeObjectURL = previousRevoke;
    PROXIED_MEDIA_CACHE.clear();
    previousEntries.forEach(([key, value]) => PROXIED_MEDIA_CACHE.set(key, value));
  }
});
