import test from "node:test";
import assert from "node:assert/strict";

import {
  createSingleFlight,
  eventDataDirtyFlags,
  isRenderUnchanged,
  mergeEventLists,
  renderSignature,
  resetRenderCache,
  resetThemeColorCache,
  signatureHash,
  state,
  stripVolatileFields,
  themeColor,
} from "../../src/scout/web/static/js/core.js";
import { buildEdgeAdjacency, mapRenderSignature } from "../../src/scout/web/static/js/map.js";
import { diagramUi, resolveDiagramPositions } from "../../src/scout/web/static/js/diagram.js";

test("stripVolatileFields and renderSignature ignore generated_at", () => {
  const first = {
    case_id: "case_1",
    generated_at: "2026-01-01T00:00:00Z",
    summary: { entities: 2 },
    timeline: [{ id: "t1", generated_at: "2026-01-01T00:00:00Z", label: "A" }],
  };
  const second = {
    ...first,
    generated_at: "2026-02-02T12:00:00Z",
    timeline: [{ ...first.timeline[0], generated_at: "2026-02-02T12:00:00Z" }],
  };
  const stripped = stripVolatileFields(first);
  assert.equal("generated_at" in stripped, false);
  assert.equal("generated_at" in stripped.timeline[0], false);
  assert.equal("generated_at" in first, true);
  assert.equal(renderSignature(first), renderSignature(second));
  assert.notEqual(renderSignature(first), renderSignature({ ...second, summary: { entities: 3 } }));
  assert.notEqual(signatureHash("a"), signatureHash("b"));
  assert.equal(signatureHash("alpha"), signatureHash("alpha"));
});

test("isRenderUnchanged preserves cached DOM decision when only timestamp changes", () => {
  const previousCase = state.activeCaseId;
  try {
    state.activeCaseId = "case_sig";
    resetRenderCache();
    const first = renderSignature([true, { summary: { entities: 1 }, generated_at: "t1" }]);
    const second = renderSignature([true, { summary: { entities: 1 }, generated_at: "t2" }]);
    assert.equal(isRenderUnchanged("dossier", first), false);
    assert.equal(isRenderUnchanged("dossier", second), true);
  } finally {
    state.activeCaseId = previousCase;
    resetRenderCache();
  }
});

test("createSingleFlight coalesces overlapping calls into one trailing rerun", async () => {
  const calls = [];
  const pending = [];
  const flight = createSingleFlight((args) => {
    calls.push(args);
    return new Promise((resolve) => {
      pending.push(resolve);
    });
  });
  const p1 = flight.run({ caseId: "c1", value: 1 });
  const p2 = flight.run({ caseId: "c1", value: 2 });
  const p3 = flight.run({ caseId: "c1", value: 3 });
  assert.deepEqual(calls, [{ caseId: "c1", value: 1 }]);
  assert.equal(flight.isRunning(), true);
  assert.equal(flight.pendingCount(), 1);
  pending[0]("first");
  assert.equal(await p1, "first");
  assert.deepEqual(calls, [
    { caseId: "c1", value: 1 },
    { caseId: "c1", value: 3 },
  ]);
  pending[1]("second");
  assert.equal(await p2, "second");
  assert.equal(await p3, "second");
  assert.equal(flight.isRunning(), false);
  assert.equal(flight.pendingCount(), 0);
});

test("createSingleFlight merges trailing arguments", async () => {
  const calls = [];
  const flight = createSingleFlight(async (args) => {
    calls.push(args);
    return args.silent;
  }, {
    mergeArgs: (previous, next) => ({ ...next, silent: Boolean(previous.silent && next.silent) }),
  });
  const p1 = flight.run({ silent: true });
  const p2 = flight.run({ silent: true });
  const p3 = flight.run({ silent: false });
  assert.equal(await p1, true);
  assert.equal(await p2, false);
  assert.equal(await p3, false);
  assert.deepEqual(calls, [{ silent: true }, { silent: false }]);
});

test("mergeEventLists deduplicates and sorts by sequence", () => {
  const merged = mergeEventLists(
    [{ seq: 2, type: "b" }, { seq: 1, type: "a" }],
    [{ seq: 3, type: "c" }, { seq: 2, type: "b2" }]
  );
  assert.deepEqual(merged.map((event) => event.seq), [1, 2, 3]);
  assert.equal(merged[1].type, "b2");
  assert.equal(mergeEventLists([{ seq: 1 }], []).length, 1);
});

test("eventDataDirtyFlags maps events to affected data slices", () => {
  const nodeAdded = eventDataDirtyFlags("node_added");
  assert.ok(nodeAdded.includes("map"));
  assert.ok(nodeAdded.includes("identity"));
  assert.ok(nodeAdded.includes("dossier"));
  assert.ok(nodeAdded.includes("diagram"));
  assert.equal(nodeAdded.includes("evidence"), false);
  assert.equal(nodeAdded.includes("approvals"), false);
  assert.deepEqual(eventDataDirtyFlags("user_message"), []);
  const evidence = eventDataDirtyFlags("evidence_stored");
  assert.deepEqual([...evidence].sort(), ["dossier", "evidence"]);
  const unknown = eventDataDirtyFlags("future_event_type");
  assert.ok(unknown.includes("map"));
  assert.ok(unknown.includes("runs"));
});

test("themeColor caches per theme and invalidates on theme change", () => {
  const previousDocument = globalThis.document;
  const previousGetComputedStyle = globalThis.getComputedStyle;
  let theme = "dark";
  let reads = 0;
  try {
    globalThis.document = {
      documentElement: {
        getAttribute: (name) => (name === "data-theme" ? theme : null),
      },
    };
    globalThis.getComputedStyle = () => ({
      getPropertyValue: (token) => {
        reads += 1;
        return token === "--accent" ? (theme === "dark" ? "#f00" : "#0f0") : "";
      },
    });
    resetThemeColorCache();
    assert.equal(themeColor("--accent", "#abc"), "#f00");
    assert.equal(themeColor("--accent", "#abc"), "#f00");
    assert.equal(reads, 1);
    assert.equal(themeColor("--missing", "#abc"), "#abc");
    assert.equal(themeColor("--missing", "#abc"), "#abc");
    assert.equal(reads, 2);
    theme = "light";
    assert.equal(themeColor("--accent", "#abc"), "#0f0");
    assert.equal(reads, 3);
    resetThemeColorCache();
    assert.equal(themeColor("--accent", "#abc"), "#0f0");
    assert.equal(reads, 4);
  } finally {
    resetThemeColorCache();
    globalThis.document = previousDocument;
    globalThis.getComputedStyle = previousGetComputedStyle;
  }
});

test("mapRenderSignature stays compact and changes on meaningful fields", () => {
  const map = {
    nodes: [{ id: "n1", kind: "entity", name: "Alice", status: "confirmed", attributes: { huge: "x".repeat(500) } }],
    edges: [{ id: "e1", kind: "same_as", source_id: "n1", target_id: "n2", same_as_status: "candidate" }],
  };
  const first = mapRenderSignature(map, "board", "dark", [{ id: "ev1", source_url: "https://example.org" }]);
  const same = mapRenderSignature({ ...map, generated_at: "t2" }, "board", "dark", [{ id: "ev1", source_url: "https://example.org" }]);
  assert.equal(first, same);
  const changedName = mapRenderSignature({ ...map, nodes: [{ ...map.nodes[0], name: "Alicia" }] }, "board", "dark", []);
  assert.notEqual(first, changedName);
  assert.notEqual(first, mapRenderSignature(map, "graph", "dark", []));
  assert.notEqual(first, mapRenderSignature(map, "board", "light", []));
  assert.equal(first.includes("x".repeat(20)), false);
});

test("buildEdgeAdjacency indexes edges per node in one pass", () => {
  const edges = [
    { id: "e1", source_id: "a", target_id: "b", kind: "same_as" },
    { id: "e2", source_id: "b", target_id: "c", kind: "related_to" },
    { id: "e3", source_id: "a", target_id: "a", kind: "has_photo" },
  ];
  const adjacency = buildEdgeAdjacency(edges);
  assert.deepEqual(adjacency.get("a").map((edge) => edge.id), ["e1", "e3"]);
  assert.deepEqual(adjacency.get("b").map((edge) => edge.id), ["e1", "e2"]);
  assert.deepEqual(adjacency.get("c").map((edge) => edge.id), ["e2"]);
});

test("resolveDiagramPositions preserves cached positions when a node arrives", () => {
  const previousWindow = globalThis.window;
  const previousCase = state.activeCaseId;
  const previousPositions = diagramUi.positions;
  const previousCaseId = diagramUi.caseId;
  const storage = new Map();
  try {
    globalThis.window = {
      localStorage: {
        getItem: (key) => (storage.has(key) ? storage.get(key) : null),
        setItem: (key, value) => storage.set(key, String(value)),
        removeItem: (key) => storage.delete(key),
      },
    };
    state.activeCaseId = "case_layout";
    diagramUi.caseId = "case_layout";
    diagramUi.positions = null;
    const chart = {
      nodes: [{ id: "n1", entity_type: "person" }, { id: "n2", entity_type: "username" }],
      edges: [{ id: "e1", source_id: "n1", target_id: "n2", kind: "same_as" }],
    };
    const first = resolveDiagramPositions(chart);
    const firstPositions = { ...first.positions };
    const expanded = {
      nodes: [...chart.nodes, { id: "n3", entity_type: "email" }],
      edges: [...chart.edges, { id: "e2", source_id: "n2", target_id: "n3", kind: "related_to" }],
    };
    const second = resolveDiagramPositions(expanded);
    assert.deepEqual(second.positions.n1, firstPositions.n1);
    assert.deepEqual(second.positions.n2, firstPositions.n2);
    assert.equal(Number.isFinite(second.positions.n3.x), true);
    assert.equal(Number.isFinite(second.positions.n3.y), true);
    storage.clear();
    diagramUi.positions = null;
    const saved = { n1: { x: 120, y: 140 }, n2: { x: 420, y: 140 } };
    storage.set(`scout.diagram.positions.case_layout`, JSON.stringify(saved));
    const third = resolveDiagramPositions(expanded);
    assert.deepEqual(third.positions.n1, saved.n1);
    assert.deepEqual(third.positions.n2, saved.n2);
  } finally {
    state.activeCaseId = previousCase;
    diagramUi.positions = previousPositions;
    diagramUi.caseId = previousCaseId;
    globalThis.window = previousWindow;
  }
});
