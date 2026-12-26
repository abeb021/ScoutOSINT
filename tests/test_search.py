from __future__ import annotations

import json
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from scout import cli
from scout import search as search_mod
from scout.api.app import create_app
from scout.domain.attachment import AttachmentRecord
from scout.domain.base import Actor, new_id, utc_now
from scout.domain.events import EventType
from scout.domain.evidence import EvidenceRecord
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.sdk import ScoutClient

HEADERS = {"X-Scout-Token": "test-token"}
CASE_PAYLOAD = {
    "title": "Nebula Search Case",
    "question": "Which profiles belong to @demo?",
    "selector": "@demo",
    "scope": "Synthetic fixture only",
    "authorization": "Synthetic fixture data",
}


@contextmanager
def make_client(tmp_path: Path) -> Iterator[TestClient]:
    service = ScoutService(
        data_dir=tmp_path / f"search-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    client = TestClient(create_app(service))
    try:
        yield client
    finally:
        client.close()
        service.close()


def _wait_run(client: TestClient, case_id: str, run_id: str) -> dict[str, Any]:
    import time

    deadline = time.time() + 10
    while time.time() < deadline:
        response = client.get(f"/api/cases/{case_id}/runs/{run_id}", headers=HEADERS)
        body: dict[str, Any] = response.json()
        if body["status"] in {
            "completed",
            "failed",
            "cancelled",
            "awaiting_approval",
            "paused",
        }:
            return body
        time.sleep(0.05)
    raise AssertionError("run did not settle")


def _seed_searchable_case(client: TestClient) -> tuple[str, str]:
    case = client.post("/api/cases", headers=HEADERS, json=CASE_PAYLOAD).json()
    case_id = str(case["id"])
    started = client.post(
        f"/api/cases/{case_id}/runs",
        headers=HEADERS,
        json={"mode": "restricted", "max_steps": 8},
    )
    run = _wait_run(client, case_id, started.json()["id"])
    assert run["status"] == "completed"

    entity_response = client.post(
        f"/api/cases/{case_id}/entities",
        headers=HEADERS,
        json={"name": "Nebula Entity", "entity_type": "username"},
    )
    assert entity_response.status_code == 200
    entity_id = entity_response.json()["node"]["id"]
    research_map = client.get(f"/api/cases/{case_id}/map", headers=HEADERS).json()
    question = next(node for node in research_map["nodes"] if node["kind"] == "question")
    relationship = client.post(
        f"/api/cases/{case_id}/relationships",
        headers=HEADERS,
        json={
            "source_id": question["id"],
            "target_id": entity_id,
            "kind": "related_to",
            "note": "Nebula edge note",
        },
    )
    assert relationship.status_code == 200

    service_obj: ScoutService = client.app.state.service  # type: ignore[attr-defined]
    store = service_obj.manager.get_store(case_id)
    sha256, size_bytes, blob_ref = store.blobs.put(b"prefix needle-in-raw-evidence-payload suffix")
    record = EvidenceRecord(
        id=new_id("evi"),
        case_id=case_id,
        source_url="fixture://evidence-source",
        retrieved_at=utc_now(),
        content_type="text/plain",
        sha256=sha256,
        size_bytes=size_bytes,
        blob_ref=blob_ref,
        tool_call_id=new_id("call"),
        tool_inputs={"query": "needle-meta-input"},
        parser_version="test@1",
    )
    store.append_event(
        EventType.EVIDENCE_STORED,
        Actor.SYSTEM,
        {"record": record.model_dump(mode="json")},
    )
    store.append_event(
        EventType.REPORT_GENERATED,
        Actor.AGENT,
        {
            "report_id": "rep_nebula",
            "summary": "Nebula report summary",
            "stop_reason": "manual",
        },
    )
    store.append_event(
        EventType.USER_MESSAGE,
        Actor.ANALYST,
        {"content": "Nebula event payload"},
    )
    return case_id, record.id


def _baseline_search_case(
    case: Any,
    store: Any,
    *,
    query: str,
    query_lower: str,
    top: Any,
) -> None:
    """Reference implementation matching the pre-cache search semantics."""

    case_text = "\n".join([case.title, case.question, case.selector])
    if query_lower in case_text.lower():
        if query_lower in case.title.lower():
            snippet_source = case.title
        elif query_lower in case.question.lower():
            snippet_source = case.question
        else:
            snippet_source = case.selector
        top.add(
            search_mod._base_result(
                kind="case",
                identifier=case.id,
                case_id=case.id,
                title=case.title,
                snippet=search_mod._snippet(snippet_source, query),
                score=search_mod._score_text(case.title, case_text, query_lower),
                ref=f"/api/cases/{case.id}",
            )
        )

    research_map = store.get_map(case.id)
    for node in research_map.nodes:
        node_data = node.model_dump(mode="json")
        node_text = search_mod._flatten_text(node_data)
        if query_lower not in node_text.lower():
            continue
        title = search_mod._node_title(node, node_data)
        top.add(
            search_mod._base_result(
                kind="node",
                identifier=node.id,
                case_id=case.id,
                title=title,
                snippet=search_mod._snippet(node_text, query),
                score=search_mod._score_text(title, node_text, query_lower),
                ref=str(node_data.get("kind") or "node"),
            )
        )

    for edge in research_map.edges:
        edge_data = edge.model_dump(mode="json")
        edge_text = search_mod._flatten_text(edge_data)
        if query_lower not in edge_text.lower():
            continue
        title = search_mod._edge_title(edge)
        top.add(
            search_mod._base_result(
                kind="edge",
                identifier=edge.id,
                case_id=case.id,
                title=title,
                snippet=search_mod._snippet(edge_text, query),
                score=search_mod._score_text(title, edge_text, query_lower),
                ref=edge.kind.value,
            )
        )

    for record in store.list_evidence():
        metadata_text = search_mod._flatten_text(record.model_dump(mode="json"))
        raw_text = search_mod._read_evidence_prefix(store, record)
        combined = f"{metadata_text}\n{raw_text}" if raw_text else metadata_text
        if query_lower not in combined.lower():
            continue
        snippet_source = raw_text if raw_text and query_lower in raw_text.lower() else metadata_text
        top.add(
            search_mod._base_result(
                kind="evidence",
                identifier=record.id,
                case_id=case.id,
                title=record.source_url,
                snippet=search_mod._snippet(snippet_source, query),
                score=search_mod._score_text(record.source_url, combined, query_lower),
                ref=record.source_url,
            )
        )

    for event in store.iter_events(batch_size=search_mod.EVENT_SCAN_BATCH_SIZE):
        payload_text = search_mod._flatten_text(event.payload)
        if event.type is EventType.REPORT_GENERATED:
            raw_report_id = event.payload.get("report_id")
            report_id = str(raw_report_id) if raw_report_id else event.id
            title = f"Report {report_id}"
            body_text = f"{event.type.value}\n{payload_text}"
            if query_lower not in f"{title}\n{body_text}".lower():
                continue
            snippet_source = payload_text if query_lower in payload_text.lower() else title
            top.add(
                search_mod._base_result(
                    kind="report",
                    identifier=report_id,
                    case_id=case.id,
                    title=title,
                    snippet=search_mod._snippet(snippet_source, query),
                    score=search_mod._score_text(title, body_text, query_lower),
                    seq=event.seq,
                    ref=EventType.REPORT_GENERATED.value,
                )
            )
            continue
        body_text = f"{event.type.value}\n{payload_text}"
        if query_lower not in body_text.lower():
            continue
        snippet_source = payload_text if query_lower in payload_text.lower() else event.type.value
        top.add(
            search_mod._base_result(
                kind="event",
                identifier=event.id,
                case_id=case.id,
                title=event.type.value,
                snippet=search_mod._snippet(snippet_source, query),
                score=search_mod._score_text(event.type.value, body_text, query_lower),
                seq=event.seq,
                ref=event.type.value,
            )
        )


def _baseline_search(
    manager: Any,
    *,
    query: str,
    case_id: str | None = None,
    limit: int = 30,
    offset: int = 0,
) -> dict[str, Any]:
    cleaned = query.strip()
    query_lower = cleaned.lower()
    top = search_mod._TopResults(keep=offset + limit)
    if case_id is not None:
        store = manager.get_store(case_id)
        pairs = [(store.get_case(), store)]
    else:
        pairs = []
        for case in manager.list_cases():
            try:
                store = manager.get_store(case.id)
            except KeyError:
                continue
            pairs.append((case, store))
    for case, store in pairs:
        _baseline_search_case(case, store, query=cleaned, query_lower=query_lower, top=top)
    return {
        "query": cleaned,
        "case_id": case_id,
        "total": top.total,
        "results": top.page(offset=offset, limit=limit),
    }


def test_search_api_kinds_pagination_and_validation(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        assert client.get("/api/search?q=Nebula", headers={}).status_code == 401
        case_id, evidence_id = _seed_searchable_case(client)

        response = client.get(
            f"/api/search?q=Nebula&case_id={case_id}&limit=100",
            headers=HEADERS,
        )
        assert response.status_code == 200
        body = response.json()
        assert body["query"] == "Nebula"
        assert body["case_id"] == case_id
        assert body["total"] >= 5
        assert len(body["results"]) <= 100
        kinds = {item["kind"] for item in body["results"]}
        assert {"case", "node", "edge", "event", "report"}.issubset(kinds)
        for item in body["results"]:
            assert item["case_id"] == case_id
            assert {"kind", "id", "case_id", "title", "snippet", "score"}.issubset(item)
            assert isinstance(item["title"], str)
            assert isinstance(item["snippet"], str)
        report = next(item for item in body["results"] if item["kind"] == "report")
        assert report["id"] == "rep_nebula"
        assert report["seq"] is not None

        repeated = client.get(
            f"/api/search?q=Nebula&case_id={case_id}&limit=100",
            headers=HEADERS,
        )
        assert repeated.json() == body

        page1 = client.get(
            f"/api/search?q=Nebula&case_id={case_id}&limit=2&offset=0",
            headers=HEADERS,
        ).json()
        page2 = client.get(
            f"/api/search?q=Nebula&case_id={case_id}&limit=2&offset=2",
            headers=HEADERS,
        ).json()
        assert page1["total"] == page2["total"] == body["total"]
        assert len(page1["results"]) == 2
        assert page1["results"] + page2["results"] == body["results"][:4]

        evidence = client.get(
            f"/api/search?q=needle-in-raw&case_id={case_id}",
            headers=HEADERS,
        ).json()
        evidence_hit = next(
            item
            for item in evidence["results"]
            if item["kind"] == "evidence" and item["id"] == evidence_id
        )
        assert "needle-in-raw-evidence-payload" in evidence_hit["snippet"]

        meta_evidence = client.get(
            f"/api/search?q=needle-meta-input&case_id={case_id}",
            headers=HEADERS,
        ).json()
        assert any(item["kind"] == "evidence" for item in meta_evidence["results"])

        assert client.get("/api/search?q=", headers=HEADERS).status_code == 400
        assert client.get(f"/api/search?q={'x' * 201}", headers=HEADERS).status_code == 400
        assert client.get("/api/search?q=Nebula&limit=0", headers=HEADERS).status_code == 400
        assert client.get("/api/search?q=Nebula&limit=101", headers=HEADERS).status_code == 400
        assert client.get("/api/search?q=Nebula&offset=-1", headers=HEADERS).status_code == 400
        assert (
            client.get("/api/search?q=Nebula&case_id=case_missing", headers=HEADERS).status_code
            == 404
        )


def test_search_sdk_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with make_client(tmp_path) as client:
        case_id, _ = _seed_searchable_case(client)
        with ScoutClient(token="test-token", client=client) as sdk:
            result = sdk.search("Nebula", case_id=case_id, limit=3)
            assert result["case_id"] == case_id
            assert result["query"] == "Nebula"
            assert len(result["results"]) <= 3
            assert result["total"] >= 5

        def fake_client(_: Any) -> ScoutClient:
            return ScoutClient(token="test-token", client=client)

        monkeypatch.setattr(cli, "_client", fake_client)
        import io
        from contextlib import redirect_stdout

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.main(
                [
                    "search",
                    "Nebula",
                    "--case-id",
                    case_id,
                    "--limit",
                    "2",
                    "--json",
                ]
            )
        assert code == 0
        parsed = json.loads(buffer.getvalue())
        assert parsed["case_id"] == case_id
        assert len(parsed["results"]) == 2

        human = io.StringIO()
        with redirect_stdout(human):
            code = cli.main(["search", "Nebula", "--case-id", case_id, "--limit", "1"])
        assert code == 0
        assert "match(es)" in human.getvalue()
        assert "Nebula" in human.getvalue()


def test_search_cache_matches_uncached_baseline_on_multi_case_fixture(
    tmp_path: Path,
) -> None:
    with make_client(tmp_path) as client:
        case1, evidence1 = _seed_searchable_case(client)
        case2, evidence2 = _seed_searchable_case(client)
        service: ScoutService = client.app.state.service  # type: ignore[attr-defined]
        extra_case = service.manager.create_case(
            title="Nebula Aux Case",
            question="Needle question for aux?",
            selector="@aux-demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(extra_case.id)
        store.append_event(
            EventType.USER_MESSAGE,
            Actor.ANALYST,
            {"content": "Aux Nebula needle event payload"},
        )
        digest, size, blob_ref = store.blobs.put(b"aux raw needle payload needle")
        record = EvidenceRecord(
            id=new_id("evi"),
            case_id=extra_case.id,
            source_url="fixture://aux-evidence",
            retrieved_at=utc_now(),
            content_type="text/plain",
            sha256=digest,
            size_bytes=size,
            blob_ref=blob_ref,
            tool_call_id=new_id("call"),
            tool_inputs={"query": "aux needle metadata"},
            parser_version="test@1",
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json")},
        )

        queries = [
            "Nebula",
            "needle",
            "needle-in-raw",
            "needle-meta-input",
            "@demo",
            "report",
            "missing-token-xyz",
            "  Nebula  ",
        ]
        scopes = [None, case1, case2, extra_case.id]
        pages = [(30, 0), (2, 0), (2, 2), (100, 5)]
        for query in queries:
            for scope in scopes:
                for limit, offset in pages:
                    expected = _baseline_search(
                        service.manager,
                        query=query,
                        case_id=scope,
                        limit=limit,
                        offset=offset,
                    )
                    actual = service.search(
                        query=query,
                        case_id=scope,
                        limit=limit,
                        offset=offset,
                    )
                    assert actual == expected
                    # Repeated identical calls exercise corpus and query caches.
                    assert (
                        service.search(
                            query=query,
                            case_id=scope,
                            limit=limit,
                            offset=offset,
                        )
                        == expected
                    )

        evidence_results = service.search(
            query="needle-in-raw",
            case_id=case1,
            limit=100,
        )["results"]
        assert any(item["id"] == evidence1 for item in evidence_results)
        evidence_results2 = service.search(
            query="needle-in-raw",
            case_id=case2,
            limit=100,
        )["results"]
        assert any(item["id"] == evidence2 for item in evidence_results2)


def test_search_cache_hits_skip_blob_reads_and_reuse_corpus(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with make_client(tmp_path) as client:
        case_id, evidence_id = _seed_searchable_case(client)
        service: ScoutService = client.app.state.service  # type: ignore[attr-defined]
        store = service.manager.get_store(case_id)

        reads = 0
        real_prefix = search_mod._read_evidence_prefix

        def counting_prefix(store_arg: Any, record: Any) -> str:
            nonlocal reads
            reads += 1
            return real_prefix(store_arg, record)

        monkeypatch.setattr(search_mod, "_read_evidence_prefix", counting_prefix)

        corpus_searches = 0
        real_search_corpus = search_mod._search_corpus

        def counting_corpus_search(*args: Any, **kwargs: Any) -> None:
            nonlocal corpus_searches
            corpus_searches += 1
            real_search_corpus(*args, **kwargs)

        monkeypatch.setattr(search_mod, "_search_corpus", counting_corpus_search)

        first = service.search(query="needle-in-raw", case_id=case_id)
        assert reads >= 1
        assert corpus_searches == 1
        first_reads = reads
        assert any(item["id"] == evidence_id for item in first["results"])

        # Exact query cache hit: neither corpus scan nor blob read runs.
        repeated = service.search(query="needle-in-raw", case_id=case_id)
        assert repeated == first
        assert reads == first_reads
        assert corpus_searches == 1

        # Different query reuses the cached corpus/prefix without re-reading blobs.
        other = service.search(query="Nebula", case_id=case_id)
        assert other["total"] >= 5
        assert reads == first_reads
        assert corpus_searches == 2

        # Mutating events invalidates the corpus but keeps extracted blob prefixes.
        store.append_event(
            EventType.USER_MESSAGE,
            Actor.ANALYST,
            {"content": "cache-invalidation-marker"},
        )
        invalidated = service.search(
            query="cache-invalidation-marker",
            case_id=case_id,
        )
        assert invalidated["total"] == 1
        assert any(item["kind"] == "event" for item in invalidated["results"])
        assert reads == first_reads
        assert corpus_searches == 3

        # A new evidence blob is read once, then reused from the prefix cache.
        digest, size, blob_ref = store.blobs.put(b"fresh-blob-token payload")
        record = EvidenceRecord(
            id=new_id("evi"),
            case_id=case_id,
            source_url="fixture://fresh-evidence",
            retrieved_at=utc_now(),
            content_type="text/plain",
            sha256=digest,
            size_bytes=size,
            blob_ref=blob_ref,
            tool_call_id=new_id("call"),
            tool_inputs={"query": "fresh-meta"},
            parser_version="test@1",
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json")},
        )
        fresh = service.search(query="fresh-blob-token", case_id=case_id)
        assert any(item["id"] == record.id for item in fresh["results"])
        assert reads == first_reads + 1

        # Returned responses are isolated from cached copies.
        first["results"].clear()
        again = service.search(query="needle-in-raw", case_id=case_id)
        assert again["results"]
        assert reads == first_reads + 1


def test_search_cache_invalidates_on_event_evidence_and_new_case(
    tmp_path: Path,
) -> None:
    with make_client(tmp_path) as client:
        service: ScoutService = client.app.state.service  # type: ignore[attr-defined]
        case = client.post(
            "/api/cases",
            headers=HEADERS,
            json={**CASE_PAYLOAD, "title": "Cache Invalidation Case"},
        ).json()
        case_id = str(case["id"])
        store = service.manager.get_store(case_id)

        empty = service.search(query="late-marker-alpha", case_id=case_id)
        assert empty["total"] == 0

        store.append_event(
            EventType.USER_MESSAGE,
            Actor.ANALYST,
            {"content": "late-marker-alpha from event"},
        )
        by_event = service.search(query="late-marker-alpha", case_id=case_id)
        assert by_event["total"] == 1
        assert by_event["results"][0]["kind"] == "event"

        digest, size, blob_ref = store.blobs.put(b"late-marker-beta raw evidence")
        record = EvidenceRecord(
            id="evi_cache_beta",
            case_id=case_id,
            source_url="fixture://cache-beta",
            retrieved_at=utc_now(),
            content_type="text/plain",
            sha256=digest,
            size_bytes=size,
            blob_ref=blob_ref,
            tool_call_id="call_cache_beta",
            tool_inputs={},
            parser_version="test@1",
        )
        store.append_event(
            EventType.EVIDENCE_STORED,
            Actor.SYSTEM,
            {"record": record.model_dump(mode="json")},
        )
        by_evidence = service.search(query="late-marker-beta", case_id=case_id)
        assert any(item["kind"] == "evidence" for item in by_evidence["results"])

        # Deleting evidence metadata (prune path) must invalidate cached results.
        store.delete_evidence(record.id)
        store.append_event(
            EventType.EVIDENCE_PRUNED,
            Actor.ANALYST,
            {"evidence_id": record.id},
        )
        after_prune = service.search(query="late-marker-beta", case_id=case_id)
        assert not any(item["kind"] == "evidence" for item in after_prune["results"])

        global_empty = service.search(query="late-marker-gamma")
        assert global_empty["total"] == 0
        new_case = client.post(
            "/api/cases",
            headers=HEADERS,
            json={**CASE_PAYLOAD, "title": "late-marker-gamma new case"},
        ).json()
        global_found = service.search(query="late-marker-gamma")
        assert any(
            item["kind"] == "case" and item["case_id"] == new_case["id"]
            for item in global_found["results"]
        )


def test_search_caches_are_bounded_and_ttl_expires(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(search_mod, "MAX_CACHED_CORPORA", 2)
    monkeypatch.setattr(search_mod, "MAX_QUERY_CACHE_ENTRIES", 3)
    with make_client(tmp_path) as client:
        service: ScoutService = client.app.state.service  # type: ignore[attr-defined]
        case_ids: list[str] = []
        for index in range(3):
            case = client.post(
                "/api/cases",
                headers=HEADERS,
                json={**CASE_PAYLOAD, "title": f"Bounded Case {index}"},
            ).json()
            case_ids.append(str(case["id"]))

        cache = search_mod._cache_for(service.manager)
        cache.max_revisions = 2
        for index, case_id in enumerate(case_ids):
            service.search(query=f"bounded-query-{index}", case_id=case_id)
        assert len(cache.corpora) <= 2
        assert len(cache.revisions) <= 2
        assert cache.corpus_chars <= search_mod.MAX_CACHED_CORPUS_CHARS

        for index in range(8):
            service.search(query=f"bounded-q-{index}", case_id=case_ids[0])
        assert len(cache.queries) <= 3
        assert cache.query_chars <= search_mod.MAX_QUERY_CACHE_CHARS

        cache.max_corpus_chars = 1
        search_mod.clear_search_cache(service.manager)
        cache = search_mod._cache_for(service.manager)
        cache.max_corpus_chars = 1
        result = service.search(query="bounded-query-0", case_id=case_ids[0])
        assert result["query"] == "bounded-query-0"
        assert len(cache.corpora) == 0

        search_mod.clear_search_cache(service.manager)
        cache = search_mod._cache_for(service.manager)
        cache.ttl_seconds = 60.0
        corpus_scans = 0
        real_search_corpus = search_mod._search_corpus

        def count_corpus_scan(*args: Any, **kwargs: Any) -> None:
            nonlocal corpus_scans
            corpus_scans += 1
            real_search_corpus(*args, **kwargs)

        monkeypatch.setattr(search_mod, "_search_corpus", count_corpus_scan)
        service.search(query="ttl-query", case_id=case_ids[0])
        service.search(query="ttl-query", case_id=case_ids[0])
        assert corpus_scans == 1
        for entry in cache.queries.values():
            entry.expires_at = 0.0
        service.search(query="ttl-query", case_id=case_ids[0])
        assert corpus_scans == 2


def test_search_concurrent_requests_are_safe(tmp_path: Path) -> None:
    with make_client(tmp_path) as client:
        case_id, evidence_id = _seed_searchable_case(client)
        service: ScoutService = client.app.state.service  # type: ignore[attr-defined]
        queries = [
            ("Nebula", case_id, 100, 0),
            ("needle", case_id, 5, 0),
            ("needle-in-raw", case_id, 10, 0),
            ("Nebula", None, 100, 0),
            ("needle-meta-input", case_id, 10, 0),
        ]

        def expected_for(item: tuple[str, str | None, int, int]) -> dict[str, Any]:
            query, scope, limit, offset = item
            return service.search(query=query, case_id=scope, limit=limit, offset=offset)

        expected = {item: expected_for(item) for item in queries}
        search_mod.clear_search_cache(service.manager)

        def worker(index: int) -> None:
            for step in range(8):
                item = queries[(index + step) % len(queries)]
                query, scope, limit, offset = item
                actual = service.search(
                    query=query,
                    case_id=scope,
                    limit=limit,
                    offset=offset,
                )
                assert actual == expected[item]

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(worker, index) for index in range(8)]
            for future in futures:
                future.result()

        raw_result = service.search(query="needle-in-raw", case_id=case_id, limit=100)
        assert any(item["id"] == evidence_id for item in raw_result["results"])


def test_search_cache_hit_revision_avoids_evidence_length_scans(
    tmp_path: Path,
) -> None:
    with make_client(tmp_path) as client:
        case_id, _ = _seed_searchable_case(client)
        service: ScoutService = client.app.state.service  # type: ignore[attr-defined]
        store = service.manager.get_store(case_id)

        first = service.search(query="needle-in-raw", case_id=case_id)
        statements: list[str] = []
        conn = store._connection()
        conn.set_trace_callback(statements.append)
        try:
            assert service.search(query="needle-in-raw", case_id=case_id) == first
            service.search(query="Nebula", case_id=case_id)
        finally:
            conn.set_trace_callback(None)

        upper = [statement.upper() for statement in statements]
        assert not any("FROM EVIDENCE" in statement for statement in upper)
        assert not any("FROM ATTACHMENTS" in statement for statement in upper)
        assert not any("LENGTH(DATA_JSON)" in statement for statement in upper)
        assert not any("SUM(ROWID)" in statement for statement in upper)

        cache = search_mod._cache_for(service.manager)
        case = store.get_case()
        before_revision = search_mod._case_revision(store, case, cache)
        digest, size_bytes, blob_ref = store.blobs.put(b"attachment data")
        store.save_attachment(
            AttachmentRecord(
                id="att_cache_revision",
                case_id=case_id,
                filename="note.txt",
                content_type="text/plain",
                size_bytes=size_bytes,
                sha256=digest,
                blob_ref=blob_ref,
                created_by=Actor.ANALYST,
            )
        )
        after_attachment = search_mod._case_revision(store, case, cache)
        assert after_attachment != before_revision


def test_search_invalidates_on_direct_evidence_updates_and_deletes(
    tmp_path: Path,
) -> None:
    with make_client(tmp_path) as client:
        case_id, evidence_id = _seed_searchable_case(client)
        service: ScoutService = client.app.state.service  # type: ignore[attr-defined]
        store = service.manager.get_store(case_id)

        assert service.search(query="fixture://evidence-source", case_id=case_id)["total"] >= 1
        record = next(item for item in store.list_evidence() if item.id == evidence_id)

        # Direct write from another connection (no event append).
        updated = record.model_copy(update={"source_url": "fixture://cross-conn-marker"})
        other = store._connect()
        try:
            other.execute(
                "UPDATE evidence SET data_json = ? WHERE id = ?",
                (updated.model_dump_json(), evidence_id),
            )
            other.commit()
        finally:
            other.close()
        found_cross = service.search(query="cross-conn-marker", case_id=case_id)
        assert any(
            item["kind"] == "evidence" and item["id"] == evidence_id
            for item in found_cross["results"]
        )

        # Same-connection direct update and delete (WAL/file signature fallback).
        updated_same = record.model_copy(update={"source_url": "fixture://same-conn-marker"})
        conn = store._connection()
        conn.execute(
            "UPDATE evidence SET data_json = ? WHERE id = ?",
            (updated_same.model_dump_json(), evidence_id),
        )
        conn.commit()
        found_same = service.search(query="same-conn-marker", case_id=case_id)
        assert any(
            item["kind"] == "evidence" and item["id"] == evidence_id
            for item in found_same["results"]
        )

        store.delete_evidence(evidence_id)
        after_delete = service.search(query="same-conn-marker", case_id=case_id)
        assert not any(
            item["kind"] == "evidence" and item["id"] == evidence_id
            for item in after_delete["results"]
        )
