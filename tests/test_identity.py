from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

import scout.identity as identity_mod
from scout.domain.base import Actor
from scout.domain.events import EventType
from scout.domain.research_map import EdgeKind, EntityNode, EntityType
from scout.identity import (
    EmbeddingIdentityMatcher,
    HeuristicIdentityMatcher,
    IdentityCandidate,
    _confidence,
)
from scout.providers.demo import DemoProvider
from scout.runtime.service import ScoutService
from scout.security.pinned_http import PinnedHTTPTransport


def _entity(
    entity_id: str,
    name: str,
    *,
    identifiers: list[str] | None = None,
    entity_type: EntityType = EntityType.USERNAME,
) -> EntityNode:
    return EntityNode(
        id=entity_id,
        case_id="case_x",
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=entity_type,
        name=name,
        identifiers=identifiers or [],
    )


def test_heuristic_matcher_scores_and_explains_candidates() -> None:
    matcher = HeuristicIdentityMatcher()
    a = _entity("a", "@demo", identifiers=["demo@example.test"])
    b = _entity("b", "Demo", identifiers=["demo@example.test"])
    c = _entity("c", "someone-else", identifiers=["other@example.test"])
    candidates = matcher.suggest([a, b, c], threshold=0.35)
    assert len(candidates) == 1
    pair = candidates[0]
    assert {pair.source_id, pair.target_id} == {"a", "b"}
    assert pair.score >= 0.55
    assert pair.confidence in {"medium", "high"}
    assert any("shared identifier" in reason for reason in pair.reasons)
    assert matcher.suggest([a, b, c], threshold=0.99) == []


def test_heuristic_matcher_uses_typed_identity_fields() -> None:
    matcher = HeuristicIdentityMatcher()
    first = EntityNode(
        id="ent_email_a",
        case_id="case_x",
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.PROFILE,
        name="Alice GitHub",
        username="alice",
        email="alice@example.test",
    )
    second = EntityNode(
        id="ent_email_b",
        case_id="case_x",
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.EMAIL,
        name="alice@example.test",
        email="alice@example.test",
    )
    candidates = matcher.suggest([first, second], threshold=0.35)
    assert len(candidates) == 1
    candidate = candidates[0]
    assert {candidate.source_id, candidate.target_id} == {"ent_email_a", "ent_email_b"}
    assert candidate.score >= 0.55
    assert any("shared identifier" in reason for reason in candidate.reasons)


def test_embedding_matcher_uses_optional_http_endpoint() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.content.decode("utf-8"))
        captured.append(body)
        vectors = [
            [1.0, 0.0, 0.0],
            [0.98, 0.2, 0.0],
            [0.0, 1.0, 0.0],
        ]
        return httpx.Response(
            200,
            json={
                "data": [
                    {"index": index, "embedding": vector} for index, vector in enumerate(vectors)
                ]
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    matcher = EmbeddingIdentityMatcher(
        base_url="https://embed.test/v1",
        model="embed-test",
        api_key="secret",
        client=client,
    )
    entities = [
        _entity("a", "alpha"),
        _entity("b", "alpha-two"),
        _entity("c", "gamma"),
    ]
    candidates = matcher.suggest(entities, threshold=0.5)
    assert candidates
    assert candidates[0].matcher_name == "embedding"
    assert {candidates[0].source_id, candidates[0].target_id} == {"a", "b"}
    assert any("embedding similarity" in reason for reason in candidates[0].reasons)
    assert captured[0]["model"] == "embed-test"


def test_service_suggests_and_proposes_identity_candidate(tmp_path: Path) -> None:
    service = ScoutService(
        data_dir=tmp_path / f"data-{uuid4().hex}",
        provider=DemoProvider(),
        token="test-token",
    )
    try:
        case = service.create_case(
            title="Identity test",
            question="Who is @demo?",
            selector="@demo",
            scope="Synthetic fixture only",
            authorization="Synthetic fixture data",
        )
        store = service.manager.get_store(case.id)
        for entity in [
            EntityNode(
                id="ent_a",
                case_id=case.id,
                created_by=Actor.ANALYST,
                kind="entity",
                entity_type=EntityType.USERNAME,
                name="@demo",
                identifiers=["demo@example.test"],
            ),
            EntityNode(
                id="ent_b",
                case_id=case.id,
                created_by=Actor.ANALYST,
                kind="entity",
                entity_type=EntityType.USERNAME,
                name="Demo",
                identifiers=["demo@example.test"],
            ),
        ]:
            store.append_event(
                EventType.NODE_ADDED,
                Actor.ANALYST,
                {"node": entity.model_dump(mode="json")},
            )
        suggestions = service.suggest_identity_candidates(case.id)
        assert suggestions["matcher"] == "heuristic"
        assert len(suggestions["candidates"]) == 1
        candidate = suggestions["candidates"][0]
        assert {candidate["source_id"], candidate["target_id"]} == {"ent_a", "ent_b"}

        proposed = service.propose_same_as_link(
            case.id,
            "ent_a",
            "ent_b",
            rationale="same verified email",
            score=candidate["score"],
            operator="owner",
        )
        assert proposed["edge"]["same_as_status"] == "candidate"
        assert proposed["edge"]["kind"] == EdgeKind.SAME_AS.value
        events = store.list_events()
        edge_event = next(e for e in events if e.type is EventType.EDGE_ADDED)
        assert edge_event.payload["operator"] == "owner"
        assert edge_event.payload["score"] == candidate["score"]

        # Already-proposed pair is excluded from further suggestions and rejected.
        assert service.suggest_identity_candidates(case.id)["candidates"] == []
        try:
            service.propose_same_as_link(case.id, "ent_a", "ent_b")
            raise AssertionError("duplicate edge should be rejected")
        except ValueError as exc:
            assert "already exists" in str(exc)
    finally:
        service.close()


def test_embedding_matcher_disables_env_and_redirects_for_owned_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_client = httpx.Client
    captured_kwargs: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "http://127.0.0.1:11434/v1/embeddings"
        return httpx.Response(
            200,
            json={
                "data": [
                    {"index": 0, "embedding": [1.0, 0.0]},
                    {"index": 1, "embedding": [0.0, 1.0]},
                ]
            },
        )

    def fake_client(*args: Any, **kwargs: Any) -> httpx.Client:
        captured_kwargs.append(dict(kwargs))
        assert isinstance(kwargs.get("transport"), PinnedHTTPTransport)
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", fake_client)
    matcher = EmbeddingIdentityMatcher(
        base_url="http://127.0.0.1:11434/v1",
        model="local-embed",
        timeout=15.0,
    )
    assert matcher._embed(["alpha", "beta"]) == [[1.0, 0.0], [0.0, 1.0]]
    assert captured_kwargs
    assert captured_kwargs[0]["trust_env"] is False
    assert captured_kwargs[0]["follow_redirects"] is False
    assert captured_kwargs[0]["timeout"] == 15.0


def test_embedding_matcher_rejects_redirect_without_following() -> None:
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if len(requested) == 1:
            return httpx.Response(302, headers={"Location": "https://evil.test/steal"})
        raise AssertionError("redirect should not be followed")

    client = httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=True,
    )
    matcher = EmbeddingIdentityMatcher(
        base_url="https://embed.test/v1",
        model="embed-test",
        client=client,
    )
    try:
        with pytest.raises(ValueError, match="redirect"):
            matcher._embed(["hello"])
    finally:
        client.close()
    assert requested == ["https://embed.test/v1/embeddings"]


def test_embedding_matcher_rejects_oversized_response() -> None:
    payload = b'{"data":[]}' + b" " * 2_000_100

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "content-length": str(len(payload))},
            content=payload,
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    matcher = EmbeddingIdentityMatcher(
        base_url="https://embed.test/v1",
        model="embed-test",
        client=client,
    )
    try:
        with pytest.raises(ValueError, match="exceeds"):
            matcher._embed(["hello"])
    finally:
        client.close()


@pytest.mark.parametrize(
    "base_url",
    [
        "file:///etc",
        "ftp://embed.test/v1",
        "https://user:pass@embed.test/v1",
        "https://embed.test/v1 bad",
    ],
)
def test_embedding_matcher_rejects_unsafe_endpoint_urls(base_url: str) -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        raise AssertionError("unsafe endpoint must not be requested")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    matcher = EmbeddingIdentityMatcher(
        base_url=base_url,
        model="embed-test",
        client=client,
    )
    try:
        with pytest.raises(ValueError):
            matcher._embed(["hello"])
    finally:
        client.close()


def _embedding_matcher(calls: list[list[str]]) -> EmbeddingIdentityMatcher:
    def handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.content.decode("utf-8"))
        inputs = [str(item) for item in body["input"]]
        calls.append(inputs)
        vectors = []
        for text in inputs:
            vectors.append([0.0, 1.0, 0.0] if "gamma" in text else [1.0, 0.0, 0.0])
        return httpx.Response(
            200,
            json={
                "data": [
                    {"index": index, "embedding": vector} for index, vector in enumerate(vectors)
                ]
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    return EmbeddingIdentityMatcher(
        base_url="https://embed.test/v1",
        model="embed-test",
        api_key="secret",
        client=client,
    )


def test_embedding_matcher_reuses_vectors_across_threshold_and_partial_updates() -> None:
    calls: list[list[str]] = []
    matcher = _embedding_matcher(calls)
    entities = [
        _entity("a", "alpha"),
        _entity("b", "alpha-two"),
        _entity("c", "gamma"),
    ]
    try:
        first = matcher.suggest(entities, threshold=0.5)
        assert first
        assert len(calls) == 1
        assert len(calls[0]) == 3

        assert matcher.suggest(entities, threshold=0.5) == first
        assert len(calls) == 1

        # Suggestion cache misses on a new threshold, but vectors are reused.
        assert matcher.suggest(entities, threshold=1.01) == []
        assert len(calls) == 1

        # Only the changed entity is re-embedded.
        entities[2].name = "changed-gamma"
        changed = matcher.suggest(entities, threshold=0.5)
        assert changed == first
        assert len(calls) == 2
        assert len(calls[1]) == 1
        assert "changed-gamma" in calls[1][0]

        # Clearing the matcher cache drops embeddings as well.
        matcher.clear_cache()
        matcher.suggest(entities, threshold=0.5)
        assert len(calls) == 3
        assert len(calls[2]) == 3
    finally:
        matcher.clear_cache()
        if matcher._client is not None:
            matcher._client.close()


def test_embedding_matcher_caps_entities_before_pair_scoring(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(identity_mod, "MAX_EMBEDDING_ENTITIES", 2)
    calls: list[list[str]] = []
    matcher = _embedding_matcher(calls)
    try:
        entities = [_entity("a", "alpha"), _entity("b", "beta"), _entity("c", "gamma")]
        with pytest.raises(ValueError, match="too many entities"):
            matcher.suggest(entities)
        assert calls == []
        assert matcher.suggest(entities[:2], threshold=0.5)
        assert len(calls) == 1
    finally:
        if matcher._client is not None:
            matcher._client.close()


def test_embedding_matcher_cached_results_match_bruteforce() -> None:
    calls: list[list[str]] = []
    matcher = _embedding_matcher(calls)
    entities = [
        _entity("a", "alpha", identifiers=["shared@example.test"]),
        _entity(
            "b",
            "Alpha Two",
            identifiers=["shared@example.test"],
            entity_type=EntityType.USERNAME,
        ),
        _entity("c", "gamma"),
        _entity("d", "gamma-two"),
    ]
    ordered = sorted(entities, key=lambda item: item.id)
    vectors = [
        [0.0, 1.0, 0.0] if "gamma" in matcher._embedding_text(item) else [1.0, 0.0, 0.0]
        for item in ordered
    ]
    try:
        for threshold in (0.0, 0.35, 0.75, 0.99):
            expected: list[IdentityCandidate] = []
            for index, left in enumerate(ordered):
                for offset in range(index + 1, len(ordered)):
                    right = ordered[offset]
                    cosine = EmbeddingIdentityMatcher._cosine(vectors[index], vectors[offset])
                    evaluation = matcher.heuristic.evaluate_pair(left, right)
                    score = round(
                        min(1.0, max(cosine, (cosine + evaluation.score) / 2)),
                        4,
                    )
                    if score < threshold:
                        continue
                    expected.append(
                        IdentityCandidate(
                            source_id=left.id,
                            target_id=right.id,
                            source_name=left.name,
                            target_name=right.name,
                            score=score,
                            confidence=_confidence(score),
                            reasons=[
                                f"embedding similarity {cosine:.2f}",
                                *evaluation.reasons,
                            ],
                            matcher_name=matcher.name,
                            signals=evaluation.signals,
                        )
                    )
            expected.sort(key=lambda item: (-item.score, item.source_id, item.target_id))
            actual = matcher.suggest(entities, threshold=threshold)
            assert [item.model_dump(mode="json") for item in actual] == [
                item.model_dump(mode="json") for item in expected
            ]
        # All four thresholds reuse the four cached vectors.
        assert len(calls) == 1
    finally:
        if matcher._client is not None:
            matcher._client.close()


def test_embedding_vector_cache_is_bounded() -> None:
    cache = identity_mod._EmbeddingVectorCache(maxsize=2)
    cache.put(("a",), [1.0])
    cache.put(("b",), [2.0])
    assert cache.get(("a",)) == (1.0,)
    cache.put(("c",), [3.0])
    assert cache.get(("b",)) is None
    assert cache.get(("a",)) == (1.0,)
    assert cache.get(("c",)) == (3.0,)
