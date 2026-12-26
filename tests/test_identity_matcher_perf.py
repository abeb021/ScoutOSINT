from __future__ import annotations

import json
import random
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest

from scout.domain.base import Actor
from scout.domain.research_map import EntityNode, EntityType
from scout.identity import (
    HeuristicIdentityMatcher,
    IdentityCandidate,
    PairEvaluation,
    SignalHit,
    SignalRecord,
    _canonical_username,
    _confidence,
    _entity_emails,
    _entity_phones,
    _entity_profile_urls,
    _normalize,
    _phone_digits,
    _profile_conflict_strength,
    get_identity_matcher_from_env,
    match_names,
    score_signal_hits,
)
from scout.identity_images import (
    AVATAR_DHASH_KEYS,
    extract_entity_dhash,
    hamming_distance,
)


def _entity(
    entity_id: str,
    name: str,
    *,
    entity_type: EntityType = EntityType.USERNAME,
    identifiers: list[str] | None = None,
    username: str | None = None,
    email: str | None = None,
    phone: str | None = None,
    organization: str | None = None,
    location: str | None = None,
    profile_url: str | None = None,
    platforms: list[str] | None = None,
    attributes: dict[str, Any] | None = None,
) -> EntityNode:
    return EntityNode(
        id=entity_id,
        case_id="case_perf",
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=entity_type,
        name=name,
        identifiers=identifiers or [],
        username=username,
        email=email,
        phone=phone,
        organization=organization,
        location=location,
        profile_url=profile_url,
        platforms=platforms or [],
        attributes=dict(attributes or {}),
    )


def _baseline_identity_values(entity: EntityNode) -> set[str]:
    values = [item for item in entity.identifiers if item.strip()]
    for field in (
        entity.username,
        entity.email,
        entity.phone,
        entity.profile_url,
    ):
        if isinstance(field, str) and field.strip():
            values.append(field)
    return {_normalize(item) for item in values if item.strip()}


def _baseline_evaluate_pair(left: EntityNode, right: EntityNode) -> PairEvaluation:
    """Reference copy of the original pairwise evaluator for parity testing."""

    hits: list[SignalHit] = []

    left_emails = _entity_emails(left)
    right_emails = _entity_emails(right)
    matched_emails = sorted(set(left_emails) & set(right_emails))
    for email in matched_emails:
        hits.append(
            SignalHit(
                "exact_email",
                1.0,
                f"exact email match (shared identifier): {email}",
            )
        )
    if left_emails and right_emails and not matched_emails:
        hits.append(
            SignalHit(
                "conflicting_email",
                1.0,
                "conflicting email addresses: "
                f"{', '.join(left_emails)} vs {', '.join(right_emails)}",
            )
        )

    left_phones = _entity_phones(left)
    right_phones = _entity_phones(right)
    matched_phones = sorted(set(left_phones) & set(right_phones))
    for digits in matched_phones:
        hits.append(
            SignalHit(
                "exact_phone",
                1.0,
                f"exact phone match (shared identifier): +{digits}",
            )
        )
    if left_phones and right_phones and not matched_phones:
        hits.append(
            SignalHit(
                "conflicting_phone",
                1.0,
                "conflicting phone numbers: "
                f"+{', +'.join(left_phones)} vs +{', +'.join(right_phones)}",
            )
        )

    left_profiles = _entity_profile_urls(left)
    right_profiles = _entity_profile_urls(right)
    matched_profiles = sorted(set(left_profiles) & set(right_profiles))
    for profile in matched_profiles:
        hits.append(
            SignalHit(
                "same_profile_url",
                1.0,
                f"same profile URL (shared identifier): {profile}",
            )
        )
    if left_profiles and right_profiles and not matched_profiles:
        conflict_strength = max(
            _profile_conflict_strength(left_profile, right_profile)
            for left_profile in left_profiles
            for right_profile in right_profiles
        )
        if conflict_strength > 0.0:
            hits.append(
                SignalHit(
                    "conflicting_profile_url",
                    conflict_strength,
                    "conflicting profile URLs: "
                    f"{', '.join(left_profiles)} vs {', '.join(right_profiles)}",
                )
            )

    matched_usernames: set[str] = set()
    left_username = _canonical_username(left.username) if left.username else ""
    right_username = _canonical_username(right.username) if right.username else ""
    if left_username and right_username:
        if left_username == right_username:
            matched_usernames.add(left_username)
            hits.append(
                SignalHit(
                    "same_username",
                    1.0,
                    f"same username (shared identifier): {left_username}",
                )
            )

    matched_profile_raw = {
        normalized
        for normalized in (
            _normalize(left.profile_url or ""),
            _normalize(right.profile_url or ""),
        )
        if normalized and matched_profiles
    }

    def _covered_by_typed(value: str) -> bool:
        if value in matched_usernames or value in matched_emails:
            return True
        if value in matched_profile_raw:
            return True
        digits = _phone_digits(value)
        if digits and digits in matched_phones and any(ch.isdigit() for ch in value):
            return True
        return False

    shared_identifiers = sorted(
        value
        for value in _baseline_identity_values(left) & _baseline_identity_values(right)
        if not _covered_by_typed(value)
    )
    for shared in shared_identifiers:
        hits.append(SignalHit("same_identifier", 1.0, f"shared identifier: {shared}"))

    left_platforms = {_normalize(item) for item in left.platforms if item.strip()}
    right_platforms = {_normalize(item) for item in right.platforms if item.strip()}
    shared_platforms = sorted(left_platforms & right_platforms)
    if shared_platforms:
        hits.append(
            SignalHit(
                "shared_platform",
                1.0,
                f"shared platform(s): {', '.join(shared_platforms)}",
            )
        )

    name_match = match_names(left.name, right.name)
    if name_match.strength > 0.0:
        if name_match.exact:
            explanation = f"identical normalized name (rarity {name_match.rarity:.2f})"
        else:
            explanation = (
                f"name similarity {name_match.similarity:.2f} (rarity {name_match.rarity:.2f})"
            )
        hits.append(
            SignalHit(
                "fuzzy_name",
                name_match.strength,
                explanation,
                rarity=name_match.rarity,
            )
        )

    if left.entity_type is right.entity_type:
        hits.append(SignalHit("same_entity_type", 1.0, "same entity type"))

    excluded_attr_keys = set(AVATAR_DHASH_KEYS)
    shared_attrs = sorted(
        key
        for key in set(left.attributes) & set(right.attributes)
        if key.lower() not in excluded_attr_keys
        and left.attributes.get(key) == right.attributes.get(key)
        and left.attributes.get(key) not in (None, "")
    )
    if shared_attrs:
        hits.append(
            SignalHit(
                "shared_attributes",
                1.0,
                f"shared attribute(s): {', '.join(shared_attrs)}",
            )
        )

    left_hash = extract_entity_dhash(left)
    right_hash = extract_entity_dhash(right)
    if left_hash is not None and right_hash is not None:
        distance = hamming_distance(left_hash, right_hash)
        if distance <= 10:
            strength = max(0.0, 1.0 - 0.5 * distance / 10)
            hits.append(
                SignalHit(
                    "avatar_phash_match",
                    round(strength, 4),
                    f"avatar perceptual hash match (Hamming distance {distance} <= 10)",
                )
            )

    for field_name in ("organization", "location"):
        left_value = getattr(left, field_name)
        right_value = getattr(right, field_name)
        if (
            isinstance(left_value, str)
            and isinstance(right_value, str)
            and left_value.strip()
            and right_value.strip()
            and " ".join(left_value.casefold().split()) != " ".join(right_value.casefold().split())
        ):
            hits.append(
                SignalHit(
                    "conflicting_secondary_field",
                    1.0,
                    f"conflicting {field_name}: {left_value.strip()} vs {right_value.strip()}",
                )
            )

    raw_score, records = score_signal_hits(hits)
    reasons = [record.explanation for record in records if record.explanation]
    return PairEvaluation(score=round(raw_score, 4), signals=records, reasons=reasons)


def _has_positive(signals: list[SignalRecord]) -> bool:
    return any(not record.negative and record.effective > 0.0 for record in signals)


def _baseline_suggest(
    entities: list[EntityNode],
    *,
    threshold: float,
    matcher_name: str = HeuristicIdentityMatcher.name,
) -> list[IdentityCandidate]:
    candidates: list[IdentityCandidate] = []
    ordered = sorted(entities, key=lambda item: item.id)
    for index, left in enumerate(ordered):
        for right in ordered[index + 1 :]:
            if left.id == right.id:
                continue
            evaluation = _baseline_evaluate_pair(left, right)
            if (
                evaluation.score < threshold
                or not evaluation.reasons
                or not _has_positive(evaluation.signals)
            ):
                continue
            candidates.append(
                IdentityCandidate(
                    source_id=left.id,
                    target_id=right.id,
                    source_name=left.name,
                    target_name=right.name,
                    score=evaluation.score,
                    confidence=_confidence(evaluation.score),
                    reasons=evaluation.reasons,
                    matcher_name=matcher_name,
                    signals=evaluation.signals,
                )
            )
    return sorted(candidates, key=lambda item: (-item.score, item.source_id, item.target_id))


def _dump(candidates: list[IdentityCandidate]) -> list[dict[str, Any]]:
    return [candidate.model_dump(mode="json") for candidate in candidates]


def _fixture_entities() -> list[EntityNode]:
    return [
        _entity(
            "ent_a",
            "Alice Smith",
            entity_type=EntityType.PROFILE,
            identifiers=["@alice", "alice@example.test", "+1 (415) 555-2671"],
            username="@Alice",
            email="Alice@Example.test",
            phone="+1 (415) 555-2671",
            profile_url="https://github.com/alice/",
            platforms=["GitHub", "Mastodon"],
            organization="Acme Corp",
            location="Berlin",
            attributes={"role": "engineer", "avatar_dhash": "00ff00ff00ff00ff"},
        ),
        _entity(
            "ent_b",
            "Alice Smyth",
            entity_type=EntityType.PROFILE,
            identifiers=["@alice", "alice@example.test"],
            username="alice",
            email="alice@example.test",
            phone="+1 415 555 2671",
            profile_url="https://github.com/alice",
            platforms=["github"],
            organization="Acme  Corp",
            location="Berlin",
            attributes={"role": "engineer", "avatar_dhash": "00ff00ff00ff00fe"},
        ),
        _entity(
            "ent_c",
            "Different Person",
            entity_type=EntityType.OTHER,
            identifiers=["other@example.test", "+44 20 7946 0958"],
            username="someone-else",
            email="other@example.test",
            phone="+44 20 7946 0958",
            profile_url="https://github.com/someone-else",
            platforms=["ExampleSocial"],
            organization="Other Holdings",
            location="Porto",
            attributes={"role": "analyst", "avatar_dhash": "ffffffffffffffff"},
        ),
        _entity(
            "ent_d",
            "王伟",
            entity_type=EntityType.USERNAME,
            identifiers=["@wang", "wang@example.test"],
            attributes={"source": "fixture"},
        ),
        _entity(
            "ent_e",
            "Ivan Petrov",
            entity_type=EntityType.PERSON,
            identifiers=["@ivan"],
            username="ivan",
            profile_url="https://social.example.test/ivan",
            platforms=["ExampleSocial"],
        ),
    ]


def _random_entities(seed: int, count: int) -> list[EntityNode]:
    rng = random.Random(seed)
    names = [
        "Alice Smith",
        "Alice Smyth",
        "Bob Jones",
        "Robert Jones",
        "王伟",
        "Ivan Petrov",
        "Acme Holdings",
        "Acme Trading",
        "Unique Person",
    ]
    identifier_pool = [
        "@alice",
        "@bob",
        "alice@example.test",
        "bob@example.test",
        "+1 (415) 555-2671",
        "+1 415 555 2671",
        "+44 20 7946 0958",
        "acct:alpha",
        "2024:shared",
    ]
    usernames = [None, "alice", "@Alice", "alice_2", "bob", "ivan", "王伟"]
    emails = [None, "alice@example.test", "Alice@Example.test", "bob@example.test"]
    phones = [None, "+1 (415) 555-2671", "+1 415 555 2671", "+44 20 7946 0958"]
    organizations = [None, "Acme Corp", "acme  corp", "Other Holdings", "Nova Labs"]
    locations = [None, "Berlin", "Berlin ", "Porto"]
    profile_urls = [
        None,
        "https://github.com/alice",
        "https://github.com/alice/",
        "https://github.com/bob",
        "https://social.example.test/alice",
        "https://social.example.test/bob",
    ]
    platforms = ["GitHub", "github", "Mastodon", "ExampleSocial"]
    dhash_values = [
        "00ff00ff00ff00ff",
        "00ff00ff00ff00fe",
        "000000000000000f",
        "fffffffffffffffe",
        "1234567890abcdef",
        "not-a-hash",
    ]
    entities: list[EntityNode] = []
    for index in range(count):
        chosen_identifiers: list[str] = []
        for value in rng.sample(identifier_pool, rng.randint(0, 3)):
            if value not in chosen_identifiers:
                chosen_identifiers.append(value)
        chosen_platforms: list[str] = []
        for value in rng.sample(platforms, rng.randint(0, 2)):
            if value not in chosen_platforms:
                chosen_platforms.append(value)
        attributes: dict[str, Any] = {}
        if rng.random() < 0.6:
            attributes["role"] = rng.choice(["engineer", "analyst", "founder"])
        if rng.random() < 0.4:
            attributes["source"] = rng.choice(["import", "analyst"])
        if rng.random() < 0.5:
            attributes[rng.choice(AVATAR_DHASH_KEYS)] = rng.choice(dhash_values)
        if rng.random() < 0.1:
            attributes["verified"] = True
        entities.append(
            _entity(
                f"ent_{seed}_{index:02d}",
                rng.choice(names),
                entity_type=rng.choice(list(EntityType)),
                identifiers=chosen_identifiers,
                username=rng.choice(usernames),
                email=rng.choice(emails),
                phone=rng.choice(phones),
                organization=rng.choice(organizations),
                location=rng.choice(locations),
                profile_url=rng.choice(profile_urls),
                platforms=chosen_platforms,
                attributes=attributes,
            )
        )
    return entities


def test_precomputed_features_preserve_bruteforce_parity() -> None:
    matcher = HeuristicIdentityMatcher()
    corpora = [_fixture_entities()] + [_random_entities(seed, 14) for seed in range(4)]
    for entities in corpora:
        for threshold in (0.0, 0.2, 0.35, 0.7, 0.99):
            actual = matcher.suggest(entities, threshold=threshold)
            expected = _baseline_suggest(entities, threshold=threshold)
            assert _dump(actual) == _dump(expected)
        ordered = sorted(entities, key=lambda item: item.id)
        for index, left in enumerate(ordered):
            for right in ordered[index + 1 :]:
                evaluation = matcher.evaluate_pair(left, right)
                baseline = _baseline_evaluate_pair(left, right)
                assert evaluation == baseline
                assert matcher.score_pair(left, right) == (
                    baseline.score,
                    baseline.reasons,
                )


def test_suggest_prepares_features_once_and_reuses_cached_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    matcher = HeuristicIdentityMatcher()
    entities = _random_entities(seed=17, count=8)
    snapshot = _dump(_baseline_suggest(entities, threshold=0.2))
    assert snapshot, "fixture corpus should produce candidates"

    prepare_calls = 0
    evaluate_calls = 0
    original_prepare = matcher._prepare_entity
    original_evaluate = matcher._evaluate_prepared

    def counted_prepare(entity: EntityNode) -> Any:
        nonlocal prepare_calls
        prepare_calls += 1
        return original_prepare(entity)

    def counted_evaluate(left: Any, right: Any) -> PairEvaluation:
        nonlocal evaluate_calls
        evaluate_calls += 1
        return original_evaluate(left, right)

    monkeypatch.setattr(matcher, "_prepare_entity", counted_prepare)
    monkeypatch.setattr(matcher, "_evaluate_prepared", counted_evaluate)

    first = matcher.suggest(entities, threshold=0.2)
    assert _dump(first) == snapshot
    assert prepare_calls == len(entities)
    assert evaluate_calls == len(entities) * (len(entities) - 1) // 2

    # Mutating the returned objects must not corrupt cached results.
    first[0].reasons.append("tampered")
    shuffled = list(reversed(entities))
    second = matcher.suggest(shuffled, threshold=0.2)
    assert _dump(second) == snapshot
    assert prepare_calls == len(entities)
    assert evaluate_calls == len(entities) * (len(entities) - 1) // 2

    matcher.clear_cache()
    third = matcher.suggest(entities, threshold=0.2)
    assert _dump(third) == snapshot
    assert prepare_calls == 2 * len(entities)
    assert evaluate_calls == len(entities) * (len(entities) - 1)


def test_suggest_cache_invalidates_when_entity_or_threshold_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    matcher = HeuristicIdentityMatcher()
    entities = _fixture_entities()[:3]
    evaluate_calls = 0
    original_evaluate = matcher._evaluate_prepared

    def counted_evaluate(left: Any, right: Any) -> PairEvaluation:
        nonlocal evaluate_calls
        evaluate_calls += 1
        return original_evaluate(left, right)

    monkeypatch.setattr(matcher, "_evaluate_prepared", counted_evaluate)

    first = matcher.suggest(entities, threshold=0.35)
    assert _dump(first) == _dump(_baseline_suggest(entities, threshold=0.35))
    pair_count = len(entities) * (len(entities) - 1) // 2
    assert evaluate_calls == pair_count

    # An unchanged second call is served from the LRU cache.
    assert _dump(matcher.suggest(entities, threshold=0.35)) == _dump(first)
    assert evaluate_calls == pair_count

    # Changing any identity-relevant field must change the digest and recompute.
    entities[1].name = "Totally Rewritten Name"
    entities[1].email = "rewritten@example.test"
    changed = matcher.suggest(entities, threshold=0.35)
    assert _dump(changed) == _dump(_baseline_suggest(entities, threshold=0.35))
    assert evaluate_calls == 2 * pair_count

    assert _dump(matcher.suggest(entities, threshold=0.35)) == _dump(changed)
    assert evaluate_calls == 2 * pair_count

    # Threshold is part of the cache key as well.
    filtered = matcher.suggest(entities, threshold=0.99)
    assert _dump(filtered) == _dump(_baseline_suggest(entities, threshold=0.99))
    assert evaluate_calls == 3 * pair_count


def test_signal_matcher_alias_and_env_matcher_share_safe_caching(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entities = _fixture_entities()[:2]
    heuristic = HeuristicIdentityMatcher()
    monkeypatch.setenv("SCOUT_IDENTITY_MATCHER", "signals")
    signals = get_identity_matcher_from_env()
    assert isinstance(signals, HeuristicIdentityMatcher)
    assert signals.name == "signals"
    assert get_identity_matcher_from_env() is signals

    heuristic_result = _dump(heuristic.suggest(entities, threshold=0.2))
    signals_result = _dump(signals.suggest(entities, threshold=0.2))
    assert signals_result
    assert signals_result == _dump(
        _baseline_suggest(entities, threshold=0.2, matcher_name="signals")
    )
    assert signals_result != heuristic_result  # matcher_name differs ("signals" vs "heuristic")


def test_concurrent_suggest_calls_are_thread_safe() -> None:
    matcher = HeuristicIdentityMatcher()
    corpora = [_random_entities(seed=100 + seed, count=7) for seed in range(4)]
    expected = [_dump(_baseline_suggest(entities, threshold=0.2)) for entities in corpora]

    def task(corpus_index: int) -> tuple[int, list[dict[str, Any]]]:
        result = matcher.suggest(corpora[corpus_index], threshold=0.2)
        return corpus_index, _dump(result)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(task, index % len(corpora)) for index in range(24)]
        for future in futures:
            corpus_index, dumped = future.result()
            assert json.dumps(dumped, sort_keys=True) == json.dumps(
                expected[corpus_index], sort_keys=True
            )
