from __future__ import annotations

from typing import Any

import pytest

from scout.domain.base import Actor
from scout.domain.research_map import EntityNode, EntityType
from scout.identity import (
    SIGNAL_CATALOG,
    HeuristicIdentityMatcher,
    SignalHit,
    SignalIdentityMatcher,
    ascii_fold_survives,
    decay_path,
    get_identity_matcher_from_env,
    get_signal_definition,
    handle_rarity,
    jaro_winkler,
    list_signal_catalog,
    match_names,
    name_rarity,
    name_similarity,
    noisy_or,
    score_signal_hits,
    shannon_entropy,
    soundex,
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
        case_id="case_x",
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


def test_signal_catalog_categories_weights_and_dormant_flags() -> None:
    assert SIGNAL_CATALOG["exact_email"].weight == pytest.approx(0.85)
    assert SIGNAL_CATALOG["exact_email"].category == "strong"
    assert SIGNAL_CATALOG["exact_phone"].weight == pytest.approx(0.85)
    assert SIGNAL_CATALOG["same_profile_url"].weight == pytest.approx(0.8)
    assert SIGNAL_CATALOG["avatar_phash_match"].weight == pytest.approx(0.8)
    assert SIGNAL_CATALOG["same_identifier"].weight == pytest.approx(0.55)
    assert SIGNAL_CATALOG["same_username"].weight == pytest.approx(0.5)
    assert SIGNAL_CATALOG["same_entity_type"].weight == pytest.approx(0.1)
    assert SIGNAL_CATALOG["shared_attributes"].weight == pytest.approx(0.15)
    assert SIGNAL_CATALOG["fuzzy_name"].weight == pytest.approx(0.3)
    for signal_id in (
        "conflicting_email",
        "conflicting_phone",
        "conflicting_profile_url",
    ):
        definition = SIGNAL_CATALOG[signal_id]
        assert definition.category == "negative"
        assert definition.weight == pytest.approx(0.35)
    dormant = [entry.id for entry in list_signal_catalog() if entry.dormant]
    assert dormant
    assert all(SIGNAL_CATALOG[signal_id].dormant for signal_id in dormant)
    assert [entry.id for entry in list_signal_catalog(include_dormant=False)] == [
        entry.id for entry in list_signal_catalog() if not entry.dormant
    ]
    with pytest.raises(ValueError):
        get_signal_definition("not_a_signal")


def test_noisy_or_aggregates_parallel_hits_and_negative_penalties() -> None:
    positive_score, positive_records = score_signal_hits(
        [
            SignalHit("exact_email", 1.0, "same email"),
            SignalHit("same_username", 1.0, "same username"),
        ]
    )
    assert positive_score == pytest.approx(1 - (1 - 0.85) * (1 - 0.5))
    assert len(positive_records) == 2
    assert all(not record.negative for record in positive_records)

    penalized_score, records = score_signal_hits(
        [
            SignalHit("exact_email", 1.0, "same email"),
            SignalHit("same_username", 1.0, "same username"),
            SignalHit("conflicting_phone", 1.0, "different phone"),
        ]
    )
    assert penalized_score == pytest.approx(positive_score - 0.35)
    negative_records = [record for record in records if record.negative]
    assert len(negative_records) == 1
    assert negative_records[0].id == "conflicting_phone"
    assert negative_records[0].effective == pytest.approx(0.35)
    assert negative_records[0].signed_effective == pytest.approx(-0.35)

    clamped_score, _ = score_signal_hits([SignalHit("conflicting_email", 1.0, "different email")])
    assert clamped_score == 0.0
    assert noisy_or([0.8, 0.5]) == pytest.approx(0.9)
    assert noisy_or([]) == 0.0


def test_decay_path_is_multiplicative() -> None:
    assert decay_path([]) == 1.0
    assert decay_path([0.8, 0.5]) == pytest.approx(0.4)
    assert decay_path([1.0, 0.9, 0.5, 0.2]) == pytest.approx(0.09)
    assert decay_path([1.5, -0.2]) == 0.0


def test_handle_and_name_rarity_helpers() -> None:
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert handle_rarity("aaaa") == 0.0
    assert handle_rarity("x9f2k7q") > handle_rarity("demo")
    assert handle_rarity("@Alice") > 0.5
    assert 0.0 <= name_rarity("Jane Doe") < name_rarity("Zebulon Quixote") <= 1.0
    assert name_rarity("Jane Doe") < 0.2


def test_jaro_winkler_soundex_and_ascii_fold_guards() -> None:
    assert jaro_winkler("martha", "marhta") == pytest.approx(0.961111, abs=1e-4)
    assert jaro_winkler("", "x") == 0.0
    assert soundex("Robert") == soundex("Rupert")
    assert soundex("Smith") == soundex("Smyth")
    assert soundex("王伟") == ""
    assert name_similarity("Alice Smith", "Alice Smyth") >= 0.75
    assert ascii_fold_survives("José García")
    assert not ascii_fold_survives("王伟")
    assert not ascii_fold_survives("Иван Петров")
    assert name_similarity("王伟 A", "王伟 B") == 0.0
    assert name_similarity("Иван Петров", "Ivan Petrov") == 0.0
    assert name_similarity("Acme Holdings", "Acme Trading") < 0.72
    mismatch = match_names("Acme Holdings", "Acme Trading")
    assert mismatch.strength == 0.0
    exact_rare = match_names("Zebulon Quixote", "Zebulon Quixote")
    exact_common = match_names("Jane Doe", "Jane Doe")
    assert exact_rare.strength > exact_common.strength
    rare_effective, _ = score_signal_hits(
        [SignalHit("fuzzy_name", exact_rare.strength, "rare exact name")]
    )
    assert rare_effective == pytest.approx(0.3 * exact_rare.strength)
    assert rare_effective <= 0.3 + 1e-9


def test_heuristic_matcher_exposes_signal_breakdown_and_negatives() -> None:
    matcher = HeuristicIdentityMatcher()
    left = _entity(
        "ent_a",
        "Alice Smith",
        username="@Alice",
        email="Alice@Example.test",
        phone="+1 (415) 555-2671",
        profile_url="https://github.com/alice/",
        platforms=["GitHub", "Mastodon"],
        organization="Acme Corp",
        location="Berlin",
        attributes={"role": "engineer", "avatar_dhash": "000000000000000f"},
    )
    right = _entity(
        "ent_b",
        "Alice Smyth",
        username="alice",
        email="alice@example.test",
        phone="+1 415 555 2671",
        profile_url="https://github.com/alice",
        platforms=["github"],
        organization="Acme Corp",
        location="Berlin",
        attributes={"role": "engineer"},
    )
    evaluation = matcher.evaluate_pair(left, right)
    signal_ids = {record.id for record in evaluation.signals}
    assert {
        "exact_email",
        "exact_phone",
        "same_profile_url",
        "same_username",
        "fuzzy_name",
        "shared_platform",
        "shared_attributes",
        "same_entity_type",
    } <= signal_ids
    assert not any(record.negative for record in evaluation.signals)
    assert evaluation.score == pytest.approx(matcher.score_pair(left, right)[0])
    assert any("exact email" in reason for reason in evaluation.reasons)
    assert any("shared attribute" in reason for reason in evaluation.reasons)
    assert not any("avatar" in reason for reason in evaluation.reasons)

    suggestions = matcher.suggest([left, right], threshold=0.2)
    assert len(suggestions) == 1
    candidate = suggestions[0]
    assert candidate.signals
    assert {signal.id for signal in candidate.signals} == signal_ids
    dumped = candidate.model_dump(mode="json")
    assert dumped["signals"][0]["id"]


def test_conflicting_and_penalty_only_signals_lower_score() -> None:
    matcher = HeuristicIdentityMatcher()
    base = _entity(
        "ent_base",
        "Unique Person",
        entity_type=EntityType.PROFILE,
        email="unique@example.test",
        phone="+15550001111",
        profile_url="https://github.com/unique-person",
    )
    conflicting = _entity(
        "ent_conflict",
        "Different Individual",
        entity_type=EntityType.OTHER,
        email="other@example.test",
        phone="+15550002222",
        profile_url="https://github.com/someone-else",
    )
    score, reasons = matcher.score_pair(base, conflicting)
    assert score < 0.35
    assert any("conflicting email" in reason for reason in reasons)
    assert any("conflicting phone" in reason for reason in reasons)
    assert any("conflicting profile URL" in reason for reason in reasons)
    assert matcher.suggest([base, conflicting], threshold=0.0) == []

    same_org = _entity(
        "ent_org_a",
        "Nova Labs",
        email="shared@example.test",
        organization="Nova Labs",
        location="Lisbon",
    )
    same_org_b = _entity(
        "ent_org_b",
        "Different Display",
        email="shared@example.test",
        organization="Nova Labs",
        location="Lisbon",
    )
    diff_org_b = _entity(
        "ent_org_c",
        "Different Display",
        email="shared@example.test",
        organization="Other Holdings",
        location="Porto",
    )
    match_eval = matcher.evaluate_pair(same_org, same_org_b)
    conflict_eval = matcher.evaluate_pair(same_org, diff_org_b)
    assert not any(record.id == "conflicting_secondary_field" for record in match_eval.signals)
    penalties = [
        record for record in conflict_eval.signals if record.id == "conflicting_secondary_field"
    ]
    assert len(penalties) == 2
    assert all(record.negative for record in penalties)
    assert conflict_eval.score < match_eval.score


def test_matcher_alias_and_avatar_signal_from_stored_hash() -> None:
    left = _entity("a", "Person One", attributes={"avatar_dhash": "00ff00ff00ff00ff"})
    right = _entity("b", "Person Two", attributes={"avatar_dhash": "00ff00ff00ff00fe"})
    matcher = HeuristicIdentityMatcher()
    evaluation = matcher.evaluate_pair(left, right)
    avatar_records = [r for r in evaluation.signals if r.id == "avatar_phash_match"]
    assert len(avatar_records) == 1
    assert avatar_records[0].effective > 0.0
    assert any("Hamming distance 1" in reason for reason in evaluation.reasons)
    assert evaluate_avatar_signal_distant(matcher) is False
    alias = SignalIdentityMatcher()
    assert alias.name == "signals"
    assert alias.suggest([left, right], threshold=0.6)
    assert get_identity_matcher_from_env().name == "heuristic"


def evaluate_avatar_signal_distant(matcher: HeuristicIdentityMatcher) -> bool:
    left = _entity("x", "Alpha Person", attributes={"photo_dhash": "00000000000000ff"})
    right = _entity("y", "Beta Person", attributes={"photo_dhash": "ffffffffffffffff"})
    evaluation = matcher.evaluate_pair(left, right)
    return any(record.id == "avatar_phash_match" for record in evaluation.signals)
