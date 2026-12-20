from __future__ import annotations

from collections.abc import Iterator

import pytest

from scout.pivot import (
    MAX_DEPTH_CEILING,
    MAX_PERMUTATION_RESULTS,
    Discovery,
    ExpandResult,
    Identifier,
    PivotCandidate,
    PivotEngine,
    generate_handle_permutations,
    pivot_candidates_to_dicts,
)


def test_identifier_normalization_per_kind() -> None:
    assert Identifier("email", "  Alice@Example.COM ").value == "alice@example.com"
    username = Identifier("username", "  @Alice ")
    assert username.kind == "username"
    assert username.value == "alice"
    assert Identifier("phone", " +1 (415) 555-2671 ").value == "+14155552671"
    assert Identifier("domain", "Example.COM.").value == "example.com"
    assert Identifier("profile_url", "https://GitHub.com/Alice/").value == (
        "https://github.com/Alice"
    )
    assert Identifier("name", "  Alice   Smith ").value == "alice smith"
    assert Identifier("username", "@Alice") == Identifier("username", "alice")
    with pytest.raises(ValueError):
        Identifier("", "value")
    with pytest.raises(ValueError):
        Identifier("username", "  @")


def test_discovery_defaults_and_validation() -> None:
    identifier = Identifier("username", "bob")
    discovery = Discovery(identifier, 0.8)
    assert discovery.signal == "oneway_bio_link"
    assert Discovery(identifier, 0.4, "profile_link").signal == "profile_link"
    with pytest.raises(ValueError):
        Discovery(identifier, 1.5)
    with pytest.raises(ValueError):
        Discovery(identifier, -0.1)


def test_depth_ceiling_is_clamped() -> None:
    assert PivotEngine(mode="auto", max_depth=99).max_depth == MAX_DEPTH_CEILING
    assert MAX_DEPTH_CEILING == 3
    assert PivotEngine(mode="auto", max_depth=2).max_depth == 2
    assert PivotEngine(mode="auto", max_depth=-4).max_depth == 0
    engine = PivotEngine(mode="auto", max_depth=10)
    seed = Identifier("username", "seed")
    chain = {
        "seed": "n1",
        "n1": "n2",
        "n2": "n3",
        "n3": "n4",
        "n4": "n5",
    }

    def expand(identifier: Identifier) -> list[Discovery]:
        target = chain.get(identifier.value)
        if target is None:
            return []
        return [Discovery(Identifier("username", target), 0.95)]

    results = engine.run(seed, expand)
    assert max(candidate.depth for candidate in results) == MAX_DEPTH_CEILING
    by_name = {candidate.identifier.value: candidate for candidate in results}
    assert "n3" in by_name
    assert "n4" not in by_name
    with pytest.raises(ValueError):
        PivotEngine(mode="nonsense")
    with pytest.raises(ValueError):
        PivotEngine().run(seed, expand)


def test_confidence_decays_and_threshold_gates_expansion() -> None:
    engine = PivotEngine(mode="auto", max_depth=3, min_confidence_to_pivot=0.5)
    seed = Identifier("username", "a")
    expanded: list[str] = []

    def expand(identifier: Identifier) -> list[Discovery]:
        expanded.append(identifier.value)
        if identifier.value == "a":
            return [Discovery(Identifier("username", "b"), 0.8)]
        if identifier.value == "b":
            return [Discovery(Identifier("username", "c"), 0.5)]
        if identifier.value == "c":
            return [Discovery(Identifier("username", "d"), 0.9)]
        return []

    results = engine.run(seed, expand)
    by_name = {candidate.identifier.value: candidate for candidate in results}
    assert by_name["a"].confidence == 1.0
    assert by_name["b"].confidence == pytest.approx(0.8)
    assert by_name["c"].confidence == pytest.approx(0.4)
    assert by_name["c"].depth == 2
    assert "d" not in by_name
    assert expanded == ["a", "b"]

    lower_engine = PivotEngine(
        mode="auto",
        max_depth=3,
        min_confidence_to_pivot=0.3,
    )
    expanded.clear()
    lower_results = lower_engine.run(seed, expand)
    lower_by_name = {candidate.identifier.value: candidate for candidate in lower_results}
    assert "d" in lower_by_name
    assert lower_by_name["d"].depth == 3
    assert lower_by_name["d"].confidence == pytest.approx(0.4 * 0.9)
    assert expanded == ["a", "b", "c"]


def test_cycles_self_loops_and_duplicate_identifiers_are_dropped() -> None:
    engine = PivotEngine(mode="auto", max_depth=3, min_confidence_to_pivot=0.4)
    seed = Identifier("username", "@Seed")
    calls: list[str] = []

    def expand(identifier: Identifier) -> list[Discovery]:
        calls.append(identifier.value)
        if identifier.value == "seed":
            return [
                Discovery(Identifier("username", "seed"), 0.9),
                Discovery(Identifier("username", "B"), 0.8, "oneway_bio_link"),
                Discovery(Identifier("username", "@b"), 0.9, "profile_link"),
            ]
        if identifier.value == "b":
            return [
                Discovery(Identifier("username", "seed"), 0.9),
                Discovery(Identifier("username", "c"), 0.8),
                Discovery(Identifier("username", "C"), 0.7),
            ]
        return []

    results = engine.run(seed, expand)
    values = [candidate.identifier.value for candidate in results]
    assert values.count("seed") == 1
    assert values.count("b") == 1
    assert values.count("c") == 1
    assert calls == ["seed", "b", "c"]
    by_name = {candidate.identifier.value: candidate for candidate in results}
    assert by_name["b"].confidence == pytest.approx(0.9)
    assert by_name["b"].signal == "profile_link"
    assert by_name["c"].confidence == pytest.approx(0.9 * 0.8)
    assert [item.value for item in by_name["b"].path] == ["seed", "b"]


def test_expand_failures_and_empty_results_are_safe() -> None:
    engine = PivotEngine(mode="auto", max_depth=2, min_confidence_to_pivot=0.5)
    seed = Identifier("username", "start")

    def expand_none(identifier: Identifier) -> None:
        return None

    results = engine.run(seed, expand_none)
    assert [candidate.identifier.value for candidate in results] == ["start"]

    def expand_raises(identifier: Identifier) -> list[Discovery]:
        if identifier.value == "start":
            return [Discovery(Identifier("username", "broken"), 0.9)]
        raise RuntimeError("upstream error")

    results2 = engine.run(seed, expand_raises)
    assert {candidate.identifier.value for candidate in results2} >= {"start", "broken"}

    def expand_generator(identifier: Identifier) -> ExpandResult:
        if identifier.value == "start":

            def generator() -> Iterator[Discovery]:
                yield Discovery(Identifier("username", "next"), 0.9)
                raise RuntimeError("stream interrupted")

            return generator()
        return []

    results3 = engine.run(seed, expand_generator)
    assert "next" in {candidate.identifier.value for candidate in results3}


def test_handle_permutations_are_bounded_and_deduplicated() -> None:
    handle = "John.Doe.Smith.Extra.Tokens.Here"
    variants = generate_handle_permutations(handle)
    assert variants
    assert len(variants) <= MAX_PERMUTATION_RESULTS
    assert len(set(variants)) == len(variants)
    assert all(variant != handle.lower() for variant in variants)
    assert "john_doe" in variants
    assert all(token not in variant for variant in variants for token in ("extra", "tokens"))
    assert generate_handle_permutations("single") == []
    long_handle = "a.b.c.d.e.f.g.h.i.j.k.l"
    long_variants = generate_handle_permutations(long_handle)
    assert len(long_variants) <= MAX_PERMUTATION_RESULTS
    assert len(long_variants) < 100


def test_permutation_seeds_are_depth_zero_and_do_not_shadow_real_discovery() -> None:
    engine = PivotEngine(
        mode="auto",
        max_depth=2,
        min_confidence_to_pivot=0.5,
        permutations=True,
    )
    seed = Identifier("username", "john.doe")
    calls: list[str] = []

    def expand(identifier: Identifier) -> list[Discovery]:
        calls.append(identifier.value)
        if identifier.value == "john.doe":
            return [
                Discovery(
                    Identifier("username", "johndoe"),
                    0.9,
                    "oneway_bio_link",
                )
            ]
        if identifier.value == "johndoe":
            return [Discovery(Identifier("domain", "johndoe.example"), 0.8)]
        return []

    results = engine.run(seed, expand)
    by_key = {(c.identifier.kind, c.identifier.value): c for c in results}
    perm_seeds = [c for c in results if c.signal == "handle_permutation"]
    assert perm_seeds
    assert all(c.depth == 0 for c in perm_seeds)
    real = by_key[("username", "johndoe")]
    assert real.depth == 1
    assert real.signal == "oneway_bio_link"
    assert real.confidence == pytest.approx(0.9)
    assert ("domain", "johndoe.example") in by_key
    assert calls.count("johndoe") == 1
    # Non-username seeds produce no handle permutations.
    assert engine.handle_permutations(Identifier("email", "john.doe@example.test")) == []


def test_interactive_mode_requires_approval_per_hop() -> None:
    engine = PivotEngine(mode="interactive", max_depth=2, min_confidence_to_pivot=0.5)
    seed = Identifier("username", "alice")
    expanded: list[str] = []
    approvals: list[tuple[str, int, float]] = []

    def expand(identifier: Identifier) -> list[Discovery]:
        expanded.append(identifier.value)
        if identifier.value == "alice":
            return [
                Discovery(Identifier("username", "bob"), 0.8),
                Discovery(Identifier("username", "carol"), 0.8),
            ]
        if identifier.value == "bob":
            return [Discovery(Identifier("username", "dave"), 0.9)]
        if identifier.value == "carol":
            return [Discovery(Identifier("username", "eve"), 0.9)]
        return []

    def approve(candidate: PivotCandidate) -> bool:
        approvals.append((candidate.identifier.value, candidate.depth, candidate.confidence))
        return candidate.identifier.value == "bob"

    results = engine.run_interactive(seed, expand, approve)
    by_name = {candidate.identifier.value: candidate for candidate in results}
    assert expanded == ["alice", "bob"]
    assert "dave" in by_name
    assert "eve" not in by_name
    assert "carol" in by_name
    assert [(name, depth) for name, depth, _ in approvals] == [
        ("bob", 1),
        ("carol", 1),
    ]
    assert all(confidence == pytest.approx(0.8) for _, _, confidence in approvals)
    # Relative to seed 'alice', 'dave' decayed twice.
    assert by_name["dave"].confidence == pytest.approx(0.8 * 0.9)

    # Approve callback exceptions are treated as rejection, never crash.
    def exploding_approve(candidate: PivotCandidate) -> bool:
        raise RuntimeError("operator unavailable")

    safe_results = engine.run_interactive(seed, expand, exploding_approve)
    assert {candidate.identifier.value for candidate in safe_results} == {
        "alice",
        "bob",
        "carol",
    }


def test_interactive_approval_surfaces_each_candidate_once() -> None:
    engine = PivotEngine(mode="interactive", max_depth=2, min_confidence_to_pivot=0.5)
    seed = Identifier("username", "root")
    approved: list[str] = []

    def expand(identifier: Identifier) -> list[Discovery]:
        if identifier.value == "root":
            return [
                Discovery(Identifier("username", "child"), 0.8),
                Discovery(Identifier("username", "@Child"), 0.9),
            ]
        return []

    def approve(candidate: PivotCandidate) -> bool:
        approved.append(candidate.identifier.value)
        return True

    results = engine.run_interactive(seed, expand, approve)
    assert approved == ["child"]
    child = next(c for c in results if c.identifier.value == "child")
    assert child.confidence == pytest.approx(0.9)


def test_pivot_candidates_serialization() -> None:
    candidate = PivotCandidate(
        identifier=Identifier("username", "alice"),
        confidence=0.75,
        depth=1,
        origin=Identifier("username", "seed"),
        signal="profile_link",
        path=(Identifier("username", "seed"), Identifier("username", "alice")),
    )
    serialized = pivot_candidates_to_dicts([candidate])
    assert serialized[0]["kind"] == "username"
    assert serialized[0]["value"] == "alice"
    assert serialized[0]["origin"] == {"kind": "username", "value": "seed"}
    assert serialized[0]["path"][0]["value"] == "seed"
    with pytest.raises(ValueError):
        PivotCandidate(Identifier("username", "x"), 2.0, 0)
    with pytest.raises(ValueError):
        PivotCandidate(Identifier("username", "x"), 0.5, -1)
