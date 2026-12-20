"""Bounded identifier pivot engine.

The engine expands identifiers discovered from one service into further
identifiers, with a hard depth ceiling, multiplicative confidence decay,
threshold gating, normalized-identifier deduplication, cycle/self-loop
suppression, and an interactive approval hook for conservative investigations.
"""

from __future__ import annotations

import itertools
import re
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .identity_signals import decay_path

MAX_DEPTH_CEILING = 3
MAX_PERMUTATION_TOKENS = 3
MAX_PERMUTATION_RESULTS = 24
PERMUTATION_SEED_CONFIDENCE = 0.75
_PERMUTATION_SEPARATORS = ("", ".", "_", "-")

UsernameKinds = frozenset({"username", "handle"})


def _normalize_identifier_value(kind: str, value: str) -> str:
    raw = value.strip()
    if kind == "email":
        return raw.lower()
    if kind in UsernameKinds:
        return raw.lstrip("@").lower()
    if kind == "phone":
        compact = re.sub(r"[\s().\-]", "", raw)
        if compact.startswith("+"):
            digits = re.sub(r"\D", "", compact[1:])
            return f"+{digits}" if digits else ""
        digits = re.sub(r"\D", "", compact)
        return digits if digits else raw.lower()
    if kind in {"url", "profile_url"}:
        cleaned = raw.rstrip("/")
        if "://" in cleaned:
            try:
                parts = urlsplit(cleaned)
            except ValueError:
                return cleaned.lower()
            if parts.scheme and parts.hostname:
                host = parts.hostname.lower()
                if parts.port and parts.port not in (80, 443):
                    host = f"{host}:{parts.port}"
                path = parts.path.rstrip("/")
                query = f"?{parts.query}" if parts.query else ""
                return f"{parts.scheme.lower()}://{host}{path}{query}"
        return cleaned.lower()
    if kind in {"domain", "ens"}:
        cleaned = raw.rstrip(".").lower()
        if any(ord(ch) > 127 for ch in cleaned):
            try:
                return cleaned.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return cleaned
        return cleaned
    if kind in {"evm_address", "wallet"}:
        return raw.lower()
    if kind in {"name", "organization", "company", "topic", "location"}:
        return " ".join(raw.casefold().split())
    return " ".join(raw.casefold().split())


@dataclass(frozen=True)
class Identifier:
    kind: str
    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise ValueError("identifier kind must not be empty")
        if not isinstance(self.value, str):
            raise ValueError("identifier value must be a string")
        kind = self.kind.strip().lower()
        normalized = _normalize_identifier_value(kind, self.value)
        if not normalized:
            raise ValueError("identifier value must not be empty")
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "value", normalized)

    @property
    def key(self) -> tuple[str, str]:
        return (self.kind, self.value)


@dataclass(frozen=True)
class Discovery:
    identifier: Identifier
    confidence: float
    signal: str = "oneway_bio_link"

    def __post_init__(self) -> None:
        if not isinstance(self.identifier, Identifier):
            raise ValueError("discovery identifier must be an Identifier")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("discovery confidence must be between 0 and 1")
        signal = self.signal.strip() if isinstance(self.signal, str) else ""
        if not signal:
            signal = "oneway_bio_link"
        object.__setattr__(self, "signal", signal)


@dataclass(frozen=True)
class PivotCandidate:
    identifier: Identifier
    confidence: float
    depth: int
    origin: Identifier | None = None
    signal: str = "oneway_bio_link"
    path: tuple[Identifier, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not isinstance(self.identifier, Identifier):
            raise ValueError("candidate identifier must be an Identifier")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("candidate confidence must be between 0 and 1")
        if not isinstance(self.depth, int) or self.depth < 0:
            raise ValueError("candidate depth must be a non-negative integer")
        signal = self.signal.strip() if isinstance(self.signal, str) else ""
        if not signal:
            signal = "oneway_bio_link"
        object.__setattr__(self, "signal", signal)


def generate_handle_permutations(
    handle: str,
    *,
    max_tokens: int = MAX_PERMUTATION_TOKENS,
    max_results: int = MAX_PERMUTATION_RESULTS,
) -> list[str]:
    """Generate bounded handle variants from up to three split tokens.

    The output is deterministic, deduplicated, excludes the original handle,
    and is hard-capped by ``max_results`` (so long handles never explode
    factorially).
    """

    cleaned = handle.strip().lstrip("@").lower()
    tokens = [token for token in re.split(r"[._\-\s]+", cleaned) if token]
    token_cap = max(1, min(int(max_tokens), MAX_PERMUTATION_TOKENS))
    tokens = tokens[:token_cap]
    if len(tokens) < 2:
        return []
    sequences: list[tuple[str, ...]] = []
    for size in range(2, len(tokens) + 1):
        for combo in itertools.combinations(tokens, size):
            sequences.append(combo)
            reversed_combo = tuple(reversed(combo))
            if reversed_combo != combo:
                sequences.append(reversed_combo)
    seen: set[str] = {cleaned}
    variants: list[str] = []
    limit = max(0, int(max_results))
    for sequence in sequences:
        for separator in _PERMUTATION_SEPARATORS:
            variant = separator.join(sequence)
            if variant in seen:
                continue
            seen.add(variant)
            variants.append(variant)
            if len(variants) >= limit:
                return variants
    return variants


ExpandResult = Discovery | Iterable[Discovery] | Sequence[Discovery] | None
ExpandFn = Callable[[Identifier], ExpandResult]
ApproveFn = Callable[[PivotCandidate], bool]


def _iter_discoveries(result: ExpandResult) -> list[Discovery]:
    if result is None:
        return []
    if isinstance(result, Discovery):
        return [result]
    if isinstance(result, (str, bytes)):
        return []
    if isinstance(result, Iterable):
        collected: list[Discovery] = []
        try:
            for item in result:
                if isinstance(item, Discovery):
                    collected.append(item)
        except Exception:
            return collected
        return collected
    return []


class PivotEngine:
    """Bounded, confidence-decayed identifier pivot traversal."""

    MAX_DEPTH_CEILING = MAX_DEPTH_CEILING

    def __init__(
        self,
        mode: str = "interactive",
        max_depth: int = 2,
        min_confidence_to_pivot: float = 0.5,
        permutations: bool = False,
    ) -> None:
        normalized_mode = mode.strip().lower()
        if normalized_mode not in {"auto", "interactive"}:
            raise ValueError("pivot mode must be 'auto' or 'interactive'")
        self.mode = normalized_mode
        self.max_depth = max(0, min(int(max_depth), MAX_DEPTH_CEILING))
        self.min_confidence_to_pivot = max(0.0, min(1.0, float(min_confidence_to_pivot)))
        self.permutations = bool(permutations)

    # ------------------------------------------------------------- helpers

    def handle_permutations(self, seed: Identifier) -> list[Identifier]:
        if seed.kind not in UsernameKinds:
            return []
        return [
            Identifier(seed.kind, variant) for variant in generate_handle_permutations(seed.value)
        ]

    @staticmethod
    def _seed_candidate(seed: Identifier | Discovery) -> PivotCandidate:
        if isinstance(seed, Discovery):
            identifier = seed.identifier
            confidence = seed.confidence
            signal = seed.signal
        elif isinstance(seed, Identifier):
            identifier = seed
            confidence = 1.0
            signal = "seed"
        else:
            raise ValueError("seed must be an Identifier or Discovery")
        return PivotCandidate(
            identifier=identifier,
            confidence=confidence,
            depth=0,
            origin=identifier,
            signal=signal,
            path=(identifier,),
        )

    @staticmethod
    def _ask(approve: ApproveFn, candidate: PivotCandidate) -> bool:
        try:
            return bool(approve(candidate))
        except Exception:
            return False

    # --------------------------------------------------------------- public

    def run(
        self,
        seed: Identifier | Discovery,
        expand_fn: ExpandFn,
        *,
        approve: ApproveFn | None = None,
    ) -> list[PivotCandidate]:
        if self.mode == "interactive":
            if approve is None:
                raise ValueError(
                    "interactive pivot mode requires an approve callback or run_interactive()"
                )
            return self._traverse(seed, expand_fn, approve)
        return self._traverse(seed, expand_fn, None)

    def run_auto(
        self,
        seed: Identifier | Discovery,
        expand_fn: ExpandFn,
    ) -> list[PivotCandidate]:
        return self._traverse(seed, expand_fn, None)

    def run_interactive(
        self,
        seed: Identifier | Discovery,
        expand_fn: ExpandFn,
        approve: ApproveFn,
    ) -> list[PivotCandidate]:
        return self._traverse(seed, expand_fn, approve)

    # ------------------------------------------------------------- traversal

    def _traverse(
        self,
        seed: Identifier | Discovery,
        expand_fn: ExpandFn,
        approve: ApproveFn | None,
    ) -> list[PivotCandidate]:
        seed_candidate = self._seed_candidate(seed)
        seed_identifier = seed_candidate.identifier
        candidates: dict[Identifier, PivotCandidate] = {seed_identifier: seed_candidate}
        expanded_confidence: dict[Identifier, float] = {}
        decisions: dict[Identifier, bool] = {}
        decision_signals: dict[Identifier, str] = {}
        queue: deque[Identifier] = deque([seed_identifier])
        in_queue: set[Identifier] = {seed_identifier}

        def enqueue(identifier: Identifier) -> None:
            if identifier in in_queue:
                return
            in_queue.add(identifier)
            queue.append(identifier)

        def register(candidate: PivotCandidate) -> bool:
            existing = candidates.get(candidate.identifier)
            if existing is None:
                candidates[candidate.identifier] = candidate
                return True
            if candidate.confidence > existing.confidence + 1e-9:
                candidates[candidate.identifier] = candidate
                return True
            if existing.signal == "handle_permutation" and candidate.signal != "handle_permutation":
                # A real discovery must never be shadowed by an earlier
                # speculative handle-permutation seed.
                candidates[candidate.identifier] = candidate
                return True
            return False

        if self.permutations:
            for permuted in self.handle_permutations(seed_identifier):
                if permuted in candidates:
                    continue
                perm_candidate = PivotCandidate(
                    identifier=permuted,
                    confidence=round(
                        seed_candidate.confidence * PERMUTATION_SEED_CONFIDENCE,
                        6,
                    ),
                    depth=0,
                    origin=seed_identifier,
                    signal="handle_permutation",
                    path=(seed_identifier, permuted),
                )
                candidates[permuted] = perm_candidate
                if (
                    seed_candidate.confidence > 0.0
                    and perm_candidate.confidence + 1e-12 >= self.min_confidence_to_pivot
                    and self.max_depth > 0
                ):
                    enqueue(permuted)

        while queue:
            identifier = queue.popleft()
            in_queue.discard(identifier)
            candidate = candidates.get(identifier)
            if candidate is None:
                continue
            if candidate.depth >= self.max_depth:
                continue
            if candidate.confidence + 1e-12 < self.min_confidence_to_pivot:
                continue
            previous_expansion = expanded_confidence.get(identifier)
            if previous_expansion is not None and candidate.confidence <= previous_expansion + 1e-9:
                continue

            if approve is not None and identifier != seed_identifier:
                if identifier in decisions:
                    allowed = decisions[identifier]
                    if (
                        not allowed
                        and decision_signals.get(identifier) == "handle_permutation"
                        and candidate.signal != "handle_permutation"
                    ):
                        allowed = self._ask(approve, candidate)
                        decisions[identifier] = allowed
                        decision_signals[identifier] = candidate.signal
                else:
                    allowed = self._ask(approve, candidate)
                    decisions[identifier] = allowed
                    decision_signals[identifier] = candidate.signal
                if not allowed:
                    continue

            expanded_confidence[identifier] = max(
                previous_expansion if previous_expansion is not None else -1.0,
                candidate.confidence,
            )
            try:
                raw_result = expand_fn(identifier)
            except Exception:
                raw_result = None
            discoveries = _iter_discoveries(raw_result)
            for discovery in discoveries:
                child_identifier = discovery.identifier
                if child_identifier == identifier:
                    continue
                if child_identifier in candidate.path:
                    continue
                child_depth = candidate.depth + 1
                if child_depth > self.max_depth:
                    continue
                child_confidence = round(
                    decay_path([candidate.confidence, discovery.confidence]),
                    6,
                )
                child = PivotCandidate(
                    identifier=child_identifier,
                    confidence=child_confidence,
                    depth=child_depth,
                    origin=identifier,
                    signal=discovery.signal,
                    path=(*candidate.path, child_identifier),
                )
                changed = register(child)
                if not changed:
                    continue
                if (
                    child.depth < self.max_depth
                    and child_confidence + 1e-12 >= self.min_confidence_to_pivot
                ):
                    enqueue(child_identifier)
        return list(candidates.values())


def pivot_candidates_to_dicts(candidates: Sequence[PivotCandidate]) -> list[dict[str, Any]]:
    """Serialize pivot candidates for future API/service integration."""

    return [
        {
            "kind": candidate.identifier.kind,
            "value": candidate.identifier.value,
            "confidence": candidate.confidence,
            "depth": candidate.depth,
            "origin": (
                {"kind": candidate.origin.kind, "value": candidate.origin.value}
                if candidate.origin is not None
                else None
            ),
            "signal": candidate.signal,
            "path": [{"kind": item.kind, "value": item.value} for item in candidate.path],
        }
        for candidate in candidates
    ]
