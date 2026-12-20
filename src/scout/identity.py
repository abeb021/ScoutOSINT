"""Identity-resolution candidate scoring with pluggable matchers.

The built-in heuristic matcher is evidence-weighted: each observation maps to
a catalogued signal with a category/weight, positive signals combine with a
noisy-OR, and conflicting evidence subtracts a penalty.  Every candidate keeps
its human-readable ``reasons`` list and now also exposes the structured
``signals`` breakdown.
"""

from __future__ import annotations

import math
import os
import re
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

import httpx
from pydantic import Field

from .domain.base import NonEmptyStr, ScoutModel
from .domain.research_map import EntityNode
from .identity_images import (
    AVATAR_DHASH_KEYS,
    extract_entity_dhash,
    hamming_distance,
)
from .identity_signals import (
    SIGNAL_CATALOG as SIGNAL_CATALOG,
)
from .identity_signals import (
    SignalCategory as SignalCategory,
)
from .identity_signals import (
    SignalDefinition as SignalDefinition,
)
from .identity_signals import (
    SignalHit as SignalHit,
)
from .identity_signals import (
    SignalRecord as SignalRecord,
)
from .identity_signals import (
    ascii_fold as ascii_fold,
)
from .identity_signals import (
    ascii_fold_survival as ascii_fold_survival,
)
from .identity_signals import (
    ascii_fold_survives as ascii_fold_survives,
)
from .identity_signals import (
    decay_path as decay_path,
)
from .identity_signals import (
    get_signal_definition as get_signal_definition,
)
from .identity_signals import (
    handle_rarity as handle_rarity,
)
from .identity_signals import (
    jaro_winkler as jaro_winkler,
)
from .identity_signals import (
    list_signal_catalog as list_signal_catalog,
)
from .identity_signals import (
    match_names as match_names,
)
from .identity_signals import (
    name_rarity as name_rarity,
)
from .identity_signals import (
    name_similarity as name_similarity,
)
from .identity_signals import (
    noisy_or as noisy_or,
)
from .identity_signals import (
    score_signal_hits as score_signal_hits,
)
from .identity_signals import (
    shannon_entropy as shannon_entropy,
)
from .identity_signals import (
    soundex as soundex,
)
from .identity_signals import (
    tokenize_name as tokenize_name,
)

_EMAIL_IDENTIFIER_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_IDENTIFIER_RE = re.compile(r"^\+?[\d().\-\s]{7,32}$")


class IdentityCandidate(ScoutModel):
    source_id: NonEmptyStr
    target_id: NonEmptyStr
    source_name: NonEmptyStr
    target_name: NonEmptyStr
    score: float = Field(ge=0.0, le=1.0)
    confidence: Literal["low", "medium", "high"]
    reasons: list[NonEmptyStr] = Field(default_factory=list)
    matcher_name: NonEmptyStr = "heuristic"
    signals: list[SignalRecord] = Field(default_factory=list)


@dataclass(frozen=True)
class PairEvaluation:
    score: float
    signals: list[SignalRecord]
    reasons: list[str]


class IdentityMatcher(ABC):
    name: str = "base"

    @abstractmethod
    def suggest(
        self,
        entities: Sequence[EntityNode],
        *,
        threshold: float = 0.35,
    ) -> list[IdentityCandidate]:
        """Return scored candidate entity pairs."""


def _confidence(score: float) -> Literal["low", "medium", "high"]:
    if score >= 0.75:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low"


def _normalize(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().lstrip("@").lower())


def _canonical_email(value: str) -> str:
    return value.strip().lower()


def _phone_digits(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    return digits if len(digits) >= 7 else ""


def _canonical_profile_url(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return _normalize(cleaned).rstrip("/")
    if parts.scheme and parts.hostname:
        host = parts.hostname.lower()
        if parts.port and parts.port not in (80, 443):
            host = f"{host}:{parts.port}"
        path = parts.path.rstrip("/").lower()
        query = f"?{parts.query}" if parts.query else ""
        return f"{host}{path}{query}"
    return _normalize(cleaned).rstrip("/")


def _profile_parts(value: str) -> tuple[str, list[str]]:
    cleaned = value.strip()
    if "://" in cleaned:
        try:
            parts = urlsplit(cleaned)
        except ValueError:
            return "", []
        host = (parts.hostname or "").lower()
        path = parts.path
    elif "/" in cleaned:
        host, rest = cleaned.split("/", 1)
        host = host.lower()
        path = f"/{rest}"
    else:
        host = cleaned.lower()
        path = ""
    return host, [part for part in path.split("/") if part]


def _profile_host(value: str) -> str:
    host, _ = _profile_parts(value)
    return host


def _profile_conflict_strength(left_url: str, right_url: str) -> float:
    """Return conflict strength for two different explicit profile URLs.

    Cross-host URLs are often the same person on different platforms, so they
    only carry a half-strength penalty.  Same-host URLs conflict fully unless
    their first path segments clearly identify different platforms (for
    example ``/github/alice`` vs ``/social/alice``).
    """

    left_host, left_segments = _profile_parts(left_url)
    right_host, right_segments = _profile_parts(right_url)
    if not left_host or left_host != right_host:
        return 0.5
    if (
        len(left_segments) >= 2
        and len(right_segments) >= 2
        and left_segments[0].lower() != right_segments[0].lower()
    ):
        return 0.0
    return 1.0


def _canonical_username(value: str) -> str:
    return value.strip().lstrip("@").lower()


def _entity_emails(entity: EntityNode) -> list[str]:
    values: set[str] = set()
    if entity.email:
        email = _canonical_email(entity.email)
        if email:
            values.add(email)
    for item in entity.identifiers:
        stripped = item.strip()
        if _EMAIL_IDENTIFIER_RE.fullmatch(stripped):
            values.add(_canonical_email(stripped))
    return sorted(values)


def _entity_phones(entity: EntityNode) -> list[str]:
    values: set[str] = set()
    if entity.phone:
        digits = _phone_digits(entity.phone)
        if digits:
            values.add(digits)
    for item in entity.identifiers:
        stripped = item.strip()
        if _PHONE_IDENTIFIER_RE.fullmatch(stripped):
            digits = _phone_digits(stripped)
            if digits:
                values.add(digits)
    return sorted(values)


def _entity_profile_urls(entity: EntityNode) -> list[str]:
    if not entity.profile_url:
        return []
    canonical = _canonical_profile_url(entity.profile_url)
    return [canonical] if canonical else []


class HeuristicIdentityMatcher(IdentityMatcher):
    name = "heuristic"
    avatar_hamming_threshold = 10

    @staticmethod
    def _identity_values(entity: EntityNode) -> set[str]:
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

    def evaluate_pair(self, left: EntityNode, right: EntityNode) -> PairEvaluation:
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
            # Different usernames are common across platforms and are treated
            # as a penalty-only secondary field rather than a hard conflict.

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
            for value in self._identity_values(left) & self._identity_values(right)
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
            if distance <= self.avatar_hamming_threshold:
                threshold = max(1, self.avatar_hamming_threshold)
                strength = max(0.0, 1.0 - 0.5 * distance / threshold)
                hits.append(
                    SignalHit(
                        "avatar_phash_match",
                        round(strength, 4),
                        "avatar perceptual hash match "
                        f"(Hamming distance {distance} <= {self.avatar_hamming_threshold})",
                    )
                )

        # Secondary fields are penalty-only: a mismatch lowers the score, while
        # a match never raises it.
        for field_name in ("organization", "location"):
            left_value = getattr(left, field_name)
            right_value = getattr(right, field_name)
            if (
                isinstance(left_value, str)
                and isinstance(right_value, str)
                and left_value.strip()
                and right_value.strip()
                and " ".join(left_value.casefold().split())
                != " ".join(right_value.casefold().split())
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
        return PairEvaluation(
            score=round(raw_score, 4),
            signals=records,
            reasons=reasons,
        )

    def score_pair(self, left: EntityNode, right: EntityNode) -> tuple[float, list[str]]:
        evaluation = self.evaluate_pair(left, right)
        return evaluation.score, evaluation.reasons

    @staticmethod
    def _has_positive_evidence(signals: Sequence[SignalRecord]) -> bool:
        return any(not record.negative and record.effective > 0.0 for record in signals)

    def suggest(
        self,
        entities: Sequence[EntityNode],
        *,
        threshold: float = 0.35,
    ) -> list[IdentityCandidate]:
        candidates: list[IdentityCandidate] = []
        ordered = sorted(entities, key=lambda item: item.id)
        for index, left in enumerate(ordered):
            for right in ordered[index + 1 :]:
                if left.id == right.id:
                    continue
                evaluation = self.evaluate_pair(left, right)
                if (
                    evaluation.score < threshold
                    or not evaluation.reasons
                    or not self._has_positive_evidence(evaluation.signals)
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
                        matcher_name=self.name,
                        signals=evaluation.signals,
                    )
                )
        return sorted(candidates, key=lambda item: (-item.score, item.source_id, item.target_id))


class SignalIdentityMatcher(HeuristicIdentityMatcher):
    """Explicit alias name for the evidence-weighted signal matcher."""

    name = "signals"


class EmbeddingIdentityMatcher(IdentityMatcher):
    """Optional OpenAI-compatible embeddings matcher (bring-your-own endpoint/key)."""

    name = "embedding"

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: str = "",
        timeout: float = 30.0,
        client: httpx.Client | None = None,
        heuristic: HeuristicIdentityMatcher | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self._client = client
        self.heuristic = heuristic or HeuristicIdentityMatcher()
        self.capabilities = {"embeddings": True}

    @classmethod
    def from_env(cls) -> EmbeddingIdentityMatcher | None:
        base_url = os.environ.get("SCOUT_EMBEDDING_BASE_URL", "").strip()
        model = os.environ.get("SCOUT_EMBEDDING_MODEL", "").strip()
        if not base_url or not model:
            return None
        api_key = (
            os.environ.get("SCOUT_EMBEDDING_API_KEY", "").strip()
            or os.environ.get("SCOUT_LLM_API_KEY", "").strip()
        )
        return cls(
            base_url=base_url,
            model=model,
            api_key=api_key,
            timeout=float(os.environ.get("SCOUT_EMBEDDING_TIMEOUT", "30")),
        )

    def _embedding_text(self, entity: EntityNode) -> str:
        attrs = " ".join(f"{key}={value}" for key, value in sorted(entity.attributes.items()))
        identifiers = " ".join(entity.identifiers)
        identity = " ".join(
            value
            for value in (
                entity.username,
                entity.email,
                entity.phone,
                entity.organization,
                entity.location,
                entity.profile_url,
                " ".join(entity.platforms),
            )
            if value
        )
        return (
            f"{entity.entity_type.value} {entity.name} {identifiers} {identity} "
            f"{attrs} {entity.notes or ''}"
        ).strip()

    def _embed(self, texts: list[str]) -> list[list[float]]:
        endpoint = f"{self.base_url}/embeddings"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        client = self._client or httpx.Client(timeout=self.timeout)
        owns = self._client is None
        try:
            response = client.post(
                endpoint,
                headers=headers,
                json={"model": self.model, "input": texts},
            )
            if response.status_code >= 400:
                raise ValueError(f"embedding endpoint returned HTTP {response.status_code}")
            data = response.json()
        except httpx.HTTPError as exc:
            raise ValueError(f"embedding request failed: {exc}") from exc
        finally:
            if owns:
                client.close()
        items = data.get("data") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise ValueError("embedding endpoint returned unexpected response shape")
        vectors: list[list[float]] = []
        for item in sorted(items, key=lambda entry: entry.get("index", 0)):
            embedding = item.get("embedding") if isinstance(item, dict) else None
            if not isinstance(embedding, list):
                raise ValueError("embedding item missing vector")
            vectors.append([float(value) for value in embedding])
        if len(vectors) != len(texts):
            raise ValueError("embedding endpoint returned wrong number of vectors")
        return vectors

    @staticmethod
    def _cosine(left: list[float], right: list[float]) -> float:
        if not left or not right or len(left) != len(right):
            return 0.0
        dot = sum(a * b for a, b in zip(left, right, strict=False))
        norm_left = math.sqrt(sum(a * a for a in left))
        norm_right = math.sqrt(sum(b * b for b in right))
        if norm_left == 0 or norm_right == 0:
            return 0.0
        return max(0.0, min(1.0, dot / (norm_left * norm_right)))

    def suggest(
        self,
        entities: Sequence[EntityNode],
        *,
        threshold: float = 0.35,
    ) -> list[IdentityCandidate]:
        ordered = sorted(entities, key=lambda item: item.id)
        if len(ordered) < 2:
            return []
        vectors = self._embed([self._embedding_text(entity) for entity in ordered])
        candidates: list[IdentityCandidate] = []
        for index, left in enumerate(ordered):
            for offset, right in enumerate(ordered[index + 1 :], start=index + 1):
                cosine = self._cosine(vectors[index], vectors[offset])
                evaluation = self.heuristic.evaluate_pair(left, right)
                score = round(
                    min(1.0, max(cosine, (cosine + evaluation.score) / 2)),
                    4,
                )
                if score < threshold:
                    continue
                combined_reasons = [f"embedding similarity {cosine:.2f}", *evaluation.reasons]
                candidates.append(
                    IdentityCandidate(
                        source_id=left.id,
                        target_id=right.id,
                        source_name=left.name,
                        target_name=right.name,
                        score=score,
                        confidence=_confidence(score),
                        reasons=combined_reasons,
                        matcher_name=self.name,
                        signals=evaluation.signals,
                    )
                )
        return sorted(candidates, key=lambda item: (-item.score, item.source_id, item.target_id))


MatcherFactory = Callable[[], IdentityMatcher]
_MATCHER_FACTORIES: dict[str, MatcherFactory] = {
    "heuristic": HeuristicIdentityMatcher,
    "signals": SignalIdentityMatcher,
}


def register_identity_matcher(name: str, factory: MatcherFactory) -> None:
    """Register a custom matcher factory (e.g. a bring-your-own ML adapter)."""

    _MATCHER_FACTORIES[name.strip().lower()] = factory


def get_identity_matcher_from_env() -> IdentityMatcher:
    name = os.environ.get("SCOUT_IDENTITY_MATCHER", "heuristic").strip().lower()
    if name == "embedding":
        matcher = EmbeddingIdentityMatcher.from_env()
        if matcher is None:
            raise ValueError(
                "SCOUT_IDENTITY_MATCHER=embedding requires "
                "SCOUT_EMBEDDING_BASE_URL and SCOUT_EMBEDDING_MODEL"
            )
        return matcher
    factory = _MATCHER_FACTORIES.get(name)
    if factory is None:
        raise ValueError(f"unknown identity matcher: {name}")
    return factory()
