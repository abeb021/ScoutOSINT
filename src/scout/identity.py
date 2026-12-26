"""Identity-resolution candidate scoring with pluggable matchers.

The built-in heuristic matcher is evidence-weighted: each observation maps to
a catalogued signal with a category/weight, positive signals combine with a
noisy-OR, and conflicting evidence subtracts a penalty.  Every candidate keeps
its human-readable ``reasons`` list and now also exposes the structured
``signals`` breakdown.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
from abc import ABC, abstractmethod
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

import httpx
from pydantic import Field, JsonValue

from .domain.base import NonEmptyStr, ScoutModel
from .domain.research_map import EntityNode, EntityType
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
from .security.pinned_http import PinnedHTTPTransport
from .security.url_safety import provider_connection_validator, validate_provider_base_url

_EMAIL_IDENTIFIER_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_IDENTIFIER_RE = re.compile(r"^\+?[\d().\-\s]{7,32}$")
_MAX_EMBEDDING_RESPONSE_BYTES = 2_000_000


def _validate_embedding_endpoint(url: str) -> str:
    try:
        return validate_provider_base_url(url, field="embedding endpoint URL")
    except ValueError as exc:
        raise ValueError(str(exc)) from exc


def _read_bounded_embedding_body(response: httpx.Response) -> bytes:
    max_bytes = _MAX_EMBEDDING_RESPONSE_BYTES
    declared = response.headers.get("content-length")
    if declared is not None and declared.strip().isdigit():
        if int(declared.strip()) > max_bytes:
            raise ValueError(f"embedding endpoint response exceeds {max_bytes} byte limit")
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"embedding endpoint response exceeds {max_bytes} byte limit")
        chunks.append(chunk)
    return b"".join(chunks)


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


def _profile_conflict_strength_parts(
    left_parts: tuple[str, tuple[str, ...]],
    right_parts: tuple[str, tuple[str, ...]],
) -> float:
    left_host, left_segments = left_parts
    right_host, right_segments = right_parts
    if not left_host or left_host != right_host:
        return 0.5
    if (
        len(left_segments) >= 2
        and len(right_segments) >= 2
        and left_segments[0].lower() != right_segments[0].lower()
    ):
        return 0.0
    return 1.0


def _profile_conflict_strength(left_url: str, right_url: str) -> float:
    """Return conflict strength for two different explicit profile URLs.

    Cross-host URLs are often the same person on different platforms, so they
    only carry a half-strength penalty.  Same-host URLs conflict fully unless
    their first path segments clearly identify different platforms (for
    example ``/github/alice`` vs ``/social/alice``).
    """

    left_host, left_segments = _profile_parts(left_url)
    right_host, right_segments = _profile_parts(right_url)
    return _profile_conflict_strength_parts(
        (left_host, tuple(left_segments)),
        (right_host, tuple(right_segments)),
    )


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


def _normalized_secondary(value: str | None) -> tuple[str, str]:
    if not isinstance(value, str):
        return "", ""
    display = value.strip()
    if not display:
        return "", ""
    return display, " ".join(value.casefold().split())


_AVATAR_DHASH_KEY_SET = frozenset(key.lower() for key in AVATAR_DHASH_KEYS)

_CANDIDATE_CACHE_MAXSIZE = 32
_EMBEDDING_VECTOR_CACHE_MAXSIZE = 4096
MAX_EMBEDDING_ENTITIES = 256


@dataclass(frozen=True)
class _EntityFeatures:
    """Normalized per-entity fields reused across every pair in a batch."""

    id: str
    name: str
    entity_type: EntityType
    emails: tuple[str, ...]
    phones: tuple[str, ...]
    profile_urls: tuple[str, ...]
    profile_parts: tuple[tuple[str, tuple[str, ...]], ...]
    username: str
    profile_raw_normalized: str
    identity_values: frozenset[str]
    platforms: frozenset[str]
    comparable_attributes: dict[str, JsonValue]
    dhash: str | None
    organization_display: str
    organization_key: str
    location_display: str
    location_key: str


class _EmbeddingVectorCache:
    """Bounded, thread-safe LRU cache of per-entity embedding vectors."""

    def __init__(self, maxsize: int = _EMBEDDING_VECTOR_CACHE_MAXSIZE) -> None:
        self._maxsize = max(1, maxsize)
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[object, ...], tuple[float, ...]] = OrderedDict()

    def get(self, key: tuple[object, ...]) -> tuple[float, ...] | None:
        with self._lock:
            value = self._entries.get(key)
            if value is None:
                return None
            self._entries.move_to_end(key)
            return value

    def put(self, key: tuple[object, ...], vector: Sequence[float]) -> None:
        stored = tuple(float(value) for value in vector)
        with self._lock:
            self._entries[key] = stored
            self._entries.move_to_end(key)
            while len(self._entries) > self._maxsize:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


class _SuggestResultCache:
    """Small thread-safe LRU cache for deterministic suggestion batches."""

    def __init__(self, maxsize: int = _CANDIDATE_CACHE_MAXSIZE) -> None:
        self._maxsize = max(1, maxsize)
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[object, ...], tuple[IdentityCandidate, ...]] = (
            OrderedDict()
        )

    def get(self, key: tuple[object, ...]) -> tuple[IdentityCandidate, ...] | None:
        with self._lock:
            value = self._entries.get(key)
            if value is None:
                return None
            self._entries.move_to_end(key)
            return value

    def put(
        self,
        key: tuple[object, ...],
        value: tuple[IdentityCandidate, ...],
    ) -> None:
        with self._lock:
            self._entries[key] = value
            self._entries.move_to_end(key)
            while len(self._entries) > self._maxsize:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def _clone_candidates(
    candidates: Sequence[IdentityCandidate],
) -> list[IdentityCandidate]:
    return [candidate.model_copy(deep=True) for candidate in candidates]


def _entity_cache_payload(entity: EntityNode) -> dict[str, object]:
    return {
        "id": entity.id,
        "name": entity.name,
        "entity_type": entity.entity_type.value,
        "identifiers": list(entity.identifiers),
        "username": entity.username,
        "email": entity.email,
        "phone": entity.phone,
        "profile_url": entity.profile_url,
        "platforms": list(entity.platforms),
        "attributes": entity.attributes,
        "organization": entity.organization,
        "location": entity.location,
    }


def _entities_digest(ordered: Sequence[EntityNode]) -> str:
    payload = [_entity_cache_payload(entity) for entity in ordered]
    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class HeuristicIdentityMatcher(IdentityMatcher):
    name = "heuristic"
    avatar_hamming_threshold = 10

    def __init__(self) -> None:
        self._suggest_cache = _SuggestResultCache()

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

    def _prepare_entity(self, entity: EntityNode) -> _EntityFeatures:
        profile_urls = tuple(_entity_profile_urls(entity))
        profile_parts = tuple(
            (host, tuple(segments))
            for host, segments in (_profile_parts(url) for url in profile_urls)
        )
        comparable_attributes: dict[str, JsonValue] = {
            key: value
            for key, value in entity.attributes.items()
            if key.lower() not in _AVATAR_DHASH_KEY_SET and value not in (None, "")
        }
        organization_display, organization_key = _normalized_secondary(entity.organization)
        location_display, location_key = _normalized_secondary(entity.location)
        return _EntityFeatures(
            id=entity.id,
            name=entity.name,
            entity_type=entity.entity_type,
            emails=tuple(_entity_emails(entity)),
            phones=tuple(_entity_phones(entity)),
            profile_urls=profile_urls,
            profile_parts=profile_parts,
            username=_canonical_username(entity.username) if entity.username else "",
            profile_raw_normalized=_normalize(entity.profile_url or ""),
            identity_values=frozenset(self._identity_values(entity)),
            platforms=frozenset(_normalize(item) for item in entity.platforms if item.strip()),
            comparable_attributes=comparable_attributes,
            dhash=extract_entity_dhash(entity),
            organization_display=organization_display,
            organization_key=organization_key,
            location_display=location_display,
            location_key=location_key,
        )

    def _cache_config(self) -> tuple[object, ...]:
        return (self.avatar_hamming_threshold,)

    def _cache_key(
        self,
        ordered: Sequence[EntityNode],
        threshold: float,
    ) -> tuple[object, ...]:
        return (
            _entities_digest(ordered),
            self.name,
            float(threshold),
            self._cache_config(),
        )

    def clear_cache(self) -> None:
        """Drop cached suggestions for this matcher instance."""

        self._suggest_cache.clear()

    def evaluate_pair(self, left: EntityNode, right: EntityNode) -> PairEvaluation:
        return self._evaluate_prepared(
            self._prepare_entity(left),
            self._prepare_entity(right),
        )

    def _evaluate_prepared(
        self,
        left: _EntityFeatures,
        right: _EntityFeatures,
    ) -> PairEvaluation:
        hits: list[SignalHit] = []

        left_emails = left.emails
        right_emails = right.emails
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

        left_phones = left.phones
        right_phones = right.phones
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

        left_profiles = left.profile_urls
        right_profiles = right.profile_urls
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
                _profile_conflict_strength_parts(left_parts, right_parts)
                for left_parts in left.profile_parts
                for right_parts in right.profile_parts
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
        left_username = left.username
        right_username = right.username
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
                left.profile_raw_normalized,
                right.profile_raw_normalized,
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
            for value in left.identity_values & right.identity_values
            if not _covered_by_typed(value)
        )
        for shared in shared_identifiers:
            hits.append(SignalHit("same_identifier", 1.0, f"shared identifier: {shared}"))

        left_platforms = left.platforms
        right_platforms = right.platforms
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

        shared_attrs = sorted(
            key
            for key in left.comparable_attributes.keys() & right.comparable_attributes.keys()
            if left.comparable_attributes[key] == right.comparable_attributes[key]
        )
        if shared_attrs:
            hits.append(
                SignalHit(
                    "shared_attributes",
                    1.0,
                    f"shared attribute(s): {', '.join(shared_attrs)}",
                )
            )

        left_hash = left.dhash
        right_hash = right.dhash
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
        for (
            field_name,
            left_display,
            left_key,
            right_display,
            right_key,
        ) in (
            (
                "organization",
                left.organization_display,
                left.organization_key,
                right.organization_display,
                right.organization_key,
            ),
            (
                "location",
                left.location_display,
                left.location_key,
                right.location_display,
                right.location_key,
            ),
        ):
            if left_key and right_key and left_key != right_key:
                hits.append(
                    SignalHit(
                        "conflicting_secondary_field",
                        1.0,
                        f"conflicting {field_name}: {left_display} vs {right_display}",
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
        ordered = sorted(entities, key=lambda item: item.id)
        if len(ordered) < 2:
            return []
        cache_key = self._cache_key(ordered, threshold)
        cached = self._suggest_cache.get(cache_key)
        if cached is not None:
            return _clone_candidates(cached)

        uses_base_evaluation = type(self).evaluate_pair is HeuristicIdentityMatcher.evaluate_pair
        prepared = (
            [self._prepare_entity(entity) for entity in ordered] if uses_base_evaluation else []
        )
        candidates: list[IdentityCandidate] = []
        for index, left in enumerate(ordered):
            for offset in range(index + 1, len(ordered)):
                right = ordered[offset]
                if left.id == right.id:
                    continue
                if uses_base_evaluation:
                    evaluation = self._evaluate_prepared(prepared[index], prepared[offset])
                else:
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
        ordered_candidates = sorted(
            candidates,
            key=lambda item: (-item.score, item.source_id, item.target_id),
        )
        self._suggest_cache.put(
            cache_key,
            tuple(candidate.model_copy(deep=True) for candidate in ordered_candidates),
        )
        return ordered_candidates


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
        resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self._client = client
        self._resolver = resolver
        self.heuristic = heuristic or HeuristicIdentityMatcher()
        self.capabilities = {"embeddings": True}
        self._suggest_cache = _SuggestResultCache()
        self._embedding_cache = _EmbeddingVectorCache()

    def clear_cache(self) -> None:
        """Drop cached suggestions and embedding vectors for this matcher instance."""

        self._suggest_cache.clear()
        self._embedding_cache.clear()

    def _cache_config(self) -> tuple[object, ...]:
        return (
            self.base_url,
            self.model,
            hashlib.sha256(self.api_key.encode("utf-8")).hexdigest(),
            type(self.heuristic).__qualname__,
            self.heuristic.name,
            self.heuristic._cache_config(),
        )

    def _cache_key(
        self,
        ordered: Sequence[EntityNode],
        threshold: float,
    ) -> tuple[object, ...]:
        return (
            _entities_digest(ordered),
            self.name,
            float(threshold),
            self._cache_config(),
        )

    @classmethod
    def from_env(cls) -> EmbeddingIdentityMatcher | None:
        base_url = os.environ.get("SCOUT_EMBEDDING_BASE_URL", "").strip()
        model = os.environ.get("SCOUT_EMBEDDING_MODEL", "").strip()
        if not base_url or not model:
            return None
        try:
            validated_base_url = validate_provider_base_url(base_url)
        except ValueError as exc:
            raise ValueError(f"invalid SCOUT_EMBEDDING_BASE_URL: {exc}") from exc
        api_key = (
            os.environ.get("SCOUT_EMBEDDING_API_KEY", "").strip()
            or os.environ.get("SCOUT_LLM_API_KEY", "").strip()
        )
        return cls(
            base_url=validated_base_url,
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
        endpoint = _validate_embedding_endpoint(f"{self.base_url}/embeddings")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        client = self._client
        owns = client is None
        if client is None:
            client = httpx.Client(
                timeout=self.timeout,
                follow_redirects=False,
                trust_env=False,
                transport=PinnedHTTPTransport(
                    provider_connection_validator(resolver=self._resolver)
                ),
            )
        try:
            with client.stream(
                "POST",
                endpoint,
                headers=headers,
                json={"model": self.model, "input": texts},
                follow_redirects=False,
            ) as response:
                status_code = response.status_code
                if 300 <= status_code < 400:
                    raise ValueError(f"embedding endpoint returned redirect HTTP {status_code}")
                if status_code >= 400:
                    raise ValueError(f"embedding endpoint returned HTTP {status_code}")
                body = _read_bounded_embedding_body(response)
            data = json.loads(body)
        except httpx.HTTPError as exc:
            detail = str(exc)
            if self.api_key:
                detail = detail.replace(self.api_key, "[redacted]")
            raise ValueError(f"embedding request failed: {detail}") from exc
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
    def _cosine(left: Sequence[float], right: Sequence[float]) -> float:
        if not left or not right or len(left) != len(right):
            return 0.0
        dot = sum(a * b for a, b in zip(left, right, strict=False))
        norm_left = math.sqrt(sum(a * a for a in left))
        norm_right = math.sqrt(sum(b * b for b in right))
        if norm_left == 0 or norm_right == 0:
            return 0.0
        return max(0.0, min(1.0, dot / (norm_left * norm_right)))

    def _embedding_cache_key(self, entity: EntityNode, text: str) -> tuple[object, ...]:
        text_digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return (
            entity.id,
            text_digest,
            self.base_url,
            self.model,
            hashlib.sha256(self.api_key.encode("utf-8")).hexdigest(),
        )

    def _vectors_for(self, ordered: Sequence[EntityNode]) -> list[tuple[float, ...]]:
        texts = [self._embedding_text(entity) for entity in ordered]
        keys = [
            self._embedding_cache_key(entity, text)
            for entity, text in zip(ordered, texts, strict=True)
        ]
        vectors: list[tuple[float, ...] | None] = [self._embedding_cache.get(key) for key in keys]
        missing = [index for index, vector in enumerate(vectors) if vector is None]
        if missing:
            embedded = self._embed([texts[index] for index in missing])
            for index, raw_vector in zip(missing, embedded, strict=True):
                vector = tuple(float(value) for value in raw_vector)
                self._embedding_cache.put(keys[index], vector)
                vectors[index] = vector
        return [vector if vector is not None else () for vector in vectors]

    def suggest(
        self,
        entities: Sequence[EntityNode],
        *,
        threshold: float = 0.35,
    ) -> list[IdentityCandidate]:
        ordered = sorted(entities, key=lambda item: item.id)
        if len(ordered) < 2:
            return []
        if len(ordered) > MAX_EMBEDDING_ENTITIES:
            raise ValueError(
                f"too many entities for embedding matcher: {len(ordered)} exceeds "
                f"maximum {MAX_EMBEDDING_ENTITIES}"
            )
        cache_key = self._cache_key(ordered, threshold)
        cached = self._suggest_cache.get(cache_key)
        if cached is not None:
            return _clone_candidates(cached)

        vectors = self._vectors_for(ordered)
        uses_base_heuristic = (
            type(self.heuristic).evaluate_pair is HeuristicIdentityMatcher.evaluate_pair
        )
        prepared = (
            [self.heuristic._prepare_entity(entity) for entity in ordered]
            if uses_base_heuristic
            else []
        )
        candidates: list[IdentityCandidate] = []
        for index, left in enumerate(ordered):
            for offset, right in enumerate(ordered[index + 1 :], start=index + 1):
                cosine = self._cosine(vectors[index], vectors[offset])
                if uses_base_heuristic:
                    evaluation = self.heuristic._evaluate_prepared(
                        prepared[index],
                        prepared[offset],
                    )
                else:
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
        ordered_candidates = sorted(
            candidates,
            key=lambda item: (-item.score, item.source_id, item.target_id),
        )
        self._suggest_cache.put(
            cache_key,
            tuple(candidate.model_copy(deep=True) for candidate in ordered_candidates),
        )
        return ordered_candidates


MatcherFactory = Callable[[], IdentityMatcher]
_MATCHER_FACTORIES: dict[str, MatcherFactory] = {
    "heuristic": HeuristicIdentityMatcher,
    "signals": SignalIdentityMatcher,
}


def register_identity_matcher(name: str, factory: MatcherFactory) -> None:
    """Register a custom matcher factory (e.g. a bring-your-own ML adapter)."""

    _MATCHER_FACTORIES[name.strip().lower()] = factory


_ENV_BUILTIN_MATCHERS: dict[str, IdentityMatcher] = {}
_ENV_MATCHER_LOCK = threading.Lock()


def get_identity_matcher_from_env() -> IdentityMatcher:
    name = os.environ.get("SCOUT_IDENTITY_MATCHER", "heuristic").strip().lower()
    if name == "embedding":
        embedding_matcher = EmbeddingIdentityMatcher.from_env()
        if embedding_matcher is None:
            raise ValueError(
                "SCOUT_IDENTITY_MATCHER=embedding requires "
                "SCOUT_EMBEDDING_BASE_URL and SCOUT_EMBEDDING_MODEL"
            )
        return embedding_matcher
    factory = _MATCHER_FACTORIES.get(name)
    if factory is None:
        raise ValueError(f"unknown identity matcher: {name}")
    if factory in (HeuristicIdentityMatcher, SignalIdentityMatcher):
        with _ENV_MATCHER_LOCK:
            cached_matcher = _ENV_BUILTIN_MATCHERS.get(name)
            if cached_matcher is not None and type(cached_matcher) is factory:
                return cached_matcher
            matcher = factory()
            _ENV_BUILTIN_MATCHERS[name] = matcher
            return matcher
    return factory()
