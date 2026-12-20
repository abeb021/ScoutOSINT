"""Identity-resolution candidate scoring with pluggable matchers."""

from __future__ import annotations

import math
import os
import re
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from difflib import SequenceMatcher
from typing import Literal

import httpx
from pydantic import Field

from .domain.base import NonEmptyStr, ScoutModel
from .domain.research_map import EntityNode


class IdentityCandidate(ScoutModel):
    source_id: NonEmptyStr
    target_id: NonEmptyStr
    source_name: NonEmptyStr
    target_name: NonEmptyStr
    score: float = Field(ge=0.0, le=1.0)
    confidence: Literal["low", "medium", "high"]
    reasons: list[NonEmptyStr] = Field(default_factory=list)
    matcher_name: NonEmptyStr = "heuristic"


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


class HeuristicIdentityMatcher(IdentityMatcher):
    name = "heuristic"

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

    def score_pair(self, left: EntityNode, right: EntityNode) -> tuple[float, list[str]]:
        score = 0.0
        reasons: list[str] = []
        left_identifiers = self._identity_values(left)
        right_identifiers = self._identity_values(right)
        shared_identifiers = sorted(left_identifiers & right_identifiers)
        if shared_identifiers:
            score += 0.55
            reasons.append(f"shared identifier(s): {', '.join(shared_identifiers)}")
        left_name = _normalize(left.name)
        right_name = _normalize(right.name)
        if left_name and left_name == right_name:
            score += 0.25
            reasons.append("identical normalized name")
        elif left_name and right_name:
            ratio = SequenceMatcher(None, left_name, right_name).ratio()
            if ratio >= 0.75:
                score += 0.2 * ratio
                reasons.append(f"name similarity {ratio:.2f}")
        if left.entity_type is right.entity_type:
            score += 0.1
            reasons.append("same entity type")
        shared_attrs = sorted(
            key
            for key in set(left.attributes) & set(right.attributes)
            if left.attributes.get(key) == right.attributes.get(key)
            and left.attributes.get(key) not in (None, "")
        )
        if shared_attrs:
            score += 0.15
            reasons.append(f"shared attribute(s): {', '.join(shared_attrs)}")
        return min(1.0, round(score, 4)), reasons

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
                score, reasons = self.score_pair(left, right)
                if score < threshold or not reasons:
                    continue
                candidates.append(
                    IdentityCandidate(
                        source_id=left.id,
                        target_id=right.id,
                        source_name=left.name,
                        target_name=right.name,
                        score=score,
                        confidence=_confidence(score),
                        reasons=reasons,
                        matcher_name=self.name,
                    )
                )
        return sorted(candidates, key=lambda item: (-item.score, item.source_id, item.target_id))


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
                heuristic_score, reasons = self.heuristic.score_pair(left, right)
                score = round(min(1.0, max(cosine, (cosine + heuristic_score) / 2)), 4)
                if score < threshold:
                    continue
                combined_reasons = [f"embedding similarity {cosine:.2f}", *reasons]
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
                    )
                )
        return sorted(candidates, key=lambda item: (-item.score, item.source_id, item.target_id))


MatcherFactory = Callable[[], IdentityMatcher]
_MATCHER_FACTORIES: dict[str, MatcherFactory] = {
    "heuristic": HeuristicIdentityMatcher,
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
