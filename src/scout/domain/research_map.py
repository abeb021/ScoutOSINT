"""Typed research-map contracts: questions, hypotheses, leads, entities, evidence,
findings, contradictions, gaps, reports, and their relationships."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, JsonValue, field_validator, model_validator

from .base import Actor, NonEmptyStr, ScoutModel, UtcDatetime, utc_now


def safe_http_url(value: str | None) -> str | None:
    """Normalize and validate an optional http(s) URL; return None when empty.

    Photo/avatar and profile links are rendered by the UI and exported to SVG,
    so only absolute http(s) URLs without embedded credentials are accepted.
    """

    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    if len(cleaned) > 2048:
        raise ValueError("URL must be at most 2048 characters")
    if any(ch.isspace() or ord(ch) < 0x20 for ch in cleaned):
        raise ValueError("URL must not contain whitespace or control characters")
    try:
        parts = urlsplit(cleaned)
        port = parts.port
    except ValueError as exc:
        raise ValueError("URL is not valid") from exc
    if parts.scheme.lower() not in {"http", "https"}:
        raise ValueError("URL must use http or https")
    if not parts.hostname:
        raise ValueError("URL must include a host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URL must not contain embedded credentials")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("URL port is invalid")
    return cleaned


class NodeBase(ScoutModel):
    """Fields shared by all research-map nodes."""

    id: NonEmptyStr
    case_id: NonEmptyStr
    created_at: UtcDatetime = Field(default_factory=utc_now)
    created_by: Actor


class QuestionStatus(StrEnum):
    OPEN = "open"
    ANSWERED = "answered"
    DROPPED = "dropped"


class QuestionNode(NodeBase):
    kind: Literal["question"]
    question: NonEmptyStr
    status: QuestionStatus = QuestionStatus.OPEN
    parent_question_id: NonEmptyStr | None = None


class HypothesisStatus(StrEnum):
    OPEN = "open"
    SUPPORTED = "supported"
    REFUTED = "refuted"


class HypothesisNode(NodeBase):
    kind: Literal["hypothesis"]
    statement: NonEmptyStr
    status: HypothesisStatus = HypothesisStatus.OPEN
    rationale: str | None = None


class LeadStatus(StrEnum):
    NEW = "new"
    IN_PROGRESS = "in_progress"
    REJECTED = "rejected"
    CONVERTED = "converted"


class LeadNode(NodeBase):
    kind: Literal["lead"]
    description: NonEmptyStr
    status: LeadStatus = LeadStatus.NEW
    question_id: NonEmptyStr | None = None
    source_hint: str | None = None


class EntityType(StrEnum):
    PERSON = "person"
    USERNAME = "username"
    PROFILE = "profile"
    ORGANIZATION = "organization"
    DOMAIN = "domain"
    EMAIL = "email"
    PHONE = "phone"
    URL = "url"
    IP = "ip"
    PHOTO = "photo"
    LOCATION = "location"
    OTHER = "other"


class EntityStatus(StrEnum):
    """Identity-node confidence/status lifecycle.

    Drives the status ring on link-chart cards: confirmed (solid), probable
    (solid), candidate (dashed), open (open/broken ring), excluded (hatched).
    """

    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    CANDIDATE = "candidate"
    OPEN = "open"
    EXCLUDED = "excluded"


def _clean_optional_text(value: object) -> object:
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned or None
    return value


class EntityNode(NodeBase):
    kind: Literal["entity"]
    entity_type: EntityType
    name: NonEmptyStr
    identifiers: list[NonEmptyStr] = Field(default_factory=list)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)
    notes: str | None = None
    # Identity fields (all optional for backwards compatibility with old maps)
    username: str | None = None
    email: str | None = None
    phone: str | None = None
    organization: str | None = None
    location: str | None = None
    profile_url: str | None = None
    photo_url: str | None = None
    platforms: list[NonEmptyStr] = Field(default_factory=list)
    status: EntityStatus | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    evidence_ids: list[NonEmptyStr] = Field(default_factory=list)
    platform_evidence: dict[NonEmptyStr, list[NonEmptyStr]] = Field(default_factory=dict)

    @field_validator("username", "email", "phone", "organization", "location", mode="before")
    @classmethod
    def _normalize_optional_text(cls, value: object) -> object:
        return _clean_optional_text(value)

    @field_validator("username", "email", "phone", "organization", "location")
    @classmethod
    def _limit_optional_text(cls, value: str | None) -> str | None:
        if value is not None and len(value) > 512:
            raise ValueError("identity field must be at most 512 characters")
        return value

    @field_validator("profile_url", "photo_url", mode="before")
    @classmethod
    def _validate_identity_url(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("URL must be a string")
        return safe_http_url(value)

    @field_validator("platforms")
    @classmethod
    def _unique_platforms(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("platforms must not contain duplicates")
        return value

    @field_validator("evidence_ids")
    @classmethod
    def _unique_entity_evidence_ids(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("entity evidence_ids must not contain duplicates")
        return value

    @field_validator("platform_evidence")
    @classmethod
    def _validate_platform_evidence(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        if len(value) > 64:
            raise ValueError("platform_evidence must map at most 64 platforms")
        cleaned: dict[str, list[str]] = {}
        for raw_platform, evidence_ids in value.items():
            platform = str(raw_platform).strip()
            if not platform:
                raise ValueError("platform_evidence platform names must not be empty")
            if platform in cleaned:
                raise ValueError("platform_evidence must not contain duplicate platforms")
            if len(evidence_ids) > 200:
                raise ValueError(
                    "platform_evidence must contain at most 200 evidence ids per platform"
                )
            if len(set(evidence_ids)) != len(evidence_ids):
                raise ValueError("platform_evidence evidence ids must not contain duplicates")
            cleaned[platform] = list(evidence_ids)
        return cleaned


class EvidenceNode(NodeBase):
    """Graph node pointing at an EvidenceRecord; node id equals evidence_id."""

    kind: Literal["evidence"]
    evidence_id: NonEmptyStr
    summary: NonEmptyStr | None = None

    @model_validator(mode="after")
    def _evidence_id_matches_node_id(self) -> Self:
        if self.evidence_id != self.id:
            raise ValueError("EvidenceNode.id must equal evidence_id")
        return self


class FindingStatus(StrEnum):
    CANDIDATE = "candidate"
    NEEDS_REVIEW = "needs_review"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class FindingConfidence(StrEnum):
    """Analytic confidence label for a finding claim.

    Distinct from :class:`FindingStatus`, which tracks the analyst review
    lifecycle (candidate/needs_review/confirmed/rejected).
    """

    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    UNVERIFIED = "unverified"
    INFERRED = "inferred"
    SPECULATIVE = "speculative"


class FindingNode(NodeBase):
    """A claim supported by one or more Evidence nodes.

    An unsupported claim must be represented as a Hypothesis or Lead instead.
    """

    kind: Literal["finding"]
    claim: NonEmptyStr
    evidence_ids: list[NonEmptyStr] = Field(min_length=1)
    status: FindingStatus = FindingStatus.CANDIDATE
    confidence: FindingConfidence | None = None
    analyst_note: str | None = None

    @field_validator("evidence_ids")
    @classmethod
    def _unique_evidence_ids(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("evidence_ids must not contain duplicates")
        return value


class ContradictionNode(NodeBase):
    kind: Literal["contradiction"]
    description: NonEmptyStr
    finding_ids: list[NonEmptyStr] = Field(default_factory=list)
    evidence_ids: list[NonEmptyStr] = Field(default_factory=list)


class GapStatus(StrEnum):
    OPEN = "open"
    RESOLVED = "resolved"
    WONT_INVESTIGATE = "wont_investigate"


class GapNode(NodeBase):
    kind: Literal["gap"]
    question: NonEmptyStr
    reason: NonEmptyStr
    status: GapStatus = GapStatus.OPEN
    question_id: NonEmptyStr | None = None


class ReportStatus(StrEnum):
    DRAFT = "draft"
    FINAL = "final"


class ReportNode(NodeBase):
    kind: Literal["report"]
    title: NonEmptyStr
    status: ReportStatus = ReportStatus.DRAFT
    finding_ids: list[NonEmptyStr] = Field(default_factory=list)
    summary: str | None = None


ResearchNode = Annotated[
    QuestionNode
    | HypothesisNode
    | LeadNode
    | EntityNode
    | EvidenceNode
    | FindingNode
    | ContradictionNode
    | GapNode
    | ReportNode,
    Field(discriminator="kind"),
]


class EdgeKind(StrEnum):
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    DERIVED_FROM = "derived_from"
    INVESTIGATED_BY = "investigated_by"
    SAME_AS = "same_as"
    ANSWERS = "answers"
    RAISES = "raises"
    # Link-chart / detective-board relationship types
    RELATED_TO = "related_to"
    ASSOCIATED_WITH = "associated_with"
    OWNS = "owns"
    OPERATES = "operates"
    CONTROLS = "controls"
    USES = "uses"
    WORKS_AT = "works_at"
    MEMBER_OF = "member_of"
    LOCATED_IN = "located_in"
    CONTACTED_VIA = "contacted_via"
    COMMUNICATES_WITH = "communicates_with"
    ALIAS_OF = "alias_of"
    FOUNDED = "founded"
    LED_BY = "led_by"
    HAS_ACCOUNT = "has_account"
    HAS_PROFILE = "has_profile"
    HAS_USERNAME = "has_username"
    HAS_EMAIL = "has_email"
    HAS_PHONE = "has_phone"
    HAS_PHOTO = "has_photo"
    RESIDES_AT = "resides_at"
    REGISTERED_WITH = "registered_with"


RELATIONSHIP_EDGE_KINDS = frozenset(
    {
        EdgeKind.SAME_AS,
        EdgeKind.RELATED_TO,
        EdgeKind.ASSOCIATED_WITH,
        EdgeKind.OWNS,
        EdgeKind.OPERATES,
        EdgeKind.CONTROLS,
        EdgeKind.USES,
        EdgeKind.WORKS_AT,
        EdgeKind.MEMBER_OF,
        EdgeKind.LOCATED_IN,
        EdgeKind.CONTACTED_VIA,
        EdgeKind.COMMUNICATES_WITH,
        EdgeKind.ALIAS_OF,
        EdgeKind.FOUNDED,
        EdgeKind.LED_BY,
        EdgeKind.HAS_ACCOUNT,
        EdgeKind.HAS_PROFILE,
        EdgeKind.HAS_USERNAME,
        EdgeKind.HAS_EMAIL,
        EdgeKind.HAS_PHONE,
        EdgeKind.HAS_PHOTO,
        EdgeKind.RESIDES_AT,
        EdgeKind.REGISTERED_WITH,
    }
)


class SameAsStatus(StrEnum):
    CANDIDATE = "candidate"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class ResearchEdge(ScoutModel):
    id: NonEmptyStr
    case_id: NonEmptyStr
    created_at: UtcDatetime = Field(default_factory=utc_now)
    created_by: Actor
    kind: EdgeKind
    source_id: NonEmptyStr
    target_id: NonEmptyStr
    note: str | None = None
    same_as_status: SameAsStatus | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    evidence_ids: list[NonEmptyStr] = Field(default_factory=list)

    @field_validator("evidence_ids")
    @classmethod
    def _unique_edge_evidence_ids(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("edge evidence_ids must not contain duplicates")
        return value

    @model_validator(mode="after")
    def _validate_same_as_status(self) -> Self:
        if self.kind is EdgeKind.SAME_AS and self.same_as_status is None:
            raise ValueError("same_as edges require same_as_status")
        if self.kind is not EdgeKind.SAME_AS and self.same_as_status is not None:
            raise ValueError("same_as_status is only valid for same_as edges")
        return self


class ResearchMap(ScoutModel):
    """Typed graph of an investigation with cross-reference validation."""

    case_id: NonEmptyStr
    nodes: list[ResearchNode] = Field(default_factory=list)
    edges: list[ResearchEdge] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_map(self) -> Self:
        nodes_by_id: dict[str, ResearchNode] = {}
        for node in self.nodes:
            if node.case_id != self.case_id:
                raise ValueError(f"node {node.id} belongs to a different case")
            if node.id in nodes_by_id:
                raise ValueError(f"duplicate node id: {node.id}")
            nodes_by_id[node.id] = node

        edge_ids: set[str] = set()
        for edge in self.edges:
            if edge.case_id != self.case_id:
                raise ValueError(f"edge {edge.id} belongs to a different case")
            if edge.id in edge_ids:
                raise ValueError(f"duplicate edge id: {edge.id}")
            edge_ids.add(edge.id)
            for endpoint in (edge.source_id, edge.target_id):
                if endpoint not in nodes_by_id:
                    raise ValueError(f"edge {edge.id} references missing node {endpoint}")
            for evidence_id in edge.evidence_ids:
                target = nodes_by_id.get(evidence_id)
                if not isinstance(target, EvidenceNode):
                    raise ValueError(
                        f"edge {edge.id} references missing Evidence node {evidence_id}"
                    )

        for node in self.nodes:
            if isinstance(node, FindingNode):
                for evidence_id in node.evidence_ids:
                    target = nodes_by_id.get(evidence_id)
                    if not isinstance(target, EvidenceNode):
                        raise ValueError(
                            f"finding {node.id} references missing Evidence node {evidence_id}"
                        )
            elif isinstance(node, EntityNode):
                for evidence_id in node.evidence_ids:
                    target = nodes_by_id.get(evidence_id)
                    if not isinstance(target, EvidenceNode):
                        raise ValueError(
                            f"entity {node.id} references missing Evidence node {evidence_id}"
                        )
                for platform, platform_evidence_ids in node.platform_evidence.items():
                    for evidence_id in platform_evidence_ids:
                        target = nodes_by_id.get(evidence_id)
                        if not isinstance(target, EvidenceNode):
                            raise ValueError(
                                f"entity {node.id} platform_evidence[{platform!r}] references "
                                f"missing Evidence node {evidence_id}"
                            )
        return self
