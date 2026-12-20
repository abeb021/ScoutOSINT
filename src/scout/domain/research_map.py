"""Typed research-map contracts: questions, hypotheses, leads, entities, evidence,
findings, contradictions, gaps, reports, and their relationships."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import Field, JsonValue, field_validator, model_validator

from .base import Actor, NonEmptyStr, ScoutModel, UtcDatetime, utc_now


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
    ORGANIZATION = "organization"
    DOMAIN = "domain"
    EMAIL = "email"
    PHONE = "phone"
    OTHER = "other"


class EntityNode(NodeBase):
    kind: Literal["entity"]
    entity_type: EntityType
    name: NonEmptyStr
    identifiers: list[NonEmptyStr] = Field(default_factory=list)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)
    notes: str | None = None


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
        return self
