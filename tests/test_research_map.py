from __future__ import annotations

import pytest
from pydantic import ValidationError

from scout.domain.base import Actor
from scout.domain.research_map import (
    EdgeKind,
    EntityNode,
    EntityType,
    EvidenceNode,
    FindingConfidence,
    FindingNode,
    HypothesisNode,
    QuestionNode,
    ResearchEdge,
    ResearchMap,
    SameAsStatus,
)


def evidence_node(case_id: str = "case_1", node_id: str = "evi_1") -> EvidenceNode:
    return EvidenceNode(
        id=node_id,
        evidence_id=node_id,
        case_id=case_id,
        created_by=Actor.AGENT,
        kind="evidence",
        summary="Fixture evidence snapshot",
    )


def finding_node(
    case_id: str = "case_1",
    node_id: str = "fnd_1",
    evidence_ids: list[str] | None = None,
) -> FindingNode:
    return FindingNode(
        id=node_id,
        case_id=case_id,
        created_by=Actor.AGENT,
        kind="finding",
        claim="Handle @demo maps to account A",
        evidence_ids=["evi_1"] if evidence_ids is None else evidence_ids,
    )


def test_valid_research_map_round_trips_through_json() -> None:
    case_id = "case_1"
    question = QuestionNode(
        id="q_1",
        case_id=case_id,
        created_by=Actor.ANALYST,
        kind="question",
        question="Which accounts belong to @demo?",
    )
    hypothesis = HypothesisNode(
        id="hyp_1",
        case_id=case_id,
        created_by=Actor.AGENT,
        kind="hypothesis",
        statement="@demo may correspond to account A",
    )
    entity = EntityNode(
        id="ent_1",
        case_id=case_id,
        created_by=Actor.AGENT,
        kind="entity",
        entity_type=EntityType.USERNAME,
        name="@demo",
    )
    evidence = evidence_node(case_id)
    finding = finding_node(case_id)
    edges = [
        ResearchEdge(
            id="edge_1",
            case_id=case_id,
            created_by=Actor.AGENT,
            kind=EdgeKind.SUPPORTS,
            source_id=evidence.id,
            target_id=finding.id,
        ),
        ResearchEdge(
            id="edge_2",
            case_id=case_id,
            created_by=Actor.ANALYST,
            kind=EdgeKind.INVESTIGATED_BY,
            source_id=question.id,
            target_id=hypothesis.id,
        ),
        ResearchEdge(
            id="edge_3",
            case_id=case_id,
            created_by=Actor.AGENT,
            kind=EdgeKind.SAME_AS,
            source_id=entity.id,
            target_id="ent_2",
            same_as_status=SameAsStatus.CANDIDATE,
        ),
    ]
    research_map = ResearchMap(
        case_id=case_id,
        nodes=[
            question,
            hypothesis,
            entity,
            EntityNode(
                id="ent_2",
                case_id=case_id,
                created_by=Actor.AGENT,
                kind="entity",
                entity_type=EntityType.USERNAME,
                name="@demo_alt",
            ),
            evidence,
            finding,
        ],
        edges=edges,
    )

    restored = ResearchMap.model_validate_json(research_map.model_dump_json())
    assert restored == research_map
    assert {node.kind for node in restored.nodes} == {
        "question",
        "hypothesis",
        "entity",
        "evidence",
        "finding",
    }


def test_finding_confidence_optional_vocabulary_and_round_trip() -> None:
    default_finding = finding_node()
    assert default_finding.confidence is None

    legacy_payload = finding_node().model_dump(mode="json")
    legacy_payload.pop("confidence", None)
    legacy = FindingNode.model_validate(legacy_payload)
    assert legacy.confidence is None

    assert [item.value for item in FindingConfidence] == [
        "confirmed",
        "probable",
        "unverified",
        "inferred",
        "speculative",
    ]
    finding = FindingNode(
        id="fnd_conf",
        case_id="case_1",
        created_by=Actor.AGENT,
        kind="finding",
        claim="Handle @demo maps to account A",
        evidence_ids=["evi_1"],
        confidence=FindingConfidence.PROBABLE,
    )
    restored = FindingNode.model_validate_json(finding.model_dump_json())
    assert restored.confidence is FindingConfidence.PROBABLE
    with pytest.raises(ValidationError):
        FindingNode.model_validate({**legacy_payload, "confidence": "certain"})


def test_finding_requires_at_least_one_evidence_id() -> None:
    with pytest.raises(ValidationError):
        finding_node(evidence_ids=[])


def test_finding_rejects_duplicate_evidence_ids() -> None:
    with pytest.raises(ValidationError):
        finding_node(evidence_ids=["evi_1", "evi_1"])


def test_map_rejects_finding_linked_to_missing_evidence() -> None:
    with pytest.raises(ValidationError, match="missing Evidence node"):
        ResearchMap(
            case_id="case_1",
            nodes=[finding_node()],
        )


def test_map_rejects_finding_linked_to_non_evidence_node() -> None:
    question = QuestionNode(
        id="q_100",
        case_id="case_1",
        created_by=Actor.ANALYST,
        kind="question",
        question="Not evidence",
    )
    with pytest.raises(ValidationError, match="missing Evidence node"):
        ResearchMap(
            case_id="case_1",
            nodes=[question, finding_node(evidence_ids=["q_100"])],
        )


def test_map_rejects_duplicate_node_ids() -> None:
    with pytest.raises(ValidationError, match="duplicate node id"):
        ResearchMap(
            case_id="case_1",
            nodes=[
                QuestionNode(
                    id="dup",
                    case_id="case_1",
                    created_by=Actor.ANALYST,
                    kind="question",
                    question="First",
                ),
                QuestionNode(
                    id="dup",
                    case_id="case_1",
                    created_by=Actor.ANALYST,
                    kind="question",
                    question="Second",
                ),
            ],
        )


def test_map_rejects_cross_case_node() -> None:
    with pytest.raises(ValidationError, match="different case"):
        ResearchMap(case_id="case_1", nodes=[evidence_node(case_id="case_2")])


def test_map_rejects_edge_with_missing_endpoint_and_duplicate_id() -> None:
    evidence = evidence_node()
    edge = ResearchEdge(
        id="edge_1",
        case_id="case_1",
        created_by=Actor.AGENT,
        kind=EdgeKind.SUPPORTS,
        source_id=evidence.id,
        target_id="missing",
    )
    with pytest.raises(ValidationError, match="missing node"):
        ResearchMap(case_id="case_1", nodes=[evidence], edges=[edge])

    with pytest.raises(ValidationError, match="duplicate edge id"):
        ResearchMap(
            case_id="case_1",
            nodes=[evidence],
            edges=[
                ResearchEdge(
                    id="edge_1",
                    case_id="case_1",
                    created_by=Actor.AGENT,
                    kind=EdgeKind.SUPPORTS,
                    source_id=evidence.id,
                    target_id=evidence.id,
                ),
                ResearchEdge(
                    id="edge_1",
                    case_id="case_1",
                    created_by=Actor.AGENT,
                    kind=EdgeKind.DERIVED_FROM,
                    source_id=evidence.id,
                    target_id=evidence.id,
                ),
            ],
        )


def test_evidence_node_id_must_equal_evidence_id() -> None:
    with pytest.raises(ValidationError, match="must equal evidence_id"):
        EvidenceNode(
            id="node_1",
            evidence_id="evi_1",
            case_id="case_1",
            created_by=Actor.AGENT,
            kind="evidence",
        )


def test_same_as_edge_requires_status_and_other_edges_forbid_it() -> None:
    with pytest.raises(ValidationError, match="require same_as_status"):
        ResearchEdge(
            id="edge_1",
            case_id="case_1",
            created_by=Actor.AGENT,
            kind=EdgeKind.SAME_AS,
            source_id="a",
            target_id="b",
        )

    with pytest.raises(ValidationError, match="only valid for same_as"):
        ResearchEdge(
            id="edge_1",
            case_id="case_1",
            created_by=Actor.AGENT,
            kind=EdgeKind.SUPPORTS,
            source_id="a",
            target_id="b",
            same_as_status=SameAsStatus.CANDIDATE,
        )


def test_unsupported_claims_are_allowed_as_hypothesis() -> None:
    hypothesis = HypothesisNode(
        id="hyp_1",
        case_id="case_1",
        created_by=Actor.AGENT,
        kind="hypothesis",
        statement="Unverified but plausible link",
    )
    assert hypothesis.status.value == "open"
