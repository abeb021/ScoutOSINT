from __future__ import annotations

import pytest
from pydantic import ValidationError

from scout.domain.base import Actor
from scout.domain.research_map import (
    RELATIONSHIP_EDGE_KINDS,
    EdgeKind,
    EntityNode,
    EntityStatus,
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


def test_entity_identity_fields_round_trip_and_legacy_payload_defaults() -> None:
    case_id = "case_identity"
    evidence = evidence_node(case_id=case_id, node_id="evi_identity")
    entity = EntityNode(
        id="ent_identity",
        case_id=case_id,
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.PROFILE,
        name="Alice on GitHub",
        identifiers=["github:alice", "https://github.com/alice"],
        username="alice",
        email="alice@example.org",
        phone="+15550100",
        organization="Example Org",
        location="Berlin, DE",
        profile_url="https://github.com/alice",
        photo_url="https://cdn.example.org/alice.png",
        platforms=["GitHub", "Mastodon"],
        status=EntityStatus.CONFIRMED,
        confidence=0.87,
        evidence_ids=["evi_identity"],
        notes="Observed public profile",
        attributes={"source": "manual"},
    )
    research_map = ResearchMap(case_id=case_id, nodes=[evidence, entity])
    restored = ResearchMap.model_validate_json(research_map.model_dump_json())
    node = restored.nodes[1]
    assert isinstance(node, EntityNode)
    assert node.entity_type is EntityType.PROFILE
    assert node.username == "alice"
    assert node.email == "alice@example.org"
    assert node.phone == "+15550100"
    assert node.organization == "Example Org"
    assert node.location == "Berlin, DE"
    assert node.profile_url == "https://github.com/alice"
    assert node.photo_url == "https://cdn.example.org/alice.png"
    assert node.platforms == ["GitHub", "Mastodon"]
    assert node.status is EntityStatus.CONFIRMED
    assert node.confidence == 0.87
    assert node.evidence_ids == ["evi_identity"]

    legacy_payload = entity.model_dump(mode="json")
    for field in (
        "username",
        "email",
        "phone",
        "organization",
        "location",
        "profile_url",
        "photo_url",
        "platforms",
        "status",
        "confidence",
        "evidence_ids",
    ):
        legacy_payload.pop(field)
    legacy = EntityNode.model_validate(legacy_payload)
    assert legacy.username is None
    assert legacy.email is None
    assert legacy.phone is None
    assert legacy.organization is None
    assert legacy.location is None
    assert legacy.profile_url is None
    assert legacy.photo_url is None
    assert legacy.platforms == []
    assert legacy.status is None
    assert legacy.confidence is None
    assert legacy.evidence_ids == []


def test_entity_identity_fields_normalize_blank_values() -> None:
    entity = EntityNode(
        id="ent_blank",
        case_id="case_1",
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.PHOTO,
        name="Photo node",
        username="   ",
        email="",
        phone=" ",
        organization="",
        location="  ",
        profile_url=" ",
        photo_url="",
    )
    assert entity.username is None
    assert entity.email is None
    assert entity.phone is None
    assert entity.organization is None
    assert entity.location is None
    assert entity.profile_url is None
    assert entity.photo_url is None


@pytest.mark.parametrize(
    ("field_name", "bad_url"),
    [
        ("photo_url", "javascript:alert(1)"),
        ("photo_url", "data:image/png;base64,AAAA"),
        ("photo_url", "ftp://example.org/avatar.png"),
        ("photo_url", "https://user:secret@example.org/avatar.png"),
        ("photo_url", "https://example.org/avatar image.png"),
        ("profile_url", "not-a-url"),
        ("profile_url", "file:///etc/passwd"),
    ],
)
def test_entity_rejects_unsafe_identity_urls(field_name: str, bad_url: str) -> None:
    payload: dict[str, object] = {
        "id": "ent_url",
        "case_id": "case_1",
        "created_by": Actor.ANALYST,
        "kind": "entity",
        "entity_type": EntityType.PERSON,
        "name": "Alice",
        field_name: bad_url,
    }
    with pytest.raises(ValidationError):
        EntityNode.model_validate(payload)


def test_entity_new_selector_types_and_relationship_kinds_are_available() -> None:
    assert {
        "profile",
        "url",
        "ip",
        "photo",
        "location",
    } <= {item.value for item in EntityType}
    assert {"confirmed", "probable", "candidate", "open", "excluded"} <= {
        item.value for item in EntityStatus
    }
    assert {
        "has_account",
        "has_profile",
        "has_username",
        "has_email",
        "has_phone",
        "has_photo",
        "resides_at",
        "registered_with",
    } <= {item.value for item in RELATIONSHIP_EDGE_KINDS}
    case_id = "case_edges"
    left = EntityNode(
        id="ent_a",
        case_id=case_id,
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.PERSON,
        name="Alice",
    )
    right = EntityNode(
        id="ent_b",
        case_id=case_id,
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.EMAIL,
        name="alice@example.org",
        email="alice@example.org",
    )
    edge = ResearchEdge(
        id="edge_email",
        case_id=case_id,
        created_by=Actor.ANALYST,
        kind=EdgeKind.HAS_EMAIL,
        source_id=left.id,
        target_id=right.id,
        confidence=0.8,
    )
    restored = ResearchMap(case_id=case_id, nodes=[left, right], edges=[edge])
    assert restored.edges[0].kind is EdgeKind.HAS_EMAIL


def test_map_rejects_entity_evidence_linked_to_missing_or_non_evidence_node() -> None:
    entity = EntityNode(
        id="ent_bad_evidence",
        case_id="case_1",
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.PERSON,
        name="Alice",
        evidence_ids=["evi_missing"],
    )
    with pytest.raises(ValidationError, match="missing Evidence node"):
        ResearchMap(case_id="case_1", nodes=[entity])

    question = QuestionNode(
        id="q_not_evidence",
        case_id="case_1",
        created_by=Actor.ANALYST,
        kind="question",
        question="Not evidence",
    )
    entity_wrong = EntityNode(
        id="ent_wrong_evidence",
        case_id="case_1",
        created_by=Actor.ANALYST,
        kind="entity",
        entity_type=EntityType.PERSON,
        name="Alice",
        evidence_ids=["q_not_evidence"],
    )
    with pytest.raises(ValidationError, match="missing Evidence node"):
        ResearchMap(case_id="case_1", nodes=[question, entity_wrong])


def test_map_rejects_duplicate_entity_evidence_ids() -> None:
    with pytest.raises(ValidationError):
        EntityNode(
            id="ent_dup",
            case_id="case_1",
            created_by=Actor.ANALYST,
            kind="entity",
            entity_type=EntityType.PERSON,
            name="Alice",
            evidence_ids=["evi_1", "evi_1"],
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
