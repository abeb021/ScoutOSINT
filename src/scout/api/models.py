"""API request/response body models."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, JsonValue

from ..domain.base import NonEmptyStr, ScoutModel
from ..domain.policy import AutonomyMode, ToolPolicyRule
from ..domain.research_map import EdgeKind, EntityStatus, EntityType
from ..providers.profiles import ProviderProfile
from ..store.models import RunBudget
from ..team import Role
from ..tools.gateway import MCPServerConfig


class CaseCreateRequest(ScoutModel):
    title: NonEmptyStr
    question: NonEmptyStr
    selector: NonEmptyStr
    scope: NonEmptyStr
    authorization: NonEmptyStr
    retention_ttl_days: int | None = Field(default=None, ge=0)


class PruneRequest(ScoutModel):
    case_id: NonEmptyStr | None = None
    dry_run: bool = False


class RunCreateRequest(ScoutModel):
    mode: AutonomyMode = AutonomyMode.RESTRICTED
    playbook: NonEmptyStr | None = None
    max_steps: int = Field(default=12, ge=1, le=100)
    rules: list[ToolPolicyRule] = Field(default_factory=list)
    budget: RunBudget | None = None
    provider_profile: NonEmptyStr | None = None
    model: NonEmptyStr | None = None
    message: NonEmptyStr | None = None


class ApprovalResolveRequest(ScoutModel):
    approved: bool
    note: str | None = None


class SteerRequest(ScoutModel):
    note: NonEmptyStr


class DecisionRequest(ScoutModel):
    finding_id: NonEmptyStr
    decision: Literal["confirm", "reject", "needs_review"]
    note: str | None = None


class TeamMemberCreate(ScoutModel):
    name: NonEmptyStr
    role: Role = Role.VIEWER


class TeamMemberUpdate(ScoutModel):
    role: Role


class ForkRunRequest(ScoutModel):
    mode: AutonomyMode | None = None
    playbook: NonEmptyStr | None = None
    max_steps: int | None = Field(default=None, ge=1, le=100)
    budget: RunBudget | None = None
    provider_profile: NonEmptyStr | None = None


class MergeRunRequest(ScoutModel):
    node_ids: list[NonEmptyStr] | None = None
    edge_ids: list[NonEmptyStr] | None = None
    conflict_policy: Literal["prefer_branch", "prefer_main", "fail"] = "prefer_branch"


class EdgeDecisionRequest(ScoutModel):
    edge_id: NonEmptyStr
    decision: Literal["confirm", "reject", "needs_review"]
    note: str | None = None


class MCPTestRequest(ScoutModel):
    config: MCPServerConfig | None = None
    server_id: NonEmptyStr | None = None


class IdentityProposeRequest(ScoutModel):
    source_id: NonEmptyStr
    target_id: NonEmptyStr
    rationale: str | None = None
    score: float | None = Field(default=None, ge=0.0, le=1.0)


class ProviderProfileSaveRequest(ScoutModel):
    profile: ProviderProfile
    api_key: str | None = None
    set_default: bool = False


class ProviderTestRequest(ScoutModel):
    profile_id: NonEmptyStr | None = None
    profile: ProviderProfile | None = None
    api_key: str | None = None


class AttachmentAnalyzeRequest(ScoutModel):
    sandbox: Literal["static", "auto", "docker", "bubblewrap"] = "static"
    command: list[NonEmptyStr] | None = None
    timeout_seconds: float = Field(default=30.0, ge=1.0, le=120.0)


class EntityCreateRequest(ScoutModel):
    name: NonEmptyStr
    entity_type: EntityType = EntityType.OTHER
    identifiers: list[NonEmptyStr] = Field(default_factory=list)
    notes: str | None = None
    attributes: dict[str, JsonValue] = Field(default_factory=dict)
    username: str | None = None
    email: str | None = None
    phone: str | None = None
    organization: str | None = None
    location: str | None = None
    profile_url: str | None = None
    photo_url: str | None = None
    avatar_url: str | None = None
    platforms: list[str] = Field(default_factory=list)
    status: EntityStatus | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    evidence_ids: list[NonEmptyStr] = Field(default_factory=list)
    platform_evidence: dict[NonEmptyStr, list[NonEmptyStr]] = Field(default_factory=dict)


class EntityUpdateRequest(ScoutModel):
    name: str | None = None
    entity_type: str | None = None
    identifiers: list[str] | None = None
    notes: str | None = None
    attributes: dict[str, JsonValue] | None = None
    username: str | None = None
    email: str | None = None
    phone: str | None = None
    organization: str | None = None
    location: str | None = None
    profile_url: str | None = None
    photo_url: str | None = None
    avatar_url: str | None = None
    platforms: list[str] | None = None
    status: str | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    evidence_ids: list[str] | None = None
    platform_evidence: dict[str, list[str]] | None = None


class EntityMergeRequest(ScoutModel):
    target_id: NonEmptyStr
    source_ids: list[NonEmptyStr] = Field(default_factory=list)
    source_id: NonEmptyStr | None = None


class RelationshipCreateRequest(ScoutModel):
    source_id: NonEmptyStr
    target_id: NonEmptyStr
    kind: EdgeKind
    note: str | None = None
    evidence_ids: list[NonEmptyStr] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class WatchlistCreateRequest(ScoutModel):
    name: NonEmptyStr | None = None
    title: NonEmptyStr | None = None
    selector: NonEmptyStr
    question: NonEmptyStr
    playbook: NonEmptyStr = "auto"
    mode: AutonomyMode = AutonomyMode.RESTRICTED
    scope: NonEmptyStr | None = None
    authorization: NonEmptyStr | None = None
    provider_profile: NonEmptyStr | None = None
    model: NonEmptyStr | None = None
    max_steps: int = Field(default=12, ge=1, le=100)
    budget: RunBudget | None = None
    interval_seconds: int | None = Field(default=None, ge=1, le=2_592_000)
    enabled: bool = True


class WatchlistUpdateRequest(ScoutModel):
    name: NonEmptyStr | None = None
    title: NonEmptyStr | None = None
    selector: NonEmptyStr | None = None
    question: NonEmptyStr | None = None
    playbook: NonEmptyStr | None = None
    mode: AutonomyMode | None = None
    scope: NonEmptyStr | None = None
    authorization: NonEmptyStr | None = None
    provider_profile: NonEmptyStr | None = None
    model: NonEmptyStr | None = None
    max_steps: int | None = Field(default=None, ge=1, le=100)
    budget: RunBudget | None = None
    interval_seconds: int | None = Field(default=None, ge=1, le=2_592_000)
    enabled: bool | None = None
