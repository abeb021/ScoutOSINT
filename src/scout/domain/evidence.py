"""Evidence provenance contracts."""

from __future__ import annotations

from pydantic import Field, JsonValue, field_validator

from .base import Actor, NonEmptyStr, ScoutModel, Sha256Hex, UtcDatetime, utc_now


class EvidenceRecord(ScoutModel):
    """A retained raw source snapshot or tool output with provenance metadata.

    Raw content lives in a content-addressed blob store; this record indexes it
    and ties it to the tool call and parser version that produced it.
    """

    id: NonEmptyStr
    case_id: NonEmptyStr
    run_id: NonEmptyStr | None = None
    branch_id: NonEmptyStr | None = None
    source_url: NonEmptyStr
    retrieved_at: UtcDatetime
    content_type: NonEmptyStr
    sha256: Sha256Hex
    size_bytes: int = Field(ge=0)
    blob_ref: NonEmptyStr
    tool_call_id: NonEmptyStr
    tool_inputs: dict[str, JsonValue] = Field(default_factory=dict)
    parser_version: NonEmptyStr
    retention_policy: NonEmptyStr | None = None
    expires_at: UtcDatetime | None = None
    redactions: list[NonEmptyStr] = Field(default_factory=list)
    created_at: UtcDatetime = Field(default_factory=utc_now)
    created_by: Actor = Actor.SYSTEM

    @field_validator("sha256")
    @classmethod
    def _normalize_sha256(cls, value: str) -> str:
        return value.lower()
