"""Attachment provenance contracts."""

from __future__ import annotations

from pydantic import Field, field_validator

from .base import Actor, NonEmptyStr, ScoutModel, Sha256Hex, UtcDatetime, utc_now


class AttachmentRecord(ScoutModel):
    """Metadata for a safely stored case attachment.

    Raw bytes live in the case content-addressed blob store; this record keeps
    the sanitized filename, content type, and cryptographic digest.
    """

    id: NonEmptyStr
    case_id: NonEmptyStr
    filename: NonEmptyStr = Field(max_length=200)
    content_type: NonEmptyStr
    size_bytes: int = Field(ge=0)
    sha256: Sha256Hex
    blob_ref: NonEmptyStr
    created_at: UtcDatetime = Field(default_factory=utc_now)
    created_by: Actor = Actor.ANALYST
    source: str | None = None

    @field_validator("sha256")
    @classmethod
    def _normalize_sha256(cls, value: str) -> str:
        return value.lower()
