"""Case metadata contracts."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from .base import NonEmptyStr, ScoutModel, UtcDatetime, utc_now


class CaseStatus(StrEnum):
    OPEN = "open"
    CLOSED = "closed"


class CaseRecord(ScoutModel):
    id: NonEmptyStr
    title: NonEmptyStr
    question: NonEmptyStr
    selector: NonEmptyStr
    scope: NonEmptyStr
    authorization: NonEmptyStr
    status: CaseStatus = CaseStatus.OPEN
    retention_ttl_days: int | None = Field(default=None, ge=0)
    created_at: UtcDatetime = Field(default_factory=utc_now)
    updated_at: UtcDatetime = Field(default_factory=utc_now)
