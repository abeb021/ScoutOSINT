"""Shared domain primitives: identifiers, timestamps, actors, and base model config."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated

from pydantic import AwareDatetime, BaseModel, ConfigDict, StringConstraints

NonEmptyStr = Annotated[str, StringConstraints(min_length=1, max_length=512)]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{64}$")]
UtcDatetime = AwareDatetime


class ScoutModel(BaseModel):
    """Base model enforcing strict, schema-friendly validation."""

    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
        validate_default=True,
        str_strip_whitespace=True,
    )


class Actor(StrEnum):
    """Who or what produced a node, edge, decision, or event."""

    AGENT = "agent"
    ANALYST = "analyst"
    SYSTEM = "system"


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""

    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    """Generate a prefixed opaque identifier."""

    cleaned = prefix.strip()
    if not cleaned:
        raise ValueError("identifier prefix must not be empty")
    return f"{cleaned}_{uuid.uuid4().hex}"
