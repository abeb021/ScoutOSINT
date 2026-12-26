"""Local-only team profiles and role-based access control.

No hosted accounts or server-side user data: members and hashed local API tokens
live in `<data_dir>/team.json` (mode 0600). The owner is implicit via the local API
token; additional local members can be added by an admin.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import Field, ValidationError

from .domain.base import NonEmptyStr, ScoutModel, UtcDatetime, new_id, utc_now
from .security.files import secure_write_text


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


_ROLE_RANK: dict[Role, int] = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}


def role_allows(actual: Role, minimum: Role) -> bool:
    return _ROLE_RANK[actual] >= _ROLE_RANK[minimum]


class ActorContext(ScoutModel):
    id: NonEmptyStr
    name: NonEmptyStr
    role: Role
    owner: bool = False


class TeamMember(ScoutModel):
    id: NonEmptyStr
    name: NonEmptyStr
    role: Role
    token_sha256: NonEmptyStr | None = None
    created_at: UtcDatetime = Field(default_factory=utc_now)


MAX_TOKEN_LENGTH = 4096


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def _tokens_equal(supplied: str, expected: str) -> bool:
    """Compare tokens safely for arbitrary Unicode and oversized input."""
    if not supplied or not expected or len(supplied) > MAX_TOKEN_LENGTH:
        return False
    return secrets.compare_digest(
        supplied.encode("utf-8", "surrogatepass"),
        expected.encode("utf-8", "surrogatepass"),
    )


class TeamManager:
    def __init__(self, data_dir: Path, owner_token: str) -> None:
        self.path = Path(data_dir) / "team.json"
        self.owner_token = owner_token
        self._lock = threading.RLock()
        self._members: list[TeamMember] = []
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            self.path.chmod(0o600)
        except OSError:
            pass
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"invalid team store {self.path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError(f"invalid team store {self.path}: expected a JSON object")
        items = raw.get("members", [])
        if not isinstance(items, list):
            raise ValueError(f"invalid team store {self.path}: expected members to be a list")
        if any(not isinstance(item, dict) for item in items):
            raise ValueError(f"invalid team store {self.path}: every member must be a JSON object")
        try:
            self._members = [TeamMember.model_validate(item) for item in items]
        except ValidationError as exc:
            raise ValueError(
                f"invalid team store {self.path}: corrupt member record ({exc})"
            ) from exc

    def _save(self) -> None:
        payload = {
            "version": "1",
            "members": [member.model_dump(mode="json") for member in self._members],
        }
        secure_write_text(
            self.path,
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            mode=0o600,
        )

    def authenticate(self, token: str) -> ActorContext | None:
        if not _tokens_equal(token, self.owner_token):
            if not token or len(token) > MAX_TOKEN_LENGTH:
                return None
            digest = _hash_token(token)
            with self._lock:
                for member in self._members:
                    if member.token_sha256 and _tokens_equal(digest, member.token_sha256):
                        return ActorContext(
                            id=member.id,
                            name=member.name,
                            role=member.role,
                            owner=False,
                        )
            return None
        return ActorContext(id="owner", name="Local Owner", role=Role.ADMIN, owner=True)

    @staticmethod
    def _public(member: TeamMember, *, owner: bool = False) -> dict[str, Any]:
        return {
            "id": member.id,
            "name": member.name,
            "role": member.role.value,
            "created_at": member.created_at.isoformat(),
            "owner": owner,
        }

    def list_members(self) -> list[dict[str, Any]]:
        with self._lock:
            owner = TeamMember(
                id="owner",
                name="Local Owner",
                role=Role.ADMIN,
                created_at=utc_now(),
            )
            return [self._public(owner, owner=True)] + [
                self._public(member) for member in self._members
            ]

    def add_member(self, name: str, role: Role) -> tuple[dict[str, Any], str]:
        cleaned = name.strip()
        if not cleaned:
            raise ValueError("member name must not be empty")
        token = "scout_" + secrets.token_urlsafe(24)
        with self._lock:
            if any(member.name.lower() == cleaned.lower() for member in self._members):
                raise ValueError(f"member already exists: {cleaned}")
            member = TeamMember(
                id=new_id("member"),
                name=cleaned,
                role=role,
                token_sha256=_hash_token(token),
                created_at=utc_now(),
            )
            self._members.append(member)
            self._save()
            return self._public(member), token

    def update_member(self, member_id: str, role: Role) -> dict[str, Any]:
        with self._lock:
            for index, member in enumerate(self._members):
                if member.id == member_id:
                    updated = member.model_copy(update={"role": role})
                    self._members[index] = updated
                    self._save()
                    return self._public(updated)
            raise KeyError(f"team member not found: {member_id}")

    def remove_member(self, member_id: str) -> None:
        with self._lock:
            for index, member in enumerate(self._members):
                if member.id == member_id:
                    del self._members[index]
                    self._save()
                    return
            raise KeyError(f"team member not found: {member_id}")
