from __future__ import annotations

from pathlib import Path

import pytest

from scout.team import Role, TeamManager, role_allows


def test_team_manager_lifecycle_and_file_permissions(tmp_path: Path) -> None:
    manager = TeamManager(tmp_path, "owner-token")
    owner = manager.authenticate("owner-token")
    assert owner is not None
    assert owner.role is Role.ADMIN
    assert owner.owner is True
    assert manager.authenticate("wrong") is None
    assert manager.authenticate("") is None

    member, token = manager.add_member("Viewer One", Role.VIEWER)
    assert token.startswith("scout_")
    assert member["role"] == "viewer"
    assert member["owner"] is False
    assert "token_sha256" not in member
    assert manager.path.exists()
    assert manager.path.stat().st_mode & 0o777 == 0o600

    viewer = manager.authenticate(token)
    assert viewer is not None
    assert viewer.id == member["id"]
    assert viewer.role is Role.VIEWER
    assert not role_allows(viewer.role, Role.ANALYST)
    assert role_allows(Role.ADMIN, Role.ANALYST)

    with pytest.raises(ValueError, match="already exists"):
        manager.add_member("viewer one", Role.ANALYST)

    updated = manager.update_member(member["id"], Role.ANALYST)
    assert updated["role"] == "analyst"
    analyst = manager.authenticate(token)
    assert analyst is not None
    assert analyst.role is Role.ANALYST

    assert len(manager.list_members()) == 2
    manager.remove_member(member["id"])
    assert manager.authenticate(token) is None
    with pytest.raises(KeyError):
        manager.remove_member(member["id"])
    with pytest.raises(KeyError):
        manager.update_member("member_missing", Role.ADMIN)

    # Reload from disk preserves remaining members/tokens.
    manager2 = TeamManager(tmp_path, "owner-token")
    member2, token2 = manager.add_member("Analyst Two", Role.ANALYST)
    reloaded = TeamManager(tmp_path, "owner-token")
    auth = reloaded.authenticate(token2)
    assert auth is not None
    assert auth.id == member2["id"]
    assert manager2.authenticate(token) is None


def test_team_manager_handles_non_ascii_empty_and_oversized_tokens(tmp_path: Path) -> None:
    manager = TeamManager(tmp_path, "owner-token")
    member, token = manager.add_member("Analyst", Role.ANALYST)

    assert manager.authenticate("é") is None
    assert manager.authenticate("x" * 10_000) is None
    assert manager.authenticate("") is None
    assert manager.authenticate("owner-token") is not None
    actor = manager.authenticate(token)
    assert actor is not None
    assert actor.id == member["id"]
