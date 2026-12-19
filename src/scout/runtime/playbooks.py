"""Versioned declarative playbook loading and validation."""

from __future__ import annotations

import json
import re
from importlib import resources

from pydantic import Field

from ..domain.base import NonEmptyStr, ScoutModel


class PlaybookDefinition(ScoutModel):
    name: NonEmptyStr
    version: NonEmptyStr
    title: NonEmptyStr
    description: NonEmptyStr
    selector_examples: list[NonEmptyStr] = Field(default_factory=list)
    questions: list[NonEmptyStr] = Field(default_factory=list)
    default_policy: dict[str, NonEmptyStr] = Field(default_factory=dict)
    report_template: NonEmptyStr


_SAFE_NAME = re.compile(r"^[a-z0-9_]+$")


def load_playbook(name: str = "person_username") -> PlaybookDefinition:
    if not _SAFE_NAME.match(name):
        raise ValueError(f"invalid playbook name: {name}")
    resource = resources.files("scout.playbooks").joinpath(f"{name}.json")
    if not resource.is_file():
        raise KeyError(f"playbook not found: {name}")
    raw = json.loads(resource.read_text(encoding="utf-8"))
    return PlaybookDefinition.model_validate(raw)


def list_playbooks() -> list[PlaybookDefinition]:
    playbooks: list[PlaybookDefinition] = []
    for entry in resources.files("scout.playbooks").iterdir():
        if entry.name.endswith(".json"):
            playbooks.append(load_playbook(entry.name[:-5]))
    return sorted(playbooks, key=lambda item: item.name)
