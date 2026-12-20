"""Built-in OSINT methodology skills and vertical playbook guidance.

The knowledge pack is a curated, Scout-native distillation of the MIT-licensed
``Frangelbarrera/osint-agent-skills`` repository. It is intentionally separate
from the planner prompt so the same guidance can be inspected through the API,
SDK, MCP server, CLI, and reports without duplicating prompt text.
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Annotated, Any

from pydantic import Field, StringConstraints

from ..domain.base import NonEmptyStr, ScoutModel

NonEmptyText = Annotated[str, StringConstraints(min_length=1)]


class SkillPackMetadata(ScoutModel):
    name: NonEmptyStr
    version: NonEmptyStr
    license: NonEmptyStr
    adapted_from: NonEmptyStr
    source_url: NonEmptyStr
    source_commit: str | None = None
    attribution: NonEmptyText
    notes: NonEmptyText


class OsintSkill(ScoutModel):
    id: NonEmptyStr
    title: NonEmptyStr
    category: NonEmptyStr
    version: str = "1.0.0"
    summary: NonEmptyText
    tags: list[NonEmptyStr] = Field(default_factory=list)
    guidance: list[NonEmptyText] = Field(default_factory=list)
    checklist: list[NonEmptyText] = Field(default_factory=list)
    pitfalls: list[NonEmptyText] = Field(default_factory=list)
    sources: list[NonEmptyText] = Field(default_factory=list)


class SkillPack(ScoutModel):
    pack: SkillPackMetadata
    skills: list[OsintSkill] = Field(default_factory=list)


@lru_cache(maxsize=1)
def load_skill_pack() -> SkillPack:
    resource = resources.files("scout.knowledge").joinpath("skills.json")
    raw = json.loads(resource.read_text(encoding="utf-8"))
    return SkillPack.model_validate(raw)


def list_skills() -> dict[str, Any]:
    """Return pack metadata plus compact skill summaries for discovery."""

    pack = load_skill_pack()
    return {
        "pack": pack.pack.model_dump(mode="json"),
        "skills": [
            {
                "id": skill.id,
                "title": skill.title,
                "category": skill.category,
                "version": skill.version,
                "summary": skill.summary,
                "tags": list(skill.tags),
            }
            for skill in pack.skills
        ],
    }


def get_skill(skill_id: str) -> OsintSkill:
    cleaned = skill_id.strip()
    for skill in load_skill_pack().skills:
        if skill.id == cleaned:
            return skill
    raise KeyError(f"skill not found: {skill_id}")


def format_skill_markdown(skill: OsintSkill) -> str:
    lines: list[str] = [
        f"# {skill.title}",
        "",
        f"- **ID:** `{skill.id}`",
        f"- **Category:** {skill.category}",
        f"- **Version:** {skill.version}",
        f"- **Tags:** {', '.join(skill.tags) if skill.tags else 'none'}",
        "",
        skill.summary,
        "",
    ]
    if skill.guidance:
        lines += ["## Guidance", ""]
        lines += [f"- {item}" for item in skill.guidance]
        lines.append("")
    if skill.checklist:
        lines += ["## Checklist", ""]
        lines += [f"- [ ] {item}" for item in skill.checklist]
        lines.append("")
    if skill.pitfalls:
        lines += ["## Pitfalls and anti-patterns", ""]
        lines += [f"- {item}" for item in skill.pitfalls]
        lines.append("")
    if skill.sources:
        lines += ["## References", ""]
        lines += [f"- {item}" for item in skill.sources]
        lines.append("")
    pack = load_skill_pack().pack
    lines += [
        "---",
        "",
        f"Adapted from {pack.adapted_from} ({pack.license}) — {pack.source_url}",
        "",
    ]
    return "\n".join(lines)


def playbook_skill_context(playbook_name: str) -> str:
    """Render concise active-playbook guidance for the planner system prompt."""

    candidates = [playbook_name, playbook_name.replace("_", "-"), playbook_name.replace("-", "_")]
    skill: OsintSkill | None = None
    for candidate in candidates:
        try:
            skill = get_skill(candidate)
            break
        except KeyError:
            continue
    if skill is None:
        return ""
    lines = [f"Active playbook skill: {skill.title}", f"Summary: {skill.summary}"]
    if skill.guidance:
        lines.append("Guidance:")
        lines += [f"- {item}" for item in skill.guidance]
    if skill.checklist:
        lines.append("Before finishing:")
        lines += [f"- {item}" for item in skill.checklist]
    if skill.pitfalls:
        lines.append("Avoid:")
        lines += [f"- {item}" for item in skill.pitfalls]
    return "\n".join(lines)
