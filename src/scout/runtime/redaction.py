"""Configurable local redaction presets/rules applied before evidence/log retention."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence

from ..domain.base import NonEmptyStr, ScoutModel


class RedactionRule(ScoutModel):
    name: NonEmptyStr
    pattern: NonEmptyStr


SECRET_RULES: tuple[RedactionRule, ...] = (
    RedactionRule(
        name="bearer_token",
        pattern=r"(?i)Bearer\s+[A-Za-z0-9._~+/=-]{8,}",
    ),
    RedactionRule(
        name="api_key",
        pattern=(
            r"(?i)(?:"
            r"(api[_-]?key|access[_-]?token|secret|password)"
            r"(\s*[:=]\s*)[\"']?[A-Za-z0-9._~+/=-]{6,}"
            r"|(?:sk|ghp|gho|ghu|ghs|github_pat|xoxb|xoxp|AKIA|AIza)"
            r"[A-Za-z0-9._~+/=-]{10,}"
            r")"
        ),
    ),
)

DEFAULT_RULES = SECRET_RULES

REDACTION_PRESETS: dict[str, tuple[RedactionRule, ...]] = {
    "secret": SECRET_RULES,
    "pii_email": (
        RedactionRule(
            name="email",
            pattern=r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        ),
    ),
    "pii_phone": (
        RedactionRule(
            name="phone",
            pattern=r"(?<!\d)\+?\d[\d\s().-]{7,}\d(?!\d)",
        ),
    ),
    "credit_card": (
        RedactionRule(
            name="credit_card",
            pattern=r"\b(?:\d[ -]*?){13,16}\b",
        ),
    ),
}

DEFAULT_PRESETS = ("secret",)


class Redactor:
    """Apply ordered regex redaction rules and report which rules matched."""

    def __init__(
        self,
        rules: Sequence[RedactionRule] | None = None,
        *,
        presets: Sequence[str] | None = None,
    ) -> None:
        self.rules: list[tuple[str, re.Pattern[str]]] = []
        self.presets: list[str] = []
        if rules is None:
            selected = list(DEFAULT_PRESETS if presets is None else presets)
            self.presets = selected
            combined: list[RedactionRule] = []
            for preset in selected:
                if preset not in REDACTION_PRESETS:
                    raise ValueError(f"unknown redaction preset: {preset}")
                combined.extend(REDACTION_PRESETS[preset])
            source = combined
        else:
            source = list(rules)
        for rule in source:
            self.rules.append((rule.name, re.compile(rule.pattern)))

    @property
    def rule_names(self) -> list[str]:
        return [name for name, _ in self.rules]

    @classmethod
    def from_env(cls) -> Redactor:
        raw_presets = os.environ.get("SCOUT_REDACTION_PRESETS", "secret").strip()
        presets = [part.strip() for part in raw_presets.split(",") if part.strip()]
        if not presets:
            presets = ["secret"]
        for preset in presets:
            if preset not in REDACTION_PRESETS:
                raise ValueError(f"unknown redaction preset: {preset}")
        rules: list[RedactionRule] = []
        for preset in presets:
            rules.extend(REDACTION_PRESETS[preset])
        raw = os.environ.get("SCOUT_REDACTION_PATTERNS", "").strip()
        if raw:
            parsed = json.loads(raw)
            if not isinstance(parsed, list):
                raise ValueError("SCOUT_REDACTION_PATTERNS must be a JSON list of rules")
            custom = [RedactionRule.model_validate(item) for item in parsed]
            existing = {rule.name: rule for rule in rules}
            for rule in custom:
                existing[rule.name] = rule
            rules = list(existing.values())
        redactor = cls(rules)
        redactor.presets = presets
        return redactor

    def redact(self, text: str) -> tuple[str, list[str]]:
        matched: list[str] = []
        current = text
        for name, pattern in self.rules:
            updated = pattern.sub(f"[REDACTED:{name}]", current)
            if updated != current:
                matched.append(name)
                current = updated
        return current, matched
