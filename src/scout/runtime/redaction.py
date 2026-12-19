"""Configurable local redaction rules applied before evidence/log retention."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence

from ..domain.base import NonEmptyStr, ScoutModel


class RedactionRule(ScoutModel):
    name: NonEmptyStr
    pattern: NonEmptyStr


DEFAULT_RULES: tuple[RedactionRule, ...] = (
    RedactionRule(
        name="bearer_token",
        pattern=r"(?i)Bearer\s+[A-Za-z0-9._~+/=-]{8,}",
    ),
    RedactionRule(
        name="api_key",
        pattern=r"(?i)(api[_-]?key|access[_-]?token|secret|password)(\s*[:=]\s*)[\"']?[A-Za-z0-9._~+/=-]{6,}",
    ),
)


class Redactor:
    """Apply ordered regex redaction rules and report which rules matched."""

    def __init__(self, rules: Sequence[RedactionRule] | None = None) -> None:
        self.rules: list[tuple[str, re.Pattern[str]]] = []
        source = list(DEFAULT_RULES if rules is None else rules)
        for rule in source:
            self.rules.append((rule.name, re.compile(rule.pattern)))

    @property
    def rule_names(self) -> list[str]:
        return [name for name, _ in self.rules]

    @classmethod
    def from_env(cls) -> Redactor:
        raw = os.environ.get("SCOUT_REDACTION_PATTERNS", "").strip()
        rules = list(DEFAULT_RULES)
        if raw:
            parsed = json.loads(raw)
            if not isinstance(parsed, list):
                raise ValueError("SCOUT_REDACTION_PATTERNS must be a JSON list of rules")
            custom = [RedactionRule.model_validate(item) for item in parsed]
            existing = {rule.name: rule for rule in rules}
            for rule in custom:
                existing[rule.name] = rule
            rules = list(existing.values())
        return cls(rules)

    def redact(self, text: str) -> tuple[str, list[str]]:
        matched: list[str] = []
        current = text
        for name, pattern in self.rules:
            updated = pattern.sub(f"[REDACTED:{name}]", current)
            if updated != current:
                matched.append(name)
                current = updated
        return current, matched
