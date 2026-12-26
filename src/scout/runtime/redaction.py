"""Configurable local redaction presets/rules applied before evidence/log retention."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence
from typing import Any, cast

from pydantic import JsonValue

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
            r"(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
            r"secret[_-]?key|secret|password|passwd|token|authorization|cookie)"
            r"[\"']?(\s*[:=]\s*)[\"']?[A-Za-z0-9._~+/=-]{6,}"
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

SENSITIVE_ARGUMENT_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "authorization",
        "cookie",
        "set_cookie",
        "private_key",
    }
)
_SENSITIVE_ARGUMENT_SUFFIXES = (
    "_secret",
    "_token",
    "_key",
    "_password",
    "_passwd",
    "_credential",
)

MAX_REDACTED_ARGUMENT_DEPTH = 5
MAX_REDACTED_ARGUMENT_ITEMS = 40
MAX_REDACTED_ARGUMENT_KEY_CHARS = 128
MAX_REDACTED_ARGUMENT_STRING_CHARS = 1000


def is_sensitive_argument_key(key: str) -> bool:
    lowered = key.strip().lower().replace("-", "_")
    return lowered in SENSITIVE_ARGUMENT_KEYS or lowered.endswith(_SENSITIVE_ARGUMENT_SUFFIXES)


def _bound_text(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len <= 1:
        return text[:max_len]
    return text[: max_len - 1].rstrip() + "…"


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


def redact_structured_value(
    redactor: Redactor,
    value: Any,
    *,
    depth: int = MAX_REDACTED_ARGUMENT_DEPTH,
    max_items: int = MAX_REDACTED_ARGUMENT_ITEMS,
    max_string: int = MAX_REDACTED_ARGUMENT_STRING_CHARS,
    max_key_chars: int = MAX_REDACTED_ARGUMENT_KEY_CHARS,
) -> tuple[JsonValue, list[str]]:
    """Redact structured JSON-like values while preserving shape and bounding size."""

    redactions: list[str] = []

    def note_matches(names: Sequence[str]) -> None:
        for name in names:
            if name not in redactions:
                redactions.append(name)

    def redact_text(text: str, max_len: int) -> str:
        redacted, matched = redactor.redact(text)
        note_matches(matched)
        return _bound_text(redacted, max_len)

    def walk(item: Any, level: int) -> Any:
        if isinstance(item, dict):
            if level <= 0:
                return "[TRUNCATED]"
            cleaned: dict[str, Any] = {}
            entries = list(item.items())
            for raw_key, nested in entries[:max_items]:
                key_text = str(raw_key)
                clean_key = redact_text(key_text, max_key_chars)
                if is_sensitive_argument_key(key_text) and nested not in (None, ""):
                    cleaned[clean_key] = "[REDACTED:sensitive_argument]"
                    note_matches(["sensitive_argument"])
                    continue
                cleaned[clean_key] = walk(nested, level - 1)
            if len(entries) > max_items:
                cleaned["…"] = f"{len(entries) - max_items} more key(s) omitted"
            return cleaned
        if isinstance(item, (list, tuple)):
            if level <= 0:
                return "[TRUNCATED]"
            cleaned_list = [walk(entry, level - 1) for entry in list(item)[:max_items]]
            if len(item) > max_items:
                cleaned_list.append(f"… {len(item) - max_items} more item(s)")
            return cleaned_list
        if isinstance(item, str):
            return redact_text(item, max_string)
        if item is None or isinstance(item, (bool, int, float)):
            return item
        return redact_text(str(item), max_string)

    return cast(JsonValue, walk(value, depth)), redactions
