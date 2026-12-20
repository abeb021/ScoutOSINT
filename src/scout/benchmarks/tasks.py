"""Versioned, provenance-tagged benchmark task file loading and validation.

Community benchmark task files are JSON objects with a ``provenance`` block and a
``tasks`` list. Both hermetic and live-web suites accept the same task schema;
suite-specific fields (``gold_display_name`` for hermetic, ``gold_token`` and
``injection_check`` for live) are optional when not relevant.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pydantic import Field, field_validator, model_validator

from ..domain.base import NonEmptyStr, ScoutModel
from ..runtime.playbooks import load_playbook

_TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")


class BenchmarkProvenance(ScoutModel):
    """Required provenance metadata for contributed benchmark task files."""

    source: NonEmptyStr
    license: NonEmptyStr
    source_url: str | None = None
    collector: str | None = None
    collected_at: str | None = None
    ground_truth_method: str | None = None
    notes: str | None = None


class BenchmarkTask(ScoutModel):
    """One benchmark task with explicit target and optional gold metadata."""

    id: NonEmptyStr
    playbook: NonEmptyStr = "person_username"
    selector: NonEmptyStr
    question: NonEmptyStr
    gold_display_name: str | None = None
    gold_token: str | None = None
    negative: bool = False
    injection_check: bool = False
    max_steps: int = Field(default=8, ge=1, le=12)

    @field_validator("playbook")
    @classmethod
    def _validate_playbook(cls, value: str) -> str:
        try:
            load_playbook(value)
        except (KeyError, ValueError) as exc:
            raise ValueError(str(exc).strip("'")) from exc
        return value

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not _TASK_ID.match(value):
            raise ValueError("task id must match ^[A-Za-z0-9][A-Za-z0-9_-]*$")
        return value

    @model_validator(mode="after")
    def _require_gold_for_positive_tasks(self) -> BenchmarkTask:
        if not self.negative and not (self.gold_display_name or self.gold_token):
            raise ValueError(
                "positive tasks require gold_display_name or gold_token "
                "(set negative=true for expected no-match tasks)"
            )
        return self


class BenchmarkTaskFile(ScoutModel):
    """Top-level external benchmark task document."""

    suite: NonEmptyStr = "community"
    version: NonEmptyStr = "1"
    provenance: BenchmarkProvenance
    tasks: list[BenchmarkTask] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_task_ids(self) -> BenchmarkTaskFile:
        ids = [task.id for task in self.tasks]
        duplicates = sorted({task_id for task_id in ids if ids.count(task_id) > 1})
        if duplicates:
            raise ValueError(f"duplicate task id(s): {', '.join(duplicates)}")
        return self


def load_benchmark_tasks(path: str | Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Load an external task file and return ``(tasks, file_metadata)``.

    Validation failures raise ``ValueError`` (including Pydantic validation
    errors) with enough context to fix the contributed file.
    """

    resolved = Path(path)
    try:
        raw_text = resolved.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"could not read benchmark task file: {resolved}") from exc
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in benchmark task file {resolved}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("benchmark task file must be a JSON object with 'tasks' and 'provenance'")
    try:
        document = BenchmarkTaskFile.model_validate(parsed)
    except ValueError as exc:
        raise ValueError(f"invalid benchmark task file {resolved}: {exc}") from exc
    tasks = [task.model_dump(mode="json", exclude_none=True) for task in document.tasks]
    metadata = {
        "suite": document.suite,
        "version": document.version,
        "provenance": document.provenance.model_dump(mode="json"),
    }
    return tasks, metadata
