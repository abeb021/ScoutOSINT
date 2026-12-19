"""Export versioned JSON Schemas for the domain contracts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter

from .events import EventEnvelope
from .evidence import EvidenceRecord
from .policy import PolicyDecision, ToolPolicyRule
from .research_map import (
    ContradictionNode,
    EntityNode,
    EvidenceNode,
    FindingNode,
    GapNode,
    HypothesisNode,
    LeadNode,
    QuestionNode,
    ReportNode,
    ResearchEdge,
    ResearchMap,
    ResearchNode,
)
from .tools import RateLimit, ToolCost, ToolManifest

SCHEMA_VERSION = "0.1.0"

EXPORTED_MODELS: tuple[type[Any], ...] = (
    QuestionNode,
    HypothesisNode,
    LeadNode,
    EntityNode,
    EvidenceNode,
    FindingNode,
    ContradictionNode,
    GapNode,
    ReportNode,
    ResearchEdge,
    ResearchMap,
    EvidenceRecord,
    ToolCost,
    RateLimit,
    ToolManifest,
    ToolPolicyRule,
    PolicyDecision,
    EventEnvelope,
)


def export_json_schemas() -> dict[str, dict[str, Any]]:
    """Return JSON Schema documents keyed by contract name."""

    schemas: dict[str, dict[str, Any]] = {
        model.__name__: model.model_json_schema() for model in EXPORTED_MODELS
    }
    schemas["ResearchNode"] = TypeAdapter(ResearchNode).json_schema()
    return schemas


def write_json_schemas(output_dir: Path) -> list[Path]:
    """Write one schema file per contract into output_dir and return written paths."""

    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, schema in export_json_schemas().items():
        path = output_dir / f"{name}.schema.json"
        path.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written.append(path)
    return written


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Export Scout domain JSON Schemas")
    parser.add_argument("output_dir", type=Path, nargs="?", default=Path("schemas"))
    args = parser.parse_args()
    written = write_json_schemas(args.output_dir)
    print(f"Wrote {len(written)} schemas to {args.output_dir}")


if __name__ == "__main__":
    main()
