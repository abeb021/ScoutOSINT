from __future__ import annotations

import json
from pathlib import Path

from scout.domain.export import (
    EXPORTED_MODELS,
    SCHEMA_VERSION,
    export_json_schemas,
    write_json_schemas,
)


def test_export_json_schemas_contains_core_contracts() -> None:
    schemas = export_json_schemas()
    expected = {
        "ResearchMap",
        "ResearchNode",
        "FindingNode",
        "EvidenceNode",
        "EvidenceRecord",
        "ToolManifest",
        "PolicyDecision",
        "EventEnvelope",
    }
    assert expected.issubset(schemas)
    assert len(EXPORTED_MODELS) == len({model.__name__ for model in EXPORTED_MODELS})
    research_map_schema = schemas["ResearchMap"]
    assert research_map_schema["type"] == "object"
    assert "nodes" in research_map_schema["properties"]
    assert SCHEMA_VERSION == "0.1.0"


def test_write_json_schemas_creates_parseable_files(tmp_path: Path) -> None:
    written = write_json_schemas(tmp_path)
    assert len(written) == len(export_json_schemas())
    for path in written:
        data = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(data, dict)
        assert data
        assert "type" in data or "anyOf" in data or "$defs" in data or "properties" in data
