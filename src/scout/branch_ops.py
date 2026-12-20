"""Branch merge conflict detection helpers."""

from __future__ import annotations

from typing import Any

from .domain.research_map import ResearchEdge, ResearchNode


class MergeConflictError(ValueError):
    """Raised when a branch merge fails because of unresolved conflicts."""

    def __init__(self, message: str, conflicts: list[dict[str, Any]]) -> None:
        super().__init__(message)
        self.conflicts = conflicts


def node_conflict(
    main_node: ResearchNode,
    branch_node: ResearchNode,
    *,
    resolution: str | None = None,
) -> dict[str, Any] | None:
    main_data = main_node.model_dump(mode="json")
    branch_data = branch_node.model_dump(mode="json")
    if main_data == branch_data:
        return None
    return _build_conflict(
        kind="node",
        entity_kind=getattr(branch_node, "kind", "node"),
        identifier=branch_node.id,
        main_data=main_data,
        branch_data=branch_data,
        resolution=resolution,
    )


def edge_conflict(
    main_edge: ResearchEdge,
    branch_edge: ResearchEdge,
    *,
    resolution: str | None = None,
) -> dict[str, Any] | None:
    main_data = main_edge.model_dump(mode="json")
    branch_data = branch_edge.model_dump(mode="json")
    if main_data == branch_data:
        return None
    return _build_conflict(
        kind="edge",
        entity_kind=branch_edge.kind.value,
        identifier=branch_edge.id,
        main_data=main_data,
        branch_data=branch_data,
        resolution=resolution,
    )


def diff_conflict(
    *,
    kind: str,
    entity_kind: str,
    identifier: str,
    main_data: dict[str, Any],
    branch_data: dict[str, Any],
) -> dict[str, Any]:
    """Build a conflict descriptor usable by the diff endpoint."""

    return _build_conflict(
        kind=kind,
        entity_kind=entity_kind,
        identifier=identifier,
        main_data=main_data,
        branch_data=branch_data,
        resolution=None,
    )


def _build_conflict(
    *,
    kind: str,
    entity_kind: str,
    identifier: str,
    main_data: dict[str, Any],
    branch_data: dict[str, Any],
    resolution: str | None,
) -> dict[str, Any]:
    changed_fields = sorted(
        field
        for field in set(main_data) | set(branch_data)
        if main_data.get(field) != branch_data.get(field)
    )
    status_changes: dict[str, dict[str, Any]] = {}
    for field in changed_fields:
        if field == "status" or field.endswith("_status"):
            status_changes[field] = {
                "main": main_data.get(field),
                "branch": branch_data.get(field),
            }
    return {
        "kind": kind,
        "id": identifier,
        "entity_kind": entity_kind,
        "changed_fields": changed_fields,
        "status_changes": status_changes,
        "main": main_data,
        "branch": branch_data,
        "resolution": resolution,
    }
