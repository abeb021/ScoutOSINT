"""Human- and agent-friendly relationship graph / link-chart builders.

The same structured chart is rendered as Markdown (for analysts and LLM agents),
Mermaid (for diagrams-as-code), and a standalone SVG link chart (for humans).
"""

from __future__ import annotations

import html
import json
from typing import Any
from urllib.parse import quote

from ..domain.base import utc_now
from ..domain.case import CaseRecord
from ..domain.evidence import EvidenceRecord
from ..domain.research_map import (
    RELATIONSHIP_EDGE_KINDS,
    EdgeKind,
    EntityNode,
    ResearchMap,
)

LINK_CHART_SCHEMA = "scout.link_chart.v1"

_ENTITY_ORDER = ("person", "username", "email", "phone", "organization", "domain", "other")
_ENTITY_COLORS = {
    "person": "#7aa7f0",
    "username": "#b08fe8",
    "email": "#ef7a7a",
    "phone": "#ef7a7a",
    "organization": "#6fcf97",
    "domain": "#f2a35c",
    "other": "#8f939c",
}


def _kind_label(kind: EdgeKind | str) -> str:
    value = kind.value if isinstance(kind, EdgeKind) else str(kind)
    return value.replace("_", " ")


def build_link_chart(
    case: CaseRecord,
    research_map: ResearchMap,
    evidence: list[EvidenceRecord],
) -> dict[str, Any]:
    """Build a structured entity-relationship link chart from case state."""
    entities = [node for node in research_map.nodes if isinstance(node, EntityNode)]
    entity_ids = {node.id for node in entities}
    names = {node.id: node.name for node in entities}
    evidence_by_id = {record.id: record for record in evidence}

    degree: dict[str, int] = {node.id: 0 for node in entities}
    relationships: list[dict[str, Any]] = []
    for edge in research_map.edges:
        if edge.kind not in RELATIONSHIP_EDGE_KINDS:
            continue
        if edge.source_id not in entity_ids or edge.target_id not in entity_ids:
            continue
        degree[edge.source_id] = degree.get(edge.source_id, 0) + 1
        degree[edge.target_id] = degree.get(edge.target_id, 0) + 1
        evidence_items = []
        for evidence_id in edge.evidence_ids:
            record = evidence_by_id.get(evidence_id)
            if record is not None:
                evidence_items.append(
                    {
                        "id": record.id,
                        "source_url": record.source_url,
                        "parser_version": record.parser_version,
                        "retrieved_at": record.retrieved_at.isoformat(),
                    }
                )
        relationships.append(
            {
                "id": edge.id,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "source_name": names.get(edge.source_id, edge.source_id),
                "target_name": names.get(edge.target_id, edge.target_id),
                "kind": edge.kind.value,
                "label": _kind_label(edge.kind),
                "note": edge.note,
                "status": edge.same_as_status.value if edge.same_as_status is not None else None,
                "confidence": edge.confidence,
                "evidence_ids": list(edge.evidence_ids),
                "evidence": evidence_items,
                "created_by": edge.created_by.value,
                "created_at": edge.created_at.isoformat(),
            }
        )

    nodes = [
        {
            "id": node.id,
            "label": node.name,
            "name": node.name,
            "type": node.entity_type.value,
            "entity_type": node.entity_type.value,
            "identifiers": list(node.identifiers),
            "notes": node.notes,
            "attributes": dict(node.attributes),
            "degree": degree.get(node.id, 0),
            "created_by": node.created_by.value,
            "created_at": node.created_at.isoformat(),
        }
        for node in entities
    ]
    return {
        "schema": LINK_CHART_SCHEMA,
        "case_id": case.id,
        "title": case.title,
        "question": case.question,
        "selector": case.selector,
        "generated_at": utc_now().isoformat(),
        "summary": {
            "entities": len(nodes),
            "relationships": len(relationships),
            "evidence_links": sum(len(item["evidence_ids"]) for item in relationships),
            "relationship_types": sorted({str(item["kind"]) for item in relationships}),
        },
        "nodes": nodes,
        "edges": relationships,
    }


def render_link_chart_markdown(chart: dict[str, Any]) -> str:
    """Markdown representation readable by a human and copy-pasteable by an AI agent."""
    lines: list[str] = [
        f"# Relationship chart — {chart.get('title') or chart.get('case_id')}",
        "",
        f"- **Case:** `{chart.get('case_id', '')}`",
        f"- **Question:** {chart.get('question', '')}",
        f"- **Selector:** `{chart.get('selector', '')}`",
        f"- **Generated:** {chart.get('generated_at', '')}",
        f"- **Schema:** `{chart.get('schema', LINK_CHART_SCHEMA)}`",
        "",
    ]
    raw_summary = chart.get("summary")
    summary: dict[str, Any] = raw_summary if isinstance(raw_summary, dict) else {}
    lines += [
        "## Summary",
        "",
        f"- Entities: {summary.get('entities', 0)}",
        f"- Relationships: {summary.get('relationships', 0)}",
        f"- Evidence links: {summary.get('evidence_links', 0)}",
        "",
        "## Entities",
        "",
    ]
    raw_nodes = chart.get("nodes")
    nodes: list[Any] = raw_nodes if isinstance(raw_nodes, list) else []
    if not nodes:
        lines.append("_No entities yet. Add an entity and relationship in Link chart._")
    for node in nodes:
        if not isinstance(node, dict):
            continue
        node_id = str(node.get("id") or "")
        name = str(node.get("name") or node.get("label") or node_id)
        entity_type = str(node.get("entity_type") or "other")
        identifiers = [str(item) for item in node.get("identifiers") or [] if str(item).strip()]
        line = f"- **{name}** — `{entity_type}` — id `{node_id}`"
        if identifiers:
            line += " — identifiers: " + ", ".join(f"`{item}`" for item in identifiers)
        if node.get("notes"):
            line += f" — notes: {node['notes']}"
        lines.append(line)
    lines += ["", "## Relationships", ""]
    raw_edges = chart.get("edges")
    edges: list[Any] = raw_edges if isinstance(raw_edges, list) else []
    if not edges:
        lines.append("_No relationships yet._")
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        source = str(edge.get("source_name") or edge.get("source_id") or "")
        target = str(edge.get("target_name") or edge.get("target_id") or "")
        kind = str(edge.get("label") or edge.get("kind") or "related to")
        bits = [f"- **{source}** → **{target}** — `{kind}` — id `{edge.get('id', '')}`"]
        if edge.get("status"):
            bits.append(f"status: `{edge['status']}`")
        if edge.get("confidence") is not None:
            bits.append(f"confidence: {edge['confidence']}")
        if edge.get("note"):
            bits.append(f"note: {edge['note']}")
        lines.append(" — ".join(bits))
        evidence_ids = edge.get("evidence_ids") or []
        if evidence_ids:
            lines.append("  - Evidence: " + ", ".join(f"`{item}`" for item in evidence_ids))
            for ev in edge.get("evidence") or []:
                if isinstance(ev, dict):
                    lines.append(f"    - `{ev.get('id', '')}` — {ev.get('source_url', '')}")
    lines += ["", "## Agent notes", ""]
    lines.append(
        "- Use node ids and edge ids above as stable references when creating follow-up "
        "relationships, findings, or report annotations."
    )
    lines.append(
        "- Relationship kinds: " + ", ".join(f"`{k.value}`" for k in RELATIONSHIP_EDGE_KINDS)
    )
    lines.append("- Mermaid diagram: `GET /api/cases/{case_id}/diagram?format=mermaid`")
    return "\n".join(lines) + "\n"


def _mermaid_text(value: str) -> str:
    cleaned = value.replace('"', "'").replace("\n", " ").strip()
    return cleaned[:120]


def render_link_chart_mermaid(chart: dict[str, Any]) -> str:
    """Mermaid flowchart source for the relationship chart."""
    nodes = [node for node in chart.get("nodes") or [] if isinstance(node, dict)]
    edges = [edge for edge in chart.get("edges") or [] if isinstance(edge, dict)]
    id_map = {str(node.get("id")): f"n{index}" for index, node in enumerate(nodes)}
    lines = ["flowchart LR"]
    for node in nodes:
        node_id = str(node.get("id"))
        label = _mermaid_text(str(node.get("name") or node.get("label") or node_id))
        entity_type = _mermaid_text(str(node.get("entity_type") or "other"))
        lines.append(f'  {id_map[node_id]}["{label} ({entity_type})"]')
    for edge in edges:
        source = id_map.get(str(edge.get("source_id")))
        target = id_map.get(str(edge.get("target_id")))
        if not source or not target:
            continue
        kind = _mermaid_text(str(edge.get("label") or edge.get("kind") or "related"))
        note = _mermaid_text(str(edge.get("note") or ""))
        label = f"{kind}: {note}" if note else kind
        lines.append(f'  {source} -->|"{label}"| {target}')
        if edge.get("evidence_ids"):
            lines.append(f"  %% evidence: {', '.join(str(x) for x in edge['evidence_ids'])}")
    lines += [
        "  classDef person fill:#1e2b3d,stroke:#7aa7f0,color:#eef0f2;",
        "  classDef username fill:#2a2340,stroke:#b08fe8,color:#eef0f2;",
        "  classDef organization fill:#1c3328,stroke:#6fcf97,color:#eef0f2;",
        "  classDef domain fill:#3a2a1c,stroke:#f2a35c,color:#eef0f2;",
        "  classDef other fill:#22242a,stroke:#8f939c,color:#eef0f2;",
        "  classDef email fill:#3b2222,stroke:#ef7a7a,color:#eef0f2;",
        "  classDef phone fill:#3b2222,stroke:#ef7a7a,color:#eef0f2;",
    ]
    for node in nodes:
        entity_type = str(node.get("entity_type") or "other")
        css = entity_type if entity_type in _ENTITY_COLORS else "other"
        lines.append(f"  class {id_map[str(node.get('id'))]} {css};")
    return "\n".join(lines) + "\n"


def _svg_escape(value: Any) -> str:
    return html.escape(str(value or ""), quote=True)


def render_link_chart_svg(chart: dict[str, Any]) -> str:
    """Render a standalone SVG detective-board link chart."""
    nodes = [node for node in chart.get("nodes") or [] if isinstance(node, dict)]
    edges = [edge for edge in chart.get("edges") or [] if isinstance(edge, dict)]
    if not nodes:
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 220" width="640" '
            'height="220" role="img" aria-label="Empty relationship chart">'
            '<rect width="640" height="220" rx="14" fill="#0f1011"/>'
            '<text x="320" y="102" text-anchor="middle" fill="#eef0f2" '
            'font-family="sans-serif" font-size="16">No entities yet</text>'
            '<text x="320" y="126" text-anchor="middle" fill="#8f939c" '
            'font-family="sans-serif" font-size="12">Add entities and relationships '
            "to build a link chart</text></svg>"
        )

    columns: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        entity_type = str(node.get("entity_type") or "other")
        columns.setdefault(entity_type, []).append(node)
    ordered_types = [item for item in _ENTITY_ORDER if item in columns]
    ordered_types += sorted(item for item in columns if item not in ordered_types)

    card_w = 204.0
    card_h = 78.0
    col_gap = 64.0
    row_gap = 26.0
    margin_x = 34.0
    margin_top = 76.0
    margin_bottom = 34.0
    max_rows = max(len(columns[item]) for item in ordered_types)
    width = max(
        720, margin_x * 2 + len(ordered_types) * card_w + (len(ordered_types) - 1) * col_gap
    )
    height = max(
        360, margin_top + max_rows * card_h + max(0, max_rows - 1) * row_gap + margin_bottom
    )

    positions: dict[str, tuple[float, float]] = {}
    for col_index, entity_type in enumerate(ordered_types):
        x = margin_x + col_index * (card_w + col_gap)
        for row_index, node in enumerate(columns[entity_type]):
            y = margin_top + row_index * (card_h + row_gap)
            positions[str(node.get("id"))] = (x, y)

    edge_parts: list[str] = []
    for index, edge in enumerate(edges):
        source_id = str(edge.get("source_id"))
        target_id = str(edge.get("target_id"))
        source_pos = positions.get(source_id)
        target_pos = positions.get(target_id)
        if source_pos is None or target_pos is None:
            continue
        sx = source_pos[0] + card_w
        sy = source_pos[1] + card_h / 2
        tx = target_pos[0]
        ty = target_pos[1] + card_h / 2
        if source_pos[0] == target_pos[0]:
            sx = source_pos[0] + card_w / 2
            sy = source_pos[1] + card_h
            tx = target_pos[0] + card_w / 2
            ty = target_pos[1]
        bend = ((index % 3) - 1) * 24
        cx = (sx + tx) / 2 + bend
        cy = (sy + ty) / 2 - bend
        mx = (sx + 2 * cx + tx) / 4
        my = (sy + 2 * cy + ty) / 4
        label = _kind_label(str(edge.get("kind") or "related"))
        if edge.get("note"):
            label += f": {str(edge['note'])[:32]}"
        dashed = ' stroke-dasharray="5 4"' if edge.get("status") == "candidate" else ""
        edge_parts.append(
            f'<path d="M {sx:.1f} {sy:.1f} Q {cx:.1f} {cy:.1f} {tx:.1f} {ty:.1f}" '
            f'fill="none" stroke="#5a606b" stroke-width="1.6"{dashed} marker-end="url(#arrow)"/>'
            f'<rect x="{mx - min(len(label) * 3.4, 120):.1f}" y="{my - 17:.1f}" '
            f'width="{min(len(label) * 6.8 + 12, 250):.1f}" height="16" rx="4" fill="#0f1011" '
            f'fill-opacity="0.88"/>'
            f'<text x="{mx:.1f}" y="{my - 5:.1f}" text-anchor="middle" fill="#a3a8b1" '
            f'font-family="monospace" font-size="9">{_svg_escape(label[:44])}</text>'
        )

    node_parts: list[str] = []
    for node in nodes:
        node_id = str(node.get("id"))
        x, y = positions[node_id]
        entity_type = str(node.get("entity_type") or "other")
        color = _ENTITY_COLORS.get(entity_type, "#8f939c")
        name = str(node.get("name") or node.get("label") or node_id)
        short_name = name if len(name) <= 25 else f"{name[:24]}…"
        identifiers = [str(item) for item in node.get("identifiers") or []][:2]
        ident_text = " · ".join(identifiers)
        notes = str(node.get("notes") or "")[:48]
        node_parts.append(
            f'<g data-node-id="{_svg_escape(node_id)}">'
            f"<title>{_svg_escape(name)} ({_svg_escape(entity_type)}) — "
            f"{len(node.get('identifiers') or [])} identifiers</title>"
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{card_w}" height="{card_h}" rx="10" '
            f'fill="#16171a" stroke="{color}" stroke-width="1.4"/>'
            f'<rect x="{x:.1f}" y="{y:.1f}" width="5" height="{card_h}" rx="2" fill="{color}"/>'
            f'<text x="{x + 14:.1f}" y="{y + 20:.1f}" fill="{color}" font-family="monospace" '
            f'font-size="9" letter-spacing="0.06em">{_svg_escape(entity_type.upper())}</text>'
            f'<text x="{x + 14:.1f}" y="{y + 40:.1f}" fill="#eef0f2" font-family="sans-serif" '
            f'font-size="13" font-weight="600">{_svg_escape(short_name)}</text>'
            f'<text x="{x + 14:.1f}" y="{y + 56:.1f}" fill="#8f939c" font-family="monospace" '
            f'font-size="9">{_svg_escape(ident_text[:38])}</text>'
            f'<text x="{x + 14:.1f}" y="{y + 70:.1f}" fill="#6f747e" font-family="sans-serif" '
            f'font-size="9">{_svg_escape(notes)}</text>'
            "</g>"
        )

    title = _svg_escape(str(chart.get("title") or chart.get("case_id") or "Relationship chart"))
    subtitle = _svg_escape(
        f"{len(nodes)} entities · {len(edges)} relationships · "
        f"{sum(len(edge.get('evidence_ids') or []) for edge in edges)} evidence links"
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-label="Relationship link chart">'
        '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#5a606b"/></marker></defs>'
        f'<rect width="{width}" height="{height}" rx="14" fill="#0f1011"/>'
        f'<text x="20" y="32" fill="#eef0f2" font-family="sans-serif" font-size="17" '
        f'font-weight="650">{title}</text>'
        f'<text x="20" y="52" fill="#8f939c" font-family="sans-serif" font-size="11">'
        f"{subtitle}</text>" + "".join(edge_parts) + "".join(node_parts) + "</svg>"
    )


def chart_json_bytes(chart: dict[str, Any]) -> bytes:
    return json.dumps(chart, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")


def diagram_download_filename(case_id: str, fmt: str) -> str:
    extension = {"svg": "svg", "mermaid": "mmd", "markdown": "md", "json": "json"}.get(fmt, fmt)
    return f"{quote(case_id, safe='')}-link-chart.{extension}"
