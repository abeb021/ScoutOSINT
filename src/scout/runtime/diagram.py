"""Human- and agent-friendly identity link-chart / relationship graph builders.

The same structured chart is rendered as Markdown (for analysts and LLM agents),
Mermaid (for diagrams-as-code), and a standalone SVG identity link chart (for
humans). Identity nodes carry typed selector fields (username, email, phone,
organization, location, profile URL, photo/avatar URL, platforms, status,
confidence) plus evidence links; relationship edges carry kind, status,
confidence, notes, and evidence provenance.
"""

from __future__ import annotations

import html
import json
from typing import Any
from urllib.parse import quote, urlsplit

from ..domain.base import utc_now
from ..domain.case import CaseRecord
from ..domain.evidence import EvidenceRecord
from ..domain.research_map import (
    RELATIONSHIP_EDGE_KINDS,
    EdgeKind,
    EntityNode,
    ResearchMap,
    safe_http_url,
)

LINK_CHART_SCHEMA = "scout.link_chart.v1"

_ENTITY_ORDER = (
    "person",
    "username",
    "profile",
    "email",
    "phone",
    "organization",
    "domain",
    "url",
    "ip",
    "photo",
    "location",
    "other",
)
_ENTITY_COLORS = {
    "person": "#7aa7f0",
    "username": "#b08fe8",
    "profile": "#6fd3e8",
    "email": "#ef7a7a",
    "phone": "#ef7a7a",
    "organization": "#6fcf97",
    "domain": "#f2a35c",
    "url": "#d9b36c",
    "ip": "#9fb4c7",
    "photo": "#f08fc0",
    "location": "#e6c86e",
    "other": "#8f939c",
}
_ENTITY_FILLS = {
    "person": "#1e2b3d",
    "username": "#2a2340",
    "profile": "#1b3038",
    "email": "#3b2222",
    "phone": "#3b2222",
    "organization": "#1c3328",
    "domain": "#3a2a1c",
    "url": "#342d1f",
    "ip": "#25303a",
    "photo": "#392433",
    "location": "#35301f",
    "other": "#22242a",
}
_STATUS_LABELS = {
    "confirmed": "confirmed",
    "probable": "probable",
    "candidate": "candidate",
    "open": "open",
    "excluded": "excluded",
}
_STATUS_DASH = {
    "candidate": "4 3",
    "open": "9 4",
    "excluded": "2 3",
}
_MARK_FAMILIES = (
    ("identity", "Identity", "circle", ("person", "username", "profile")),
    (
        "infrastructure",
        "Infrastructure",
        "square",
        ("organization", "domain", "url", "ip"),
    ),
    ("artifact", "Artifact", "diamond", ("photo",)),
    ("contact", "Contact", "triangle", ("email", "phone", "location")),
    ("note", "Note", "hollow", ("other",)),
)
_MARK_SHAPE_BY_TYPE = {
    entity_type: shape for _, _, shape, types in _MARK_FAMILIES for entity_type in types
}
_MARK_FAMILY_BY_TYPE = {
    entity_type: (family_key, family_label)
    for family_key, family_label, _, types in _MARK_FAMILIES
    for entity_type in types
}
_STATUS_COLORS = {
    "confirmed": "#78d6a1",
    "probable": "#86b1f4",
    "candidate": "#e9bb6e",
    "open": "#f2a35c",
    "excluded": "#f08989",
}


def _mark_shape_for_type(entity_type: str) -> str:
    return _MARK_SHAPE_BY_TYPE.get(str(entity_type or "").lower(), "hollow")


def _mark_family_for_type(entity_type: str) -> tuple[str, str]:
    return _MARK_FAMILY_BY_TYPE.get(str(entity_type or "").lower(), ("note", "Note"))


# Standalone SVG card geometry.
_SVG_CARD_W = 232.0
_SVG_CARD_H = 108.0
_SVG_COL_GAP = 74.0
_SVG_ROW_GAP = 32.0
_SVG_MARGIN_X = 34.0
_SVG_MARGIN_TOP = 84.0
_SVG_MARGIN_BOTTOM = 38.0


def _kind_label(kind: EdgeKind | str) -> str:
    value = kind.value if isinstance(kind, EdgeKind) else str(kind)
    return value.replace("_", " ")


def _safe_url(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return safe_http_url(value)
    except ValueError:
        return None


def _url_host(value: str | None) -> str:
    if not value:
        return ""
    try:
        return (urlsplit(value).hostname or "").lower()
    except ValueError:
        return ""


def _entity_identity_pairs(node: EntityNode) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if node.username:
        pairs.append(("username", node.username))
    if node.email:
        pairs.append(("email", node.email))
    if node.phone:
        pairs.append(("phone", node.phone))
    if node.organization:
        pairs.append(("organization", node.organization))
    if node.location:
        pairs.append(("location", node.location))
    if node.platforms:
        pairs.append(("platforms", ", ".join(node.platforms)))
    if node.profile_url:
        pairs.append(("profile", node.profile_url))
    if node.photo_url:
        pairs.append(("photo", node.photo_url))
    return pairs


def _evidence_items(
    evidence_ids: list[str],
    evidence_by_id: dict[str, EvidenceRecord],
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for evidence_id in evidence_ids:
        record = evidence_by_id.get(evidence_id)
        if record is not None:
            items.append(
                {
                    "id": record.id,
                    "source_url": record.source_url,
                    "parser_version": record.parser_version,
                    "retrieved_at": record.retrieved_at.isoformat(),
                }
            )
    return items


def build_link_chart(
    case: CaseRecord,
    research_map: ResearchMap,
    evidence: list[EvidenceRecord],
) -> dict[str, Any]:
    """Build a structured identity-relationship link chart from case state."""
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
        evidence_items = _evidence_items(list(edge.evidence_ids), evidence_by_id)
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

    nodes: list[dict[str, Any]] = [
        {
            "id": node.id,
            "label": node.name,
            "name": node.name,
            "type": node.entity_type.value,
            "entity_type": node.entity_type.value,
            "mark_shape": _mark_shape_for_type(node.entity_type.value),
            "mark_family": _mark_family_for_type(node.entity_type.value)[0],
            "identifiers": list(node.identifiers),
            "notes": node.notes,
            "attributes": dict(node.attributes),
            "username": node.username,
            "email": node.email,
            "phone": node.phone,
            "organization": node.organization,
            "location": node.location,
            "profile_url": node.profile_url,
            "photo_url": node.photo_url,
            "platforms": list(node.platforms),
            "status": node.status.value if node.status is not None else None,
            "confidence": node.confidence,
            "evidence_ids": list(node.evidence_ids),
            "evidence": _evidence_items(list(node.evidence_ids), evidence_by_id),
            "degree": degree.get(node.id, 0),
            "created_by": node.created_by.value,
            "created_at": node.created_at.isoformat(),
        }
        for node in entities
    ]
    entity_types: dict[str, int] = {}
    for node in nodes:
        entity_types[node["entity_type"]] = entity_types.get(node["entity_type"], 0) + 1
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
            "entity_evidence_links": sum(len(node["evidence_ids"]) for node in nodes),
            "relationship_types": sorted({str(item["kind"]) for item in relationships}),
            "entity_types": dict(sorted(entity_types.items())),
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
        f"- Entity evidence links: {summary.get('entity_evidence_links', 0)}",
        "",
        "## Identities",
        "",
    ]
    raw_nodes = chart.get("nodes")
    nodes: list[Any] = raw_nodes if isinstance(raw_nodes, list) else []
    if not nodes:
        lines.append("_No entities yet. Add an identity and relationship in Link chart._")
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
        identity_bits: list[str] = []
        for key, label in (
            ("username", "username"),
            ("email", "email"),
            ("phone", "phone"),
            ("organization", "organization"),
            ("location", "location"),
        ):
            value = node.get(key)
            if isinstance(value, str) and value.strip():
                identity_bits.append(f"{label}: `{value.strip()}`")
        platforms = [str(item) for item in node.get("platforms") or [] if str(item).strip()]
        if platforms:
            identity_bits.append("platforms: " + ", ".join(f"`{item}`" for item in platforms))
        profile_url = _safe_url(node.get("profile_url"))
        if profile_url:
            identity_bits.append(f"profile: {profile_url}")
        photo_url = _safe_url(node.get("photo_url"))
        if photo_url:
            identity_bits.append(f"photo: {photo_url}")
        if node.get("status"):
            identity_bits.append(f"status: `{node['status']}`")
        if node.get("confidence") is not None:
            identity_bits.append(f"confidence: {node['confidence']}")
        if identity_bits:
            line += " — " + "; ".join(identity_bits)
        evidence_ids = [str(item) for item in node.get("evidence_ids") or [] if str(item).strip()]
        if evidence_ids:
            line += " — evidence: " + ", ".join(f"`{item}`" for item in evidence_ids)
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
        "- Relationship kinds: "
        + ", ".join(
            f"`{k.value}`" for k in sorted(RELATIONSHIP_EDGE_KINDS, key=lambda item: item.value)
        )
    )
    lines.append("- Mermaid diagram: `GET /api/cases/{case_id}/diagram?format=mermaid`")
    lines.append("- Standalone SVG: `GET /api/cases/{case_id}/diagram?format=svg`")
    return "\n".join(lines) + "\n"


def _mermaid_text(value: str) -> str:
    cleaned = (
        value.replace('"', "'")
        .replace("\n", " ")
        .replace("[", "(")
        .replace("]", ")")
        .replace("{", "(")
        .replace("}", ")")
        .strip()
    )
    return cleaned[:120]


def render_link_chart_mermaid(chart: dict[str, Any]) -> str:
    """Mermaid flowchart source for the identity relationship chart."""
    nodes = [node for node in chart.get("nodes") or [] if isinstance(node, dict)]
    edges = [edge for edge in chart.get("edges") or [] if isinstance(edge, dict)]
    id_map = {str(node.get("id")): f"n{index}" for index, node in enumerate(nodes)}
    lines = ["flowchart LR"]
    for node in nodes:
        node_id = str(node.get("id"))
        label = str(node.get("name") or node.get("label") or node_id)
        entity_type = str(node.get("entity_type") or "other")
        detail_bits: list[str] = []
        for key in ("username", "email", "phone", "organization", "location"):
            value = node.get(key)
            if isinstance(value, str) and value.strip():
                detail_bits.append(value.strip())
                break
        if not detail_bits:
            platforms = node.get("platforms")
            if isinstance(platforms, list) and platforms:
                detail_bits.append(", ".join(str(item) for item in platforms))
        suffix = f" · {detail_bits[0]}" if detail_bits else ""
        text = f"{label} ({entity_type}){suffix}"
        lines.append(f'  {id_map[node_id]}["{_mermaid_text(text)}"]')
    for edge in edges:
        source = id_map.get(str(edge.get("source_id")))
        target = id_map.get(str(edge.get("target_id")))
        if not source or not target:
            continue
        kind = _mermaid_text(str(edge.get("label") or edge.get("kind") or "related"))
        note = _mermaid_text(str(edge.get("note") or ""))
        label = f"{kind}: {note}" if note else kind
        if edge.get("status") and str(edge.get("status")) not in label:
            label = f"{label} ({edge['status']})"
        lines.append(f'  {source} -->|"{label}"| {target}')
        if edge.get("evidence_ids"):
            lines.append(f"  %% evidence: {', '.join(str(x) for x in edge['evidence_ids'])}")
    for entity_type in _ENTITY_ORDER:
        if entity_type in _ENTITY_COLORS:
            lines.append(
                f"  classDef {entity_type} fill:{_ENTITY_FILLS[entity_type]},"
                f"stroke:{_ENTITY_COLORS[entity_type]},color:#eef0f2;"
            )
    for node in nodes:
        entity_type = str(node.get("entity_type") or "other")
        css = entity_type if entity_type in _ENTITY_COLORS else "other"
        lines.append(f"  class {id_map[str(node.get('id'))]} {css};")
    return "\n".join(lines) + "\n"


def _svg_escape(value: Any) -> str:
    return html.escape(str(value or ""), quote=True)


def _svg_initials(name: str) -> str:
    cleaned = name.strip().lstrip("@")
    if not cleaned:
        return "?"
    parts = [part for part in cleaned.replace("_", " ").replace("-", " ").split() if part]
    if len(parts) > 1:
        return "".join(part[0] for part in parts[:2]).upper()
    return cleaned[:2].upper()


def _avatar_geometry(degree: int) -> tuple[float, float, float]:
    """Avatar centre (relative to card) and radius sized by connectivity."""

    radius = 13.0 + float(min(8, max(0, degree)))
    return (_SVG_CARD_W - 11.0 - radius, 11.0 + radius, radius)


def _rounded_rect_path(x: float, y: float, w: float, h: float, r: float) -> str:
    """Rounded rectangle path starting at the top centre (clockwise)."""

    return (
        f"M {x + w / 2:.1f} {y:.1f} "
        f"H {x + w - r:.1f} "
        f"A {r:.1f} {r:.1f} 0 0 1 {x + w:.1f} {y + r:.1f} "
        f"V {y + h - r:.1f} "
        f"A {r:.1f} {r:.1f} 0 0 1 {x + w - r:.1f} {y + h:.1f} "
        f"H {x + r:.1f} "
        f"A {r:.1f} {r:.1f} 0 0 1 {x:.1f} {y + h - r:.1f} "
        f"V {y + r:.1f} "
        f"A {r:.1f} {r:.1f} 0 0 1 {x + r:.1f} {y:.1f} Z"
    )


def _shape_svg(shape: str, color: str, cx: float, cy: float, r: float) -> str:
    color_attr = _svg_escape(color)
    if shape == "square":
        side = r * 0.78
        return (
            f'<rect class="lc-type-shape" x="{cx - side:.1f}" y="{cy - side:.1f}" '
            f'width="{side * 2:.1f}" height="{side * 2:.1f}" rx="1" fill="{color_attr}"/>'
        )
    if shape == "diamond":
        return (
            f'<path class="lc-type-shape" d="M {cx:.1f} {cy - r:.1f} '
            f"L {cx + r:.1f} {cy:.1f} L {cx:.1f} {cy + r:.1f} "
            f'L {cx - r:.1f} {cy:.1f} Z" fill="{color_attr}"/>'
        )
    if shape == "triangle":
        half = r * 0.866
        return (
            f'<path class="lc-type-shape" d="M {cx:.1f} {cy - r:.1f} '
            f"L {cx + half:.1f} {cy + r * 0.5:.1f} "
            f'L {cx - half:.1f} {cy + r * 0.5:.1f} Z" fill="{color_attr}"/>'
        )
    if shape == "hollow":
        return (
            f'<circle class="lc-type-shape" cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" '
            f'fill="none" stroke="{color_attr}" stroke-width="1.2"/>'
        )
    return (
        f'<circle class="lc-type-shape" cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" '
        f'fill="{color_attr}"/>'
    )


def _status_ring_attrs(status: str) -> str:
    if status == "candidate":
        return ' stroke-width="2" stroke-dasharray="4 3"'
    if status == "open":
        return ' stroke-width="2" pathLength="100" stroke-dasharray="0 8 84 8"'
    if status == "probable":
        return ' stroke-width="1.7"'
    if status == "confirmed":
        return ' stroke-width="2.2"'
    if status in {"", "unrated"}:
        return ' stroke-width="1.2" stroke-opacity="0.55"'
    return ' stroke-width="2"'


def _node_svg_fields(node: dict[str, Any]) -> list[str]:
    items: list[str] = []
    username = node.get("username")
    if isinstance(username, str) and username.strip():
        handle = username.strip()
        items.append(handle if handle.startswith("@") else f"@{handle}")
    for key in ("email", "phone", "organization", "location"):
        value = node.get(key)
        if isinstance(value, str) and value.strip():
            items.append(value.strip())
    platforms = [str(item) for item in node.get("platforms") or [] if str(item).strip()]
    if platforms:
        items.append(" · ".join(platforms))
    profile_url = _safe_url(node.get("profile_url"))
    if profile_url:
        host = _url_host(profile_url)
        if host:
            items.append(host)
    if len(items) < 2:
        for identifier in node.get("identifiers") or []:
            text = str(identifier).strip()
            if text and text not in items:
                items.append(text)
            if len(items) >= 2:
                break
    return items[:2]


def render_link_chart_svg(chart: dict[str, Any]) -> str:
    """Render a standalone SVG identity detective-board link chart."""
    nodes = [node for node in chart.get("nodes") or [] if isinstance(node, dict)]
    edges = [edge for edge in chart.get("edges") or [] if isinstance(edge, dict)]
    if not nodes:
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 220" width="640" '
            'height="220" role="img" aria-label="Empty identity link chart">'
            '<rect width="640" height="220" rx="14" fill="#0f1011"/>'
            '<text x="320" y="102" text-anchor="middle" fill="#eef0f2" '
            'font-family="sans-serif" font-size="16">No identities yet</text>'
            '<text x="320" y="126" text-anchor="middle" fill="#8f939c" '
            'font-family="sans-serif" font-size="12">Add identities and relationships '
            "to build an identity link chart</text></svg>"
        )

    columns: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        entity_type = str(node.get("entity_type") or "other")
        columns.setdefault(entity_type, []).append(node)
    ordered_types = [item for item in _ENTITY_ORDER if item in columns]
    ordered_types += sorted(item for item in columns if item not in ordered_types)

    card_w = _SVG_CARD_W
    card_h = _SVG_CARD_H
    col_gap = _SVG_COL_GAP
    row_gap = _SVG_ROW_GAP
    margin_x = _SVG_MARGIN_X
    margin_top = _SVG_MARGIN_TOP
    margin_bottom = _SVG_MARGIN_BOTTOM
    max_rows = max(len(columns[item]) for item in ordered_types)
    width = max(
        760, margin_x * 2 + len(ordered_types) * card_w + (len(ordered_types) - 1) * col_gap
    )
    height = max(
        420, margin_top + max_rows * card_h + max(0, max_rows - 1) * row_gap + margin_bottom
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
        if abs(source_pos[0] - target_pos[0]) < 8:
            sx = source_pos[0] + card_w / 2
            sy = source_pos[1] + card_h
            tx = target_pos[0] + card_w / 2
            ty = target_pos[1]
        bend = ((index % 3) - 1) * 26
        cx = (sx + tx) / 2 + bend
        cy = (sy + ty) / 2 - bend
        mx = (sx + 2 * cx + tx) / 4
        my = (sy + 2 * cy + ty) / 4
        kind_label = _kind_label(str(edge.get("kind") or "related"))
        status = str(edge.get("status") or "")
        label = kind_label + (f" · {status}" if status else "")
        if edge.get("note"):
            label += f": {str(edge['note'])[:28]}"
        evidence_count = len(edge.get("evidence_ids") or [])
        if evidence_count:
            label += f" · {evidence_count} ev"
        dashed = ' stroke-dasharray="5 4"' if status == "candidate" else ""
        if status == "rejected":
            dashed = ' stroke-dasharray="2 4"'
        label_text = _svg_escape(label[:46])
        label_w = min(260.0, max(64.0, len(label[:46]) * 6.2 + 14.0))
        title_text = _svg_escape(
            f"{edge.get('source_name', source_id)} → {edge.get('target_name', target_id)} "
            f"({kind_label})" + (f" — {edge.get('note')}" if edge.get("note") else "")
        )
        edge_parts.append(
            f'<g class="lc-edge" data-edge-id="{_svg_escape(edge.get("id", ""))}">'
            f"<title>{title_text}</title>"
            f'<path d="M {sx:.1f} {sy:.1f} Q {cx:.1f} {cy:.1f} {tx:.1f} {ty:.1f}" '
            f'fill="none" stroke="#5a606b" stroke-width="1.6"{dashed} marker-end="url(#arrow)"/>'
            f'<rect x="{mx - label_w / 2:.1f}" y="{my - 17:.1f}" '
            f'width="{label_w:.1f}" height="17" rx="5" fill="#0f1011" fill-opacity="0.92"/>'
            f'<text x="{mx:.1f}" y="{my - 5:.1f}" text-anchor="middle" fill="#b6bbc4" '
            f'font-family="monospace" font-size="9">{label_text}</text>'
            "</g>"
        )

    node_parts: list[str] = []
    clip_defs: list[str] = []
    for node_index, node in enumerate(nodes):
        node_id = str(node.get("id"))
        x, y = positions[node_id]
        entity_type = str(node.get("entity_type") or "other")
        color = _ENTITY_COLORS.get(entity_type, "#8f939c")
        name = str(node.get("name") or node.get("label") or node_id)
        short_name = name if len(name) <= 26 else f"{name[:25]}…"
        status = str(node.get("status") or "").lower()
        status_color = _STATUS_COLORS.get(status, color)
        family_key = _mark_family_for_type(entity_type)[0]
        shape = _mark_shape_for_type(entity_type)
        excluded = status == "excluded"
        excluded_opacity = ' opacity="0.72"' if excluded else ""
        degree = int(node.get("degree") or 0)
        avatar_cx_rel, avatar_cy_rel, avatar_r = _avatar_geometry(degree)
        avatar_cx = x + avatar_cx_rel
        avatar_cy = y + avatar_cy_rel
        initials = _svg_escape(_svg_initials(name))
        photo_url = _safe_url(node.get("photo_url"))
        photo_markup = ""
        if photo_url:
            clip_id = f"lc-photo-clip-{node_index}"
            clip_defs.append(
                f'<clipPath id="{clip_id}"><circle cx="{avatar_cx:.1f}" '
                f'cy="{avatar_cy:.1f}" r="{avatar_r:.1f}"/></clipPath>'
            )
            photo_markup = (
                f'<image x="{avatar_cx - avatar_r:.1f}" y="{avatar_cy - avatar_r:.1f}" '
                f'width="{avatar_r * 2:.1f}" height="{avatar_r * 2:.1f}" '
                f'href="{_svg_escape(photo_url)}" preserveAspectRatio="xMidYMid slice" '
                f'clip-path="url(#{clip_id})" referrerpolicy="no-referrer"/>'
            )
        fields = _node_svg_fields(node)
        field_lines = ""
        for line_index, field in enumerate(fields[:2]):
            field_text = field if len(field) <= 34 else f"{field[:33]}…"
            field_lines += (
                f'<text x="{x + 14:.1f}" y="{y + 57 + line_index * 14:.1f}" fill="#a3a8b1" '
                f'font-family="monospace" font-size="9">{_svg_escape(field_text)}</text>'
            )
        footer_left_bits: list[str] = []
        footer_left_bits.append(_STATUS_LABELS.get(status, "unrated"))
        if node.get("confidence") is not None:
            footer_left_bits.append(f"{node['confidence']}")
        evidence_ids = [str(item) for item in node.get("evidence_ids") or [] if str(item).strip()]
        footer_right = f"{len(evidence_ids)} ev" if evidence_ids else "no ev"
        name_attrs = ""
        if status == "candidate":
            name_attrs += ' font-style="italic"'
        if excluded:
            name_attrs += ' text-decoration="line-through"'
        hatch_markup = ""
        excluded_slash = ""
        if excluded:
            hatch_markup = (
                f'<rect class="lc-hatch" x="{x:.1f}" y="{y:.1f}" width="{card_w}" '
                f'height="{card_h}" rx="11" fill="url(#lc-hatch)"/>'
            )
            excluded_slash = (
                f'<line class="lc-excluded-slash" x1="{x + 14:.1f}" y1="{y + 20:.1f}" '
                f'x2="{x + card_w - 14:.1f}" y2="{y + card_h - 16:.1f}" '
                f'stroke="#f08989" stroke-width="1.2" stroke-opacity="0.65"/>'
            )
        ring_markup = ""
        if not excluded:
            ring_path = _rounded_rect_path(x - 5, y - 5, card_w + 10, card_h + 10, 16.0)
            ring_markup = (
                f'<path class="lc-status-ring" d="{ring_path}" fill="none" '
                f'stroke="{status_color}"{_status_ring_attrs(status)}/>'
            )
        shape_markup = _shape_svg(shape, color, x + 19, y + 15, 4.6)
        identity_title_bits = [
            f"{label}: {node.get(key)}"
            for key, label in (
                ("username", "username"),
                ("email", "email"),
                ("phone", "phone"),
                ("organization", "organization"),
                ("location", "location"),
            )
            if isinstance(node.get(key), str) and str(node.get(key)).strip()
        ]
        if evidence_ids:
            identity_title_bits.append("evidence: " + ", ".join(evidence_ids))
        title = f"{name} ({entity_type})"
        if status:
            title += f" — {status}"
        if identity_title_bits:
            title += " — " + "; ".join(identity_title_bits)
        initials_font_size = min(11.0, max(8.0, avatar_r * 0.55))
        node_parts.append(
            f'<g class="lc-node lc-status-{_svg_escape(status or "unrated")}" '
            f'data-node-id="{_svg_escape(node_id)}" '
            f'data-entity-type="{_svg_escape(entity_type)}" '
            f'data-mark-shape="{_svg_escape(shape)}" '
            f'data-mark-family="{_svg_escape(family_key)}" '
            f'data-degree="{degree}"{excluded_opacity}>'
            f"<title>{_svg_escape(title)}</title>"
            f'<rect class="lc-card" x="{x:.1f}" y="{y:.1f}" width="{card_w}" '
            f'height="{card_h}" rx="11" fill="#16171a" stroke="{color}" '
            f'stroke-opacity="0.55" stroke-width="1.4"/>'
            f"{hatch_markup}"
            f'<rect class="lc-accent" x="{x:.1f}" y="{y:.1f}" width="5" '
            f'height="{card_h}" rx="2" fill="{color}"/>'
            f"{shape_markup}"
            f'<text x="{x + 30:.1f}" y="{y + 19:.1f}" fill="{color}" '
            f'font-family="monospace" font-size="9" letter-spacing="0.06em">'
            f"{_svg_escape(entity_type.upper())}</text>"
            f'<text class="lc-name" x="{x + 14:.1f}" y="{y + 40:.1f}" fill="#eef0f2" '
            f'font-family="sans-serif" font-size="13" font-weight="600"{name_attrs}>'
            f"{_svg_escape(short_name)}</text>"
            f"{field_lines}"
            f'<line x1="{x + 14:.1f}" y1="{y + 80:.1f}" x2="{x + card_w - 14:.1f}" '
            f'y2="{y + 80:.1f}" stroke="#2b2e34" stroke-width="1"/>'
            f'<text x="{x + 14:.1f}" y="{y + 95:.1f}" fill="#8f939c" '
            f'font-family="monospace" font-size="8.5">'
            f"{_svg_escape(' · '.join(footer_left_bits)[:24])}</text>"
            f'<text x="{x + card_w - 14:.1f}" y="{y + 95:.1f}" text-anchor="end" '
            f'fill="#8f939c" font-family="monospace" font-size="8.5">'
            f"{_svg_escape(footer_right)}</text>"
            f'<circle class="lc-avatar-bg" cx="{avatar_cx:.1f}" cy="{avatar_cy:.1f}" '
            f'r="{avatar_r:.1f}" fill="#101114" stroke="{color}" '
            f'stroke-opacity="0.35" stroke-width="1"/>'
            f'<text class="lc-avatar-initials" x="{avatar_cx:.1f}" '
            f'y="{avatar_cy + avatar_r * 0.34:.1f}" text-anchor="middle" '
            f'fill="{color}" font-family="monospace" font-size="{initials_font_size:.1f}" '
            f'font-weight="700">{initials}</text>'
            f"{photo_markup}"
            f"{ring_markup}"
            f"{excluded_slash}"
            "</g>"
        )

    title = _svg_escape(str(chart.get("title") or chart.get("case_id") or "Identity link chart"))
    edge_evidence_total = sum(len(edge.get("evidence_ids") or []) for edge in edges)
    node_evidence_total = sum(len(node.get("evidence_ids") or []) for node in nodes)
    subtitle = _svg_escape(
        f"{len(nodes)} identities · {len(edges)} relationships · "
        f"{edge_evidence_total + node_evidence_total} evidence links"
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:.0f} {height:.0f}" '
        f'width="{width:.0f}" height="{height:.0f}" role="img" '
        'aria-label="Identity relationship link chart">'
        '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#5a606b"/></marker>'
        '<pattern id="lc-hatch" width="6" height="6" patternUnits="userSpaceOnUse" '
        'patternTransform="rotate(45)">'
        '<line x1="0" y1="0" x2="0" y2="6" stroke="#f08989" stroke-width="1" '
        'stroke-opacity="0.5"/></pattern>' + "".join(clip_defs) + "</defs>"
        f'<rect width="{width:.0f}" height="{height:.0f}" rx="14" fill="#0f1011"/>'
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
