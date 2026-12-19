"""Source-linked report generation and export formats."""

from __future__ import annotations

import html
from typing import Any

from ..domain.base import new_id, utc_now
from ..domain.evidence import EvidenceRecord
from ..domain.research_map import (
    ContradictionNode,
    EdgeKind,
    EntityNode,
    FindingNode,
    FindingStatus,
    GapNode,
    HypothesisNode,
    LeadNode,
    QuestionNode,
)
from ..store.case_store import CaseStore
from .pdf import render_text_pdf


class ReportBuilder:
    def __init__(self, store: CaseStore, *, branch_id: str | None = None) -> None:
        self.store = store
        self.branch_id = branch_id

    def build(self, *, report_id: str | None = None) -> dict[str, Any]:
        case = self.store.get_case()
        research_map = self.store.get_map(case.id, branch_id=self.branch_id)
        evidence = {item.id: item for item in self.store.list_evidence()}
        confirmed: list[dict[str, Any]] = []
        needs_review: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        excluded: list[dict[str, str]] = []

        for node in research_map.nodes:
            if not isinstance(node, FindingNode):
                continue
            evidence_items: list[dict[str, Any]] = []
            valid = True
            for evidence_id in node.evidence_ids:
                record = evidence.get(evidence_id)
                if record is None or not self.store.blobs.exists(record.blob_ref):
                    valid = False
                    break
                evidence_items.append(self._evidence_summary(record))
            if not valid:
                excluded.append(
                    {
                        "finding_id": node.id,
                        "reason": "missing evidence record or blob",
                    }
                )
                continue
            item = {
                "id": node.id,
                "claim": node.claim,
                "status": node.status.value,
                "analyst_note": node.analyst_note,
                "evidence": evidence_items,
            }
            if node.status is FindingStatus.CONFIRMED:
                confirmed.append(item)
            elif node.status is FindingStatus.REJECTED:
                rejected.append(item)
            else:
                needs_review.append(item)

        questions = [
            {"id": n.id, "question": n.question, "status": n.status.value}
            for n in research_map.nodes
            if isinstance(n, QuestionNode)
        ]
        hypotheses = [
            {"id": n.id, "statement": n.statement, "status": n.status.value}
            for n in research_map.nodes
            if isinstance(n, HypothesisNode)
        ]
        leads = [
            {"id": n.id, "description": n.description, "status": n.status.value}
            for n in research_map.nodes
            if isinstance(n, LeadNode)
        ]
        entities = [
            {
                "id": n.id,
                "name": n.name,
                "entity_type": n.entity_type.value,
                "identifiers": n.identifiers,
            }
            for n in research_map.nodes
            if isinstance(n, EntityNode)
        ]
        contradictions = [
            {"id": n.id, "description": n.description}
            for n in research_map.nodes
            if isinstance(n, ContradictionNode)
        ]
        gaps = [
            {"id": n.id, "question": n.question, "reason": n.reason, "status": n.status.value}
            for n in research_map.nodes
            if isinstance(n, GapNode)
        ]
        identity_candidates = [
            {
                "id": edge.id,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "status": edge.same_as_status.value if edge.same_as_status else None,
                "note": edge.note,
            }
            for edge in research_map.edges
            if edge.kind is EdgeKind.SAME_AS
        ]
        entity_ids = {item["id"] for item in entities}
        relationships = [
            {
                "id": edge.id,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "kind": edge.kind.value,
                "status": edge.same_as_status.value if edge.same_as_status else None,
                "confidence": edge.confidence,
                "note": edge.note,
                "evidence_ids": list(edge.evidence_ids),
            }
            for edge in research_map.edges
            if edge.kind is EdgeKind.SAME_AS
            or (edge.source_id in entity_ids and edge.target_id in entity_ids)
        ]

        source_appendix = [
            self._evidence_summary(record)
            for record in sorted(evidence.values(), key=lambda item: item.retrieved_at)
            if self.store.blobs.exists(record.blob_ref)
        ]
        runs = [run.model_dump(mode="json") for run in self.store.list_runs()]
        event_log = [
            {
                "seq": event.seq,
                "type": event.type.value,
                "actor": event.actor.value,
                "timestamp": event.timestamp.isoformat(),
                "run_id": event.run_id,
            }
            for event in self.store.list_events()
        ]
        self.store.verify_event_chain()
        return {
            "id": report_id or new_id("report"),
            "case": case.model_dump(mode="json"),
            "branch_id": self.branch_id,
            "generated_at": utc_now().isoformat(),
            "summary": {
                "confirmed_findings": len(confirmed),
                "findings_needing_review": len(needs_review),
                "rejected_findings": len(rejected),
                "gaps": len(gaps),
                "contradictions": len(contradictions),
                "evidence_items": len(source_appendix),
                "events": len(event_log),
                "runs": len(runs),
                "identity_candidates": len(identity_candidates),
            },
            "confirmed_findings": confirmed,
            "findings_needing_review": needs_review,
            "rejected_findings": rejected,
            "questions": questions,
            "hypotheses": hypotheses,
            "leads": leads,
            "entities": entities,
            "contradictions": contradictions,
            "gaps": gaps,
            "identity_candidates": identity_candidates,
            "relationships": relationships,
            "source_appendix": source_appendix,
            "runs": runs,
            "event_log": event_log,
            "excluded_findings": excluded,
            "event_chain_valid": self.store.verify_event_chain(),
        }

    @staticmethod
    def _evidence_summary(record: EvidenceRecord) -> dict[str, Any]:
        return {
            "id": record.id,
            "source_url": record.source_url,
            "retrieved_at": record.retrieved_at.isoformat(),
            "content_type": record.content_type,
            "sha256": record.sha256,
            "size_bytes": record.size_bytes,
            "blob_ref": record.blob_ref,
            "tool_call_id": record.tool_call_id,
            "tool_inputs": record.tool_inputs,
            "parser_version": record.parser_version,
            "retention_policy": record.retention_policy,
            "redactions": record.redactions,
            "run_id": record.run_id,
        }

    @staticmethod
    def to_markdown(report: dict[str, Any]) -> str:
        case = report["case"]
        lines: list[str] = [
            f"# Scout Investigation Report — {case['title']}",
            "",
            f"- **Case:** `{case['id']}`",
            f"- **Question:** {case['question']}",
            f"- **Selector:** `{case['selector']}`",
            f"- **Scope:** {case['scope']}",
            f"- **Authorization:** {case['authorization']}",
            f"- **Generated:** {report['generated_at']}",
            f"- **Event chain valid:** {report['event_chain_valid']}",
            "",
            "## Confirmed findings",
            "",
        ]
        if not report["confirmed_findings"]:
            lines.append("_No confirmed findings._")
        for finding in report["confirmed_findings"]:
            lines.append(f"### {finding['claim']}")
            lines.append(f"- Finding ID: `{finding['id']}`")
            for ev in finding["evidence"]:
                lines.append(
                    f"- Evidence `{ev['id']}`: {ev['source_url']} "
                    f"(sha256 `{ev['sha256']}`, retrieved {ev['retrieved_at']}, "
                    f"tool call `{ev['tool_call_id']}`)"
                )
            lines.append("")

        lines += ["## Findings needing analyst review", ""]
        if not report["findings_needing_review"]:
            lines.append("_None._")
        for finding in report["findings_needing_review"]:
            lines.append(f"- **{finding['claim']}** (`{finding['id']}`) — {finding['status']}")
        lines.append("")

        if report["gaps"]:
            lines += ["## Open gaps", ""]
            for gap in report["gaps"]:
                lines.append(f"- {gap['question']} — {gap['reason']} ({gap['status']})")
            lines.append("")
        if report["hypotheses"]:
            lines += ["## Hypotheses (unconfirmed)", ""]
            for hypothesis in report["hypotheses"]:
                lines.append(f"- {hypothesis['statement']} ({hypothesis['status']})")
            lines.append("")
        if report["contradictions"]:
            lines += ["## Contradictions", ""]
            for item in report["contradictions"]:
                lines.append(f"- {item['description']}")
            lines.append("")
        if report.get("relationships"):
            lines += ["## Relationships", ""]
            for edge in report["relationships"]:
                line = (
                    f"- `{edge.get('source_id')}` → `{edge.get('target_id')}` — "
                    f"`{edge.get('kind')}`"
                )
                if edge.get("status"):
                    line += f" ({edge['status']})"
                if edge.get("note"):
                    line += f" — {edge['note']}"
                if edge.get("evidence_ids"):
                    line += " — evidence: " + ", ".join(
                        f"`{item}`" for item in edge["evidence_ids"]
                    )
                lines.append(line)
            lines.append("")

        if report.get("identity_candidates"):
            lines += ["## Identity match candidates", ""]
            for edge in report["identity_candidates"]:
                lines.append(
                    f"- `{edge['source_id']}` same_as `{edge['target_id']}` "
                    f"({edge['status']}) — {edge.get('note') or 'no note'}"
                )
            lines.append("")

        lines += ["## Source appendix", ""]
        if not report["source_appendix"]:
            lines.append("_No retained evidence._")
        for source in report["source_appendix"]:
            lines.append(
                f"- `{source['id']}` — {source['source_url']} — "
                f"sha256 `{source['sha256']}` — blob `{source['blob_ref']}` — "
                f"tool call `{source['tool_call_id']}` — {source['parser_version']}"
            )
        lines += ["", "## Run log", ""]
        for run in report["runs"]:
            lines.append(
                f"- Run `{run['id']}` — {run['status']} — mode {run['mode']} — "
                f"playbook {run['playbook']}"
            )
        lines += ["", "### Event log", ""]
        for event in report["event_log"]:
            lines.append(
                f"- #{event['seq']} `{event['type']}` by {event['actor']} at {event['timestamp']}"
            )
        lines.append("")
        return "\n".join(lines)

    @staticmethod
    def to_pdf(report: dict[str, Any]) -> bytes:
        title = f"Scout Investigation Report — {report['case']['title']}"
        return render_text_pdf(title, ReportBuilder.to_markdown(report))

    @staticmethod
    def to_html(report: dict[str, Any]) -> str:
        markdown = ReportBuilder.to_markdown(report)
        escaped = html.escape(markdown)
        case = report["case"]
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Scout Report — {html.escape(str(case["title"]))}</title>
<style>
:root {{ color-scheme: dark; }}
body {{
  margin: 0; background: #0b1014; color: #dbe7e4;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}}
main {{ max-width: 920px; margin: 0 auto; padding: 32px 20px 64px; }}
pre {{
  white-space: pre-wrap; word-break: break-word; line-height: 1.55;
  background: #10181e; border: 1px solid #20313a; border-radius: 12px; padding: 24px;
}}
</style>
</head>
<body><main><pre>{escaped}</pre></main></body>
</html>
"""
