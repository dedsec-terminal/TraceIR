"""Explainable findings and evidence completeness."""
from __future__ import annotations
import dataclasses
from typing import Any
from traceir.correlation import Correlation, correlate

@dataclasses.dataclass(frozen=True)
class Finding:
    finding_id: str
    classification: str
    hypothesis: str
    severity: str
    evidence_refs: tuple[str, ...]
    basis: tuple[str, ...]
    attack_techniques: tuple[str, ...] = ()

def build_findings(artifacts: list[Any]) -> list[Finding]:
    return [Finding(c.correlation_id, "derived", c.summary, c.severity, c.evidence_refs,
                    ("same host", "matching pid", "correlation produced by deterministic join"))
            for c in correlate(artifacts)]

def completeness(statuses: list[Any], expected: list[str] | tuple[str, ...]) -> dict[str, Any]:
    by_cat = {s.category: s for s in statuses}
    items = {c: {"status": (by_cat[c].status if c in by_cat else "not_requested"),
                 "reason": (by_cat[c].error_message if c in by_cat and by_cat[c].error_message else ("collected" if c in by_cat else "not requested"))}
             for c in expected}
    collected = sum(v["status"] == "success" for v in items.values())
    return {"categories": items, "coverage": f"{collected}/{len(items)}", "status": "complete" if collected == len(items) else "partial"}
