"""Explainable findings and explicit evidence completeness."""
from __future__ import annotations

import dataclasses
from typing import Any

from traceir.correlation import correlate


@dataclasses.dataclass(frozen=True)
class Finding:
    finding_id: str
    classification: str
    title: str
    severity: str
    evidence_refs: tuple[str, ...]
    basis: tuple[str, ...]
    attack_techniques: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    analyst_note: str = ""

    @property
    def hypothesis(self) -> str:
        return self.title


def build_findings(artifacts: list[Any]) -> list[Finding]:
    return [Finding(
        finding_id=correlation.correlation_id,
        classification=correlation.classification,
        title="Process/network relationship requires analyst review",
        severity=correlation.severity,
        evidence_refs=correlation.evidence_refs,
        basis=correlation.basis + (correlation.summary,),
        limitations=correlation.limitations,
        analyst_note="Synthetic or provider-derived evidence; validate against the source endpoint before taking action.",
    ) for correlation in correlate(artifacts)]


def completeness(statuses: list[Any], expected: list[str] | tuple[str, ...]) -> dict[str, Any]:
    by_cat = {status.category: status for status in statuses}
    items = {}
    for category in expected:
        status = by_cat.get(category)
        raw = status.status if status else "not_requested"
        mapped = {"success": "COMPLETE", "partial": "PARTIAL", "error": "ERROR"}.get(raw, str(raw).upper())
        items[category] = {
            "status": mapped,
            "reason": (status.error_message if status and status.error_message else ("collected" if status else "not requested")),
        }
    collected = sum(item["status"] == "COMPLETE" for item in items.values())
    return {
        "categories": items,
        "coverage": f"{collected}/{len(items)}",
        "status": "COMPLETE" if collected == len(items) else "PARTIAL",
    }
