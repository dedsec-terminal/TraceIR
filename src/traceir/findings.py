"""Explainable findings and explicit evidence completeness."""
from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from typing import Any

from traceir.correlation import correlate
from traceir.models.artifact import Artifact
from traceir.models.normalized import NormalizedEvent
from traceir.normalization import ensure_normalized_events


@dataclasses.dataclass(frozen=True)
class Finding:
    finding_id: str
    classification: str
    title: str
    severity: str
    evidence_refs: tuple[str, ...]
    basis: tuple[str, ...]
    attack_techniques: tuple[str, ...] = ()
    attack_context: tuple[dict[str, str], ...] = ()
    attack_context_source: str = "none"
    limitations: tuple[str, ...] = ()
    analyst_note: str = ""

    @property
    def hypothesis(self) -> str:
        return self.title


def build_findings(
    normalized_events: Sequence[NormalizedEvent] | Sequence[Artifact],
    *,
    correlations: list[Any] | None = None,
    detection_attack_context: Sequence[str] = (),
) -> list[Finding]:
    """Build findings from the shared normalized event collection.

    Detection ATT&CK tags are retained as context-only metadata. They are not
    promoted into evidence-supported technique mappings for a derived join.
    """
    events = ensure_normalized_events(normalized_events)
    relationships = correlations if correlations is not None else correlate(events)
    context = tuple(
        {"technique": technique, "source": "detection", "support": "context_only"}
        for technique in detection_attack_context
    )
    context_limitations = ((
        "Detection ATT&CK context is inherited from the triggering rule; this derived relationship does not independently establish the technique.",
    ) if context else ())
    return [Finding(
        finding_id=correlation.correlation_id,
        classification=correlation.classification,
        title="Process/network relationship requires analyst review",
        severity=correlation.severity,
        evidence_refs=correlation.evidence_refs,
        basis=correlation.basis + (correlation.summary,),
        limitations=correlation.limitations + context_limitations,
        attack_context=context,
        attack_context_source="detection_context" if context else "none",
        analyst_note="Synthetic or provider-derived evidence; validate against the source endpoint before taking action.",
    ) for correlation in relationships]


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
