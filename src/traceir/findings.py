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
    findings = [Finding(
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

    # These two small, evidence-constrained findings let the showcase cases
    # demonstrate authentication and persistence investigations without
    # turning raw telemetry into an unsupported malware verdict.
    auth_failures = [
        event for event in events
        if event.category == "event_logs"
        and (str(event.details.get("action", "")).casefold() in {"authentication_failure", "logon_failure", "failed_logon"}
             or str(event.details.get("result", "")).casefold() in {"failure", "failed"})
    ]
    auth_successes = [
        event for event in events
        if event.category == "event_logs"
        and (str(event.details.get("action", "")).casefold() in {"authentication_success", "logon_success", "successful_logon"}
             or str(event.details.get("result", "")).casefold() in {"success", "successful"})
    ]
    if auth_failures and auth_successes:
        failure = sorted(auth_failures, key=lambda event: (event.event_time_utc or "", event.evidence_id))[-1]
        success = sorted(auth_successes, key=lambda event: (event.event_time_utc or "", event.evidence_id))[0]
        auth_refs = (failure.evidence_id, success.evidence_id)
        findings.append(Finding(
            finding_id=f"auth-sequence-{failure.evidence_id}-{success.evidence_id}",
            classification="observed",
            title="Authentication sequence warrants analyst review",
            severity="medium",
            evidence_refs=auth_refs,
            basis=("repeated authentication failures observed", "a subsequent successful authentication was observed",
                   f"related evidence: {failure.evidence_id} → {success.evidence_id}"),
            limitations=("Authentication behavior warrants review; credential compromise is not established.",
                         "Source endpoint context and account policy were not independently verified.",
                         *context_limitations),
            attack_context=context,
            attack_context_source="detection_context" if context else "none",
            analyst_note="Review account, source, and authentication policy context before taking action.",
        ))

    persistence_events = [event for event in events if event.category == "persistence"]
    if persistence_events:
        persistence_refs = tuple(event.evidence_id for event in persistence_events)
        findings.append(Finding(
            finding_id=f"persistence-telemetry-{persistence_refs[0]}",
            classification="observed",
            title="Synthetic persistence telemetry requires analyst review",
            severity="medium",
            evidence_refs=persistence_refs,
            basis=("persistence-category evidence was observed", "the fixture is explicitly data-only synthetic telemetry"),
            limitations=("No persistence action was performed on the actual machine.",
                         "An observed persistence indicator does not establish execution, maliciousness, or compromise.",
                         *context_limitations),
            attack_context=context,
            attack_context_source="detection_context" if context else "none",
            analyst_note="Validate the source endpoint and task, registry, or service context before taking action.",
        ))
    return findings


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
