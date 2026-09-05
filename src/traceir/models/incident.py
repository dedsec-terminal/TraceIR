"""
Structured incident contract model representing the triage and evidence envelope.
"""

from __future__ import annotations

import dataclasses
from typing import Any
from traceir.models.alert import Alert
from traceir.serialization import current_utc_timestamp, normalize_utc_timestamp


@dataclasses.dataclass(frozen=True)
class CollectorExecutionStatus:
    """Status summary of an individual collector execution."""
    category: str
    collector: str
    status: str
    record_count: int
    error_message: str | None = None
    requested: bool = True


@dataclasses.dataclass
class IncidentRecord:
    """Canonical incident contract representation for TraceIR."""
    schema_version: str
    incident_id: str
    host_id: str
    created_at_utc: str
    alert: Alert
    status: str
    collector_health: list[CollectorExecutionStatus] = dataclasses.field(default_factory=list)
    timeline_summary: dict[str, Any] = dataclasses.field(default_factory=dict)
    evidence_files: list[str] = dataclasses.field(default_factory=list)
    profile_id: str | None = None
    collection_plan: dict[str, Any] = dataclasses.field(default_factory=dict)
    completeness: dict[str, Any] = dataclasses.field(default_factory=dict)
    findings: list[Any] = dataclasses.field(default_factory=list)
    case_mode: str = "operational"

    @classmethod
    def create(
        cls,
        incident_id: str,
        host_id: str,
        alert: Alert,
        collector_health: list[CollectorExecutionStatus],
        timeline_summary: dict[str, Any],
        evidence_files: list[str],
        created_at_utc: str | None = None,
        status: str = "triaged",
        schema_version: str = "traceir.incident.v1",
        profile_id: str | None = None,
        collection_plan: dict[str, Any] | None = None,
        completeness: dict[str, Any] | None = None,
        findings: list[Any] | None = None,
        case_mode: str = "operational",
    ) -> IncidentRecord:
        utc_ts = normalize_utc_timestamp(created_at_utc) if created_at_utc is not None else current_utc_timestamp()
        return cls(
            schema_version=schema_version,
            incident_id=incident_id,
            host_id=host_id,
            created_at_utc=utc_ts,
            alert=alert,
            status=status,
            collector_health=collector_health,
            timeline_summary=timeline_summary,
            evidence_files=sorted(evidence_files),
            profile_id=profile_id,
            collection_plan=collection_plan or {},
            completeness=completeness or {},
            findings=findings or [],
            case_mode=case_mode,
        )
