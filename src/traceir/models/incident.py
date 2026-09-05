"""
Structured incident contract model representing the triage and evidence envelope.
"""

from __future__ import annotations

import dataclasses
from typing import Any
from traceir.models.alert import Alert
from traceir.serialization import normalize_utc_timestamp


@dataclasses.dataclass(frozen=True)
class CollectorExecutionStatus:
    """Status summary of an individual collector execution."""
    category: str
    collector: str
    status: str
    record_count: int
    error_message: str | None = None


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
    ) -> IncidentRecord:
        utc_ts = normalize_utc_timestamp(created_at_utc)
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
        )
