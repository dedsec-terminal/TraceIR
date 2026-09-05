"""Canonical internal event envelope used by timeline and correlation stages."""
from __future__ import annotations

import dataclasses
from typing import Any

from traceir.serialization import (
    canonical_json_bytes,
    compute_sha256,
    current_utc_timestamp,
    normalize_event_timestamp,
    normalize_utc_timestamp,
)

EVENT_TIME_STATUSES = {"observed", "normalized", "assumed_timezone", "unavailable", "invalid"}
EVIDENCE_ORIGINS = {"observed", "derived", "enriched", "inferred"}


@dataclasses.dataclass(frozen=True)
class NormalizedEvent:
    """A lossless, provenance-carrying event independent of provider format."""

    event_time_utc: str | None
    event_time_status: str
    collected_at_utc: str
    host: str
    source: str
    source_event_id: str | int | None
    category: str
    action: str
    actor: str | None
    evidence_id: str
    evidence_origin: str
    provenance: str
    raw_reference: str | None
    details: dict[str, Any] = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.event_time_status not in EVENT_TIME_STATUSES:
            raise ValueError(f"unsupported event_time_status: {self.event_time_status}")
        if self.evidence_origin not in EVIDENCE_ORIGINS:
            raise ValueError(f"unsupported evidence_origin: {self.evidence_origin}")
        object.__setattr__(self, "collected_at_utc", normalize_utc_timestamp(self.collected_at_utc or current_utc_timestamp()))

    @classmethod
    def from_record(
        cls,
        record: dict[str, Any],
        *,
        category: str,
        source: str,
        host: str,
        collected_at_utc: str | None = None,
        raw_reference: str | None = None,
    ) -> "NormalizedEvent":
        """Convert one provider record without dropping untimed evidence."""
        raw_time = next(
            (
                record.get(key)
                for key in ("event_time_utc", "timestamp_utc", "timestamp", "TimeCreated", "created_time")
                if record.get(key) not in (None, "")
            ),
            None,
        )
        event_time, time_status = normalize_event_timestamp(raw_time)
        source_event_id = record.get("source_event_id", record.get("event_id", record.get("EventID")))
        evidence_id = str(record.get("evidence_id") or source_event_id or "")
        if not evidence_id:
            evidence_id = "ev-" + compute_sha256(canonical_json_bytes(record))[:20]
        default_actions = {
            "process_tree": "process_spawned",
            "network_connections": "network_connection",
            "event_logs": "security_event",
            "file_hashes": "file_evaluated",
            "persistence": "persistence_observed",
            "user_sessions": "user_session",
        }
        action = str(record.get("action") or record.get("event_type") or default_actions.get(category, category))
        actor = record.get("actor") or record.get("username") or record.get("TargetUserName")
        return cls(
            event_time_utc=event_time,
            event_time_status=time_status,
            collected_at_utc=collected_at_utc or str(record.get("collected_at_utc") or current_utc_timestamp()),
            host=host,
            source=source,
            source_event_id=source_event_id,
            category=category,
            action=action,
            actor=str(actor) if actor is not None else None,
            evidence_id=evidence_id,
            evidence_origin="observed",
            provenance=source,
            raw_reference=raw_reference,
            details=dict(record),
        )

    @classmethod
    def from_alert(cls, alert: Any) -> "NormalizedEvent":
        """Normalize an alert into the same event envelope as telemetry."""
        return cls(
            event_time_utc=alert.timestamp_utc,
            event_time_status="observed",
            collected_at_utc=alert.timestamp_utc,
            host=alert.host_id,
            source="alert_intake",
            source_event_id=alert.alert_id,
            category="alert",
            action="alert_triggered",
            actor=None,
            evidence_id=f"evt_alert_{alert.alert_id}",
            evidence_origin="observed",
            provenance="alert_intake",
            raw_reference=None,
            details={
                "alert_id": alert.alert_id,
                "host_id": alert.host_id,
                "title": alert.title,
                "summary": alert.summary,
                "severity": alert.severity,
                "detection": alert.detection_metadata,
            },
        )

    @property
    def timestamp_utc(self) -> str | None:
        """Compatibility alias for older consumers."""
        return self.event_time_utc

    @property
    def dedupe_key(self) -> tuple[str | None, str, str, str]:
        return (self.event_time_utc, self.source, self.category, self.evidence_id)
