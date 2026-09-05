"""Build a deterministic timeline from the canonical NormalizedEvent path."""

from __future__ import annotations

from typing import Any

from traceir.models.alert import Alert
from traceir.models.artifact import Artifact
from traceir.models.normalized import NormalizedEvent
from traceir.models.timeline import Timeline, TimelineEvent
from traceir.serialization import current_utc_timestamp


class TimelineBuilder:
    """Convert alert and successful collector records into timeline events."""

    def __init__(self, incident_id: str) -> None:
        self.incident_id = incident_id
        self._events: list[NormalizedEvent] = []

    def add_alert(self, alert: Alert) -> "TimelineBuilder":
        self._events.append(
            NormalizedEvent(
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
        )
        return self

    def add_artifacts(self, artifacts: list[Artifact]) -> "TimelineBuilder":
        for artifact in artifacts:
            if artifact.status.value != "success":
                continue
            provenance = artifact.provenance
            for index, record in enumerate(artifact.records):
                self._events.append(
                    NormalizedEvent.from_record(
                        record,
                        category=provenance.category,
                        source=provenance.collector_name,
                        host=provenance.host_id,
                        collected_at_utc=provenance.collected_at_utc,
                        raw_reference=f"artifacts/{provenance.category}.json#records/{index}",
                    )
                )
        return self

    @staticmethod
    def _summary(event: NormalizedEvent) -> str:
        record = event.details
        category = event.category
        if category == "alert":
            return f"Alert triggered: {record.get('title', event.action)}"
        if category == "process_tree":
            image = record.get("image") or record.get("Image") or record.get("process_name", "unknown_process")
            return f"Process observed: {image}"
        if category == "network_connections":
            remote = record.get("remote_addr") or record.get("DestinationIp", "unknown")
            port = record.get("remote_port") or record.get("DestinationPort", "unknown")
            return f"Network connection observed to {remote}:{port}"
        if category == "event_logs":
            provider = record.get("provider") or record.get("Channel", "event log")
            event_id = record.get("record_id") or record.get("EventID", "unknown")
            return f"Event log record observed: {provider}/{event_id}"
        if category == "file_hashes":
            return f"File hash evidence observed: {record.get('path') or record.get('TargetFilename', 'unknown file')}"
        if category == "persistence":
            return f"Persistence evidence observed: {record.get('mechanism') or record.get('type', 'unknown mechanism')}"
        if category == "user_sessions":
            return f"User/session evidence observed: {record.get('username') or record.get('TargetUserName', 'unknown user')}"
        return f"Evidence observed in {category}"

    def build(self, generated_at_utc: str | None = None) -> Timeline:
        timeline_events = [
            TimelineEvent(
                event_id=event.evidence_id,
                timestamp_utc=event.event_time_utc,
                category=event.category,
                event_type=event.action,
                summary=self._summary(event),
                severity=str(event.details.get("severity", "info" if event.category != "alert" else "medium")),
                source_collector=event.source,
                details={
                    **event.details,
                    "host": event.host,
                    "source_event_id": event.source_event_id,
                    "provenance": event.provenance,
                    "collected_at_utc": event.collected_at_utc,
                },
                raw_record_ref=event.raw_reference,
                event_time_status=event.event_time_status,
                evidence_origin=event.evidence_origin,
            )
            for event in self._events
        ]
        return Timeline.from_events(self.incident_id, timeline_events, generated_at_utc or current_utc_timestamp())
