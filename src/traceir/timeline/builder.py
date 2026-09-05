"""
Timeline builder for TraceIR.
Aggregates artifacts across all 6 forensic collector categories, extracts events,
normalizes all timestamps to UTC, and constructs a strictly chronological timeline.
"""

from __future__ import annotations

import uuid
from typing import Any
from traceir.models.alert import Alert
from traceir.models.artifact import Artifact
from traceir.models.timeline import Timeline, TimelineEvent
from traceir.serialization import normalize_utc_timestamp


class TimelineBuilder:
    """
    Constructs a unified, normalized incident timeline from collected forensic artifacts
    and initial alert telemetry.
    """

    def __init__(self, incident_id: str) -> None:
        self.incident_id = incident_id
        self._events: list[TimelineEvent] = []

    def add_alert(self, alert: Alert) -> TimelineBuilder:
        """Add the initial triggering security alert to the timeline."""
        sev = alert.severity if alert.severity in {"low", "medium", "high", "critical"} else "medium"
        self._events.append(
            TimelineEvent(
                event_id=f"evt_alert_{alert.alert_id}",
                timestamp_utc=alert.timestamp_utc,
                category="alert",
                event_type="alert_triggered",
                summary=f"Alert Triggered: {alert.title}",
                severity=sev,
                source_collector="alert_intake",
                details={
                    "alert_id": alert.alert_id,
                    "host_id": alert.host_id,
                    "summary": alert.summary,
                    "detection": alert.detection_metadata.__dict__ if alert.detection_metadata else None,
                },
            )
        )
        return self

    def add_artifacts(self, artifacts: list[Artifact]) -> TimelineBuilder:
        """Extract and normalize events from artifacts across all collector categories."""
        for art in artifacts:
            # If collector failed, optionally record an incident note event, but no false evidence
            if art.status != "success":
                continue

            cat = art.provenance.category
            collector_name = art.provenance.collector_name

            for idx, rec in enumerate(art.records):
                event = self._extract_event(cat, collector_name, idx, rec)
                if event:
                    self._events.append(event)
        return self

    def _extract_event(
        self,
        category: str,
        collector_name: str,
        index: int,
        record: dict[str, Any],
    ) -> TimelineEvent | None:
        """Category-specific event normalizer."""
        raw_ts = (
            record.get("timestamp_utc")
            or record.get("timestamp")
            or record.get("TimeCreated")
            or record.get("created_time")
            or record.get("collected_at_utc")
        )
        if not raw_ts:
            return None

        ts_utc = normalize_utc_timestamp(raw_ts)
        event_id = str(record.get("event_id") or f"evt_{category}_{index:03d}")

        if category == "process_tree":
            img = record.get("image") or record.get("Image") or record.get("process_name", "unknown_process")
            cmd = record.get("command_line") or record.get("CommandLine", "")
            summary = f"Process spawned: {img}"
            if cmd:
                summary += f" ({cmd[:80]}...)" if len(cmd) > 80 else f" ({cmd})"
            return TimelineEvent(
                event_id=event_id,
                timestamp_utc=ts_utc,
                category=category,
                event_type="process_spawned",
                summary=summary,
                severity=record.get("severity", "low"),
                source_collector=collector_name,
                details=record,
                raw_record_ref=f"{category}[{index}]",
            )

        elif category == "network_connections":
            remote = record.get("remote_addr") or record.get("DestinationIp", "0.0.0.0")
            rport = record.get("remote_port") or record.get("DestinationPort", "0")
            proto = record.get("protocol", "TCP")
            summary = f"Network connection {proto} -> {remote}:{rport}"
            return TimelineEvent(
                event_id=event_id,
                timestamp_utc=ts_utc,
                category=category,
                event_type="network_connection",
                summary=summary,
                severity=record.get("severity", "info"),
                source_collector=collector_name,
                details=record,
                raw_record_ref=f"{category}[{index}]",
            )

        elif category == "event_logs":
            provider = record.get("provider") or record.get("Channel", "Security")
            log_id = record.get("record_id") or record.get("EventID", "0")
            msg = record.get("message") or record.get("Message", "Log event recorded")
            summary = f"[{provider}:{log_id}] {msg}"
            return TimelineEvent(
                event_id=event_id,
                timestamp_utc=ts_utc,
                category=category,
                event_type="security_event",
                summary=summary,
                severity=record.get("severity", "low"),
                source_collector=collector_name,
                details=record,
                raw_record_ref=f"{category}[{index}]",
            )

        elif category == "file_hashes":
            path = record.get("path") or record.get("TargetFilename", "unknown_file")
            sha256 = record.get("sha256") or record.get("Hashes", {}).get("SHA256", "")
            summary = f"File evaluated: {path}"
            if sha256:
                summary += f" [SHA256: {sha256[:12]}...]"
            return TimelineEvent(
                event_id=event_id,
                timestamp_utc=ts_utc,
                category=category,
                event_type="file_evaluated",
                summary=summary,
                severity=record.get("severity", "info"),
                source_collector=collector_name,
                details=record,
                raw_record_ref=f"{category}[{index}]",
            )

        elif category == "persistence":
            mech = record.get("mechanism") or record.get("type", "persistence_mechanism")
            name = record.get("name") or record.get("TaskName", "unnamed")
            summary = f"Persistence observed: {mech} ({name})"
            return TimelineEvent(
                event_id=event_id,
                timestamp_utc=ts_utc,
                category=category,
                event_type="persistence_mechanism",
                summary=summary,
                severity=record.get("severity", "medium"),
                source_collector=collector_name,
                details=record,
                raw_record_ref=f"{category}[{index}]",
            )

        elif category == "user_sessions":
            user = record.get("username") or record.get("TargetUserName", "SYSTEM")
            logon_type = record.get("logon_type", "interactive")
            summary = f"User session active: {user} ({logon_type})"
            return TimelineEvent(
                event_id=event_id,
                timestamp_utc=ts_utc,
                category=category,
                event_type="user_session",
                summary=summary,
                severity=record.get("severity", "info"),
                source_collector=collector_name,
                details=record,
                raw_record_ref=f"{category}[{index}]",
            )

        # Fallback generic event
        return TimelineEvent(
            event_id=event_id,
            timestamp_utc=ts_utc,
            category=category,
            event_type="generic_evidence",
            summary=f"Evidence observed in {category}",
            severity="info",
            source_collector=collector_name,
            details=record,
            raw_record_ref=f"{category}[{index}]",
        )

    def build(self, generated_at_utc: str | None = None) -> Timeline:
        """Construct the sorted, complete Timeline instance."""
        return Timeline.from_events(
            incident_id=self.incident_id,
            events=self._events,
            generated_at_utc=generated_at_utc,
        )
