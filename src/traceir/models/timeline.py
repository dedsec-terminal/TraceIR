"""
Timeline event and ordered timeline collection models.
"""

from __future__ import annotations

import dataclasses
from typing import Any
from traceir.serialization import current_utc_timestamp, normalize_utc_timestamp


@dataclasses.dataclass
class TimelineEvent:
    """Normalized, chronologically sortable security incident event."""
    event_id: str
    timestamp_utc: str | None
    category: str
    event_type: str
    summary: str
    severity: str
    source_collector: str
    details: dict[str, Any] = dataclasses.field(default_factory=dict)
    raw_record_ref: str | None = None
    event_time_status: str = "observed"
    evidence_origin: str = "observed"

    def __post_init__(self) -> None:
        if self.timestamp_utc is not None:
            self.timestamp_utc = normalize_utc_timestamp(self.timestamp_utc)
        self.severity = self.severity.lower()


@dataclasses.dataclass
class Timeline:
    """Structured chronological incident timeline."""
    incident_id: str
    generated_at_utc: str
    total_events: int
    start_time_utc: str | None
    end_time_utc: str | None
    events: list[TimelineEvent] = dataclasses.field(default_factory=list)

    @classmethod
    def from_events(
        cls,
        incident_id: str,
        events: list[TimelineEvent],
        generated_at_utc: str | None = None,
    ) -> Timeline:
        utc_ts = normalize_utc_timestamp(generated_at_utc) if generated_at_utc is not None else current_utc_timestamp()
        # Timed evidence is chronological; untimed evidence is retained at the end.
        sorted_events = sorted(
            events,
            key=lambda e: (e.timestamp_utc is None, e.timestamp_utc or "", e.category, e.event_id),
        )
        timed = [event.timestamp_utc for event in sorted_events if event.timestamp_utc is not None]
        start = timed[0] if timed else None
        end = timed[-1] if timed else None
        return cls(
            incident_id=incident_id,
            generated_at_utc=utc_ts,
            total_events=len(sorted_events),
            start_time_utc=start,
            end_time_utc=end,
            events=sorted_events,
        )
