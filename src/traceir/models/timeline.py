"""
Timeline event and ordered timeline collection models.
"""

from __future__ import annotations

import dataclasses
from typing import Any
from traceir.serialization import normalize_utc_timestamp


@dataclasses.dataclass
class TimelineEvent:
    """Normalized, chronologically sortable security incident event."""
    event_id: str
    timestamp_utc: str
    category: str
    event_type: str
    summary: str
    severity: str
    source_collector: str
    details: dict[str, Any] = dataclasses.field(default_factory=dict)
    raw_record_ref: str | None = None

    def __post_init__(self) -> None:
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
        utc_ts = normalize_utc_timestamp(generated_at_utc)
        # Strict deterministic chronological sort: timestamp, category, event_id
        sorted_events = sorted(
            events,
            key=lambda e: (e.timestamp_utc, e.category, e.event_id),
        )
        start = sorted_events[0].timestamp_utc if sorted_events else None
        end = sorted_events[-1].timestamp_utc if sorted_events else None
        return cls(
            incident_id=incident_id,
            generated_at_utc=utc_ts,
            total_events=len(sorted_events),
            start_time_utc=start,
            end_time_utc=end,
            events=sorted_events,
        )
