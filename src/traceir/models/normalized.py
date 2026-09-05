"""Common normalized event envelope."""
from __future__ import annotations
import dataclasses
from typing import Any
from traceir.serialization import normalize_utc_timestamp

@dataclasses.dataclass(frozen=True)
class NormalizedEvent:
    timestamp_utc: str
    host: str
    source: str
    category: str
    action: str
    evidence_id: str
    provenance: str
    source_event_id: str | int | None = None
    actor: str | None = None
    raw_reference: str | None = None
    details: dict[str, Any] = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "timestamp_utc", normalize_utc_timestamp(self.timestamp_utc))

    @property
    def dedupe_key(self) -> tuple[str, str, str, str]:
        return (self.timestamp_utc, self.source, self.category, self.evidence_id)
