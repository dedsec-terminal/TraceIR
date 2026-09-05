"""The single canonical artifact-to-event normalization stage."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Sequence
from typing import Any

from traceir.models.alert import Alert
from traceir.models.artifact import Artifact
from traceir.models.normalized import NormalizedEvent


@dataclasses.dataclass(frozen=True)
class NormalizedEvidenceSet:
    """Immutable event collection shared by timeline, correlation, and findings."""

    incident_id: str
    events: tuple[NormalizedEvent, ...]


class EventNormalizer:
    """Normalize alert and successful artifact records exactly once per run."""

    def __init__(self, incident_id: str) -> None:
        self.incident_id = incident_id

    def normalize_alert(self, alert: Alert) -> NormalizedEvent:
        return NormalizedEvent.from_alert(alert)

    def normalize_artifacts(self, artifacts: Iterable[Artifact]) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for artifact in artifacts:
            if artifact.status.value != "success":
                continue
            provenance = artifact.provenance
            for index, record in enumerate(artifact.records):
                events.append(
                    NormalizedEvent.from_record(
                        record,
                        category=provenance.category,
                        source=provenance.collector_name,
                        host=provenance.host_id,
                        collected_at_utc=provenance.collected_at_utc,
                        raw_reference=f"artifacts/{provenance.category}.json#records/{index}",
                    )
                )
        return events

    def normalize(self, alert: Alert, artifacts: Iterable[Artifact]) -> NormalizedEvidenceSet:
        candidates = [self.normalize_alert(alert), *self.normalize_artifacts(artifacts)]
        # Duplicate handling belongs here so every downstream consumer receives
        # the same event identity and the same timestamp interpretation.
        unique: dict[tuple[str | None, str, str, str], NormalizedEvent] = {}
        for event in candidates:
            unique.setdefault(event.dedupe_key, event)
        return NormalizedEvidenceSet(self.incident_id, tuple(unique.values()))


def ensure_normalized_events(
    events: Sequence[NormalizedEvent] | Sequence[Artifact],
) -> list[NormalizedEvent]:
    """Compatibility bridge for callers that still provide raw artifacts.

    The primary pipeline passes ``NormalizedEvent`` objects directly. Legacy
    callers are normalized by the same canonical component rather than by a
    downstream consumer.
    """
    if not events:
        return []
    if all(isinstance(item, NormalizedEvent) for item in events):
        return list(events)  # type: ignore[arg-type]
    if all(isinstance(item, Artifact) for item in events):
        artifacts = list(events)  # type: ignore[arg-type]
        incident_id = artifacts[0].provenance.incident_id
        return list(EventNormalizer(incident_id).normalize_artifacts(artifacts))
    raise TypeError("event collection must contain only NormalizedEvent or Artifact values")
