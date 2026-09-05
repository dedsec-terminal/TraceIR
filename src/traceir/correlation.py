"""Deterministic, evidence-backed relationships between normalized events."""
from __future__ import annotations

import dataclasses
import datetime
from typing import Any

from traceir.models.artifact import Artifact
from traceir.models.normalized import NormalizedEvent


@dataclasses.dataclass(frozen=True)
class Correlation:
    correlation_id: str
    relationship: str
    classification: str
    severity: str
    summary: str
    evidence_refs: tuple[str, ...]
    basis: tuple[str, ...]
    limitations: tuple[str, ...]
    time_delta_seconds: float | None = None
    host: str | None = None

    @property
    def rule(self) -> str:
        return self.relationship

    @property
    def confidence(self) -> str:
        return "derived"


def _event_time(value: str | None) -> datetime.datetime | None:
    if not value:
        return None
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def correlate(artifacts: list[Artifact], window_seconds: int = 300) -> list[Correlation]:
    """Join process and network evidence using host, identity, PID, and time."""
    events: list[tuple[str, NormalizedEvent]] = []
    for artifact in artifacts:
        if artifact.status.value != "success":
            continue
        for index, record in enumerate(artifact.records):
            events.append((artifact.provenance.category, NormalizedEvent.from_record(
                record,
                category=artifact.provenance.category,
                source=artifact.provenance.collector_name,
                host=artifact.provenance.host_id,
                collected_at_utc=artifact.provenance.collected_at_utc,
                raw_reference=f"artifacts/{artifact.provenance.category}.json#records/{index}",
            )))

    processes = [event for category, event in events if category == "process_tree" and event.details.get("pid") is not None]
    networks = [event for category, event in events if category == "network_connections" and event.details.get("pid") is not None]
    relationships: list[Correlation] = []
    for process in processes:
        for network in networks:
            if process.host != network.host or str(process.details.get("pid")) != str(network.details.get("pid")):
                continue
            process_user = process.actor or process.details.get("user")
            network_user = network.actor or network.details.get("user")
            if process_user and network_user and str(process_user).casefold() != str(network_user).casefold():
                continue
            process_time, network_time = _event_time(process.event_time_utc), _event_time(network.event_time_utc)
            if process_time is None or network_time is None:
                continue
            delta = abs((network_time - process_time).total_seconds())
            if delta > window_seconds:
                continue
            remote = network.details.get("remote_addr") or network.details.get("DestinationIp", "unknown")
            relationships.append(Correlation(
                correlation_id=f"corr-{process.evidence_id}-{network.evidence_id}",
                relationship="process_network_activity",
                classification="derived",
                severity="informational",
                summary=f"Process {process.details.get('image', 'unknown')} (PID {process.details.get('pid')}) has network evidence to {remote}.",
                evidence_refs=(process.evidence_id, network.evidence_id),
                basis=("same host", "matching pid", "identity matched or unavailable", f"timestamps within {window_seconds}s"),
                limitations=("This relationship does not establish maliciousness, execution success, or compromise.",),
                time_delta_seconds=delta,
                host=process.host,
            ))
    return sorted(relationships, key=lambda item: item.correlation_id)
