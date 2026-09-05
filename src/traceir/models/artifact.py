"""
Evidence artifact and cryptographic provenance data models.
"""

from __future__ import annotations

import dataclasses
import enum
from typing import Any
from traceir.serialization import compute_sha256, current_utc_timestamp, normalize_utc_timestamp, to_canonical_json


class CollectorStatus(str, enum.Enum):
    SUCCESS = "success"
    PARTIAL = "partial"
    ERROR = "error"


@dataclasses.dataclass(frozen=True)
class ArtifactProvenance:
    """Cryptographic provenance record attached to each collected artifact."""
    schema_version: str
    incident_id: str
    host_id: str
    collector_name: str
    category: str
    collected_at_utc: str
    record_count: int
    payload_sha256: str

    @classmethod
    def create(
        cls,
        incident_id: str,
        host_id: str,
        collector_name: str,
        category: str,
        records: list[dict[str, Any]],
        collected_at_utc: str | None = None,
        schema_version: str = "traceir.evidence.v1",
    ) -> ArtifactProvenance:
        utc_ts = normalize_utc_timestamp(collected_at_utc) if collected_at_utc is not None else current_utc_timestamp()
        payload_hash = compute_sha256(to_canonical_json(records))
        return cls(
            schema_version=schema_version,
            incident_id=incident_id,
            host_id=host_id,
            collector_name=collector_name,
            category=category,
            collected_at_utc=utc_ts,
            record_count=len(records),
            payload_sha256=payload_hash,
        )


@dataclasses.dataclass
class Artifact:
    """Normalized evidence artifact emitted by any TraceIR collector."""
    provenance: ArtifactProvenance
    status: CollectorStatus
    records: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    error_message: str | None = None
    metadata: dict[str, Any] = dataclasses.field(default_factory=dict)

    def verify_payload_integrity(self) -> bool:
        """Verify that records match the payload SHA-256 in provenance."""
        expected = self.provenance.payload_sha256
        actual = compute_sha256(to_canonical_json(self.records))
        return expected == actual
