"""
Unit tests for TraceIR data models and serialization.
"""

import datetime
import pytest
from traceir.models.alert import Alert, DetectionMetadata
from traceir.models.artifact import Artifact, ArtifactProvenance, CollectorStatus
from traceir.models.manifest import FileHashEntry, IncidentManifest
from traceir.models.timeline import Timeline, TimelineEvent
from traceir.serialization import (
    compute_sha256,
    normalize_utc_timestamp,
    to_canonical_json,
)


def test_utc_normalization_iso_formats():
    # ISO with Z
    assert normalize_utc_timestamp("2026-09-05T12:00:00Z") == "2026-09-05T12:00:00Z"
    # ISO with +02:00 offset (14:00 +02:00 -> 12:00 UTC)
    assert normalize_utc_timestamp("2026-09-05T14:00:00+02:00") == "2026-09-05T12:00:00Z"
    # ISO with -05:00 offset (07:00 -05:00 -> 12:00 UTC)
    assert normalize_utc_timestamp("2026-09-05T07:00:00-05:00") == "2026-09-05T12:00:00Z"
    # Space separated format
    assert normalize_utc_timestamp("2026-09-05 12:00:00") == "2026-09-05T12:00:00Z"


def test_utc_normalization_datetime_and_numeric():
    # Native datetime object
    dt = datetime.datetime(2026, 9, 5, 12, 0, 0, tzinfo=datetime.timezone.utc)
    assert normalize_utc_timestamp(dt) == "2026-09-05T12:00:00Z"

    # Unix epoch seconds (1600000000 = 2020-09-13T12:26:40Z)
    assert normalize_utc_timestamp(1600000000) == "2020-09-13T12:26:40Z"


def test_alert_and_sigma_metadata():
    sigma = DetectionMetadata(
        rule_id="sigma-test-01",
        rule_title="Test Rule",
        status="experimental",
        level="high",
        description="Detection rule test description",
        tags=["attack.execution", "attack.t1059.001"],
    )
    alert = Alert(
        alert_id="ALT-100",
        title="Test Alert",
        severity="HIGH",
        timestamp_utc="2026-09-05T14:30:00+02:00",
        host_id="HOST-01",
        summary="A test alert summary",
        detection_metadata=sigma,
    )
    # Severity lowercased
    assert alert.severity == "high"
    # Timestamp normalized to UTC
    assert alert.timestamp_utc == "2026-09-05T12:30:00Z"
    assert alert.detection_metadata.rule_id == "sigma-test-01"


def test_artifact_provenance_and_integrity():
    records = [{"pid": 100, "name": "cmd.exe"}, {"pid": 101, "name": "powershell.exe"}]
    prov = ArtifactProvenance.create(
        incident_id="INC-001",
        host_id="HOST-01",
        collector_name="test_col",
        category="process_tree",
        records=records,
        collected_at_utc="2026-09-05T12:00:00Z",
    )
    artifact = Artifact(
        provenance=prov,
        status=CollectorStatus.SUCCESS,
        records=records,
    )
    assert artifact.verify_payload_integrity() is True

    # Mutating records breaks payload integrity verification
    artifact.records.append({"pid": 999, "name": "tampered.exe"})
    assert artifact.verify_payload_integrity() is False


def test_manifest_creation_and_digest():
    files = {
        "incident.json": FileHashEntry("incident.json", "abc123sha", 100),
        "timeline.json": FileHashEntry("timeline.json", "def456sha", 200),
    }
    manifest = IncidentManifest.create(
        incident_id="INC-001",
        files=files,
        generated_at_utc="2026-09-05T12:00:00Z",
    )
    assert manifest.incident_id == "INC-001"
    assert manifest.generated_at_utc == "2026-09-05T12:00:00Z"
    assert len(manifest.bundle_digest) == 64
