import json
from pathlib import Path

from traceir.generator.bundle import BundleGenerator
from traceir.models.artifact import Artifact, ArtifactProvenance, CollectorStatus
from traceir.timeline.builder import TimelineBuilder
from traceir.models.alert import Alert
from traceir.pipeline import TraceIRPipeline
from traceir.case_contract import validate_case


def test_profile_routing_limits_collection_scope(tmp_path: Path) -> None:
    fixture = json.loads(Path("fixtures/unified_incident.json").read_text(encoding="utf-8"))
    pipeline = TraceIRPipeline.create_synthetic_pipeline(fixture["collectors"])
    incident, _, _, artifacts = pipeline.run(fixture["alert"], tmp_path / "case", profile_id="suspicious-process-investigation")
    assert incident.profile_id == "suspicious-process-investigation"
    assert {artifact.provenance.category for artifact in artifacts} == {"process_tree", "event_logs", "network_connections"}
    assert set(incident.completeness["category_status"]) == {"process_tree", "event_logs", "network_connections"}
    assert validate_case(tmp_path / "case")[0] is True


def test_untimed_evidence_is_retained_without_fabricated_event_time() -> None:
    alert = Alert.from_dict({"alert_id": "A-TIME", "title": "fixture", "severity": "low",
                             "timestamp_utc": "2026-09-05T12:00:00Z", "host_id": "LAB", "summary": "fixture"})
    record = {"event_id": "untimed-1", "image": "benign.exe"}
    provenance = ArtifactProvenance.create("INC-TIME", "LAB", "fixture", "process_tree", [record],
                                           collected_at_utc="2026-09-05T12:00:01Z")
    timeline = TimelineBuilder("INC-TIME").add_alert(alert).add_artifacts([
        Artifact(provenance, CollectorStatus.SUCCESS, [record])
    ]).build(generated_at_utc="2026-09-05T12:00:02Z")
    event = next(item for item in timeline.events if item.event_id == "untimed-1")
    assert event.timestamp_utc is None
    assert event.event_time_status == "unavailable"
    assert timeline.start_time_utc == "2026-09-05T12:00:00Z"


def test_manifest_rejects_path_traversal(tmp_path: Path) -> None:
    manifest = {
        "manifest_version": "traceir.manifest.v1",
        "incident_id": "INC-TRAVERSAL",
        "generated_at_utc": "2026-09-05T12:00:00Z",
        "pipeline_version": "0.1.0",
        "files": {"../outside.txt": {"relative_path": "../outside.txt", "sha256": "0" * 64, "size_bytes": 1}},
        "bundle_digest": "0" * 64,
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    ok, errors = BundleGenerator.verify_bundle_manifest(tmp_path)
    assert not ok
    assert any("Unsafe manifest path" in error for error in errors)
