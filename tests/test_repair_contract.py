"""Focused coverage for the cross-platform repair contract."""

from __future__ import annotations

import json
import dataclasses
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from traceir.case_contract import validate_case
from traceir.collectors.base import CollectionContext, CollectorCategory
from traceir.collectors.synthetic import DeterministicSyntheticCollector
from traceir.correlation import correlate
from traceir.detections import DetectionDefinition, DetectionRegistry
from traceir.findings import build_findings
from traceir.models.alert import Alert
from traceir.models.artifact import Artifact, ArtifactProvenance, CollectorStatus
from traceir.models.normalized import NormalizedEvent
from traceir.models.timeline import Timeline
from traceir.normalization import EventNormalizer
from traceir.routing import DetectionRouter
from traceir.schema_validation import validate_instance
from traceir.timeline.builder import TimelineBuilder
from traceir.pipeline import TraceIRPipeline


ROOT = Path(__file__).parents[1]
KNOWN_RULE = "sigma-proc-creation-ps-benign-diag-001"


def make_alert(rule_id: str | None = None) -> Alert:
    data = {
        "alert_id": "REPAIR-01",
        "title": "Synthetic repair test",
        "severity": "medium",
        "timestamp_utc": "2026-09-05T12:00:00Z",
        "host_id": "SYNTH_HOST_01",
        "summary": "Synthetic test alert",
    }
    if rule_id:
        data["detection_metadata"] = {"rule_id": rule_id}
    return Alert.from_dict(data)


def test_detection_registry_resolves_approved_rule_and_attack_context() -> None:
    registry = DetectionRegistry.from_repository()
    assert KNOWN_RULE in registry
    plan = DetectionRouter(registry=registry).resolve(make_alert(KNOWN_RULE))
    assert plan.profile_id == "powershell-investigation"
    assert plan.detection_rule_id == KNOWN_RULE
    assert plan.detection_attack_context == ("T1059.001", "T1027")


def test_detection_registry_rejects_unknown_rule() -> None:
    with pytest.raises(ValueError, match="unknown detection rule_id"):
        DetectionRouter().resolve(make_alert("traceir-unknown-rule"))


def test_detection_registry_rejects_duplicate_rule_ids() -> None:
    definition = DetectionDefinition("duplicate-rule", "Duplicate", "generic-endpoint-investigation")
    with pytest.raises(ValueError, match="duplicate detection rule_id"):
        DetectionRegistry([definition, definition])


def test_detection_registry_rejects_unknown_profile_and_collector_keys(tmp_path: Path) -> None:
    bad_profile = tmp_path / "bad-profile.yml"
    bad_profile.write_text("id: bad-profile\ntitle: Bad\ninvestigation_profile: missing-profile\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unknown profile"):
        DetectionRegistry.from_directory(tmp_path)

    bad_profile.write_text("id: bad-collector\ntitle: Bad\ninvestigation_profile: generic-endpoint-investigation\ncollectors: [process_tree]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported keys"):
        DetectionRegistry.from_directory(tmp_path)


def test_detection_registry_uses_safe_yaml_and_explicit_fallback() -> None:
    with pytest.raises(ValueError, match="detection directory not found"):
        DetectionRegistry.from_directory(ROOT / "fixtures" / "not-a-detection-directory")
    plan = DetectionRouter().resolve(make_alert(), allow_generic_fallback=True)
    assert plan.profile_id == "generic-endpoint-investigation"
    with pytest.raises(ValueError, match="no investigation profile"):
        DetectionRouter().resolve(make_alert())


def test_detection_registry_rejects_unsafe_yaml(tmp_path: Path) -> None:
    unsafe = tmp_path / "unsafe.yml"
    unsafe.write_text("id: unsafe-rule\ntitle: Unsafe\ninvestigation_profile: generic-endpoint-investigation\nvalue: !!python/object/apply:os.system ['echo unsafe']\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unable to load detection definition"):
        DetectionRegistry.from_directory(tmp_path)


def test_explicit_profile_override_takes_precedence() -> None:
    plan = DetectionRouter().resolve(make_alert("traceir-unknown-rule"), profile_id="network-investigation")
    assert plan.profile_id == "network-investigation"
    assert plan.detection_rule_id is None


def test_one_normalized_collection_is_shared_by_downstream_stages() -> None:
    record_process = {"event_id": "proc-shared", "pid": 9, "timestamp_utc": "2026-09-05T12:00:01Z", "image": "lab.exe"}
    record_network = {"event_id": "net-shared", "pid": 9, "timestamp_utc": "2026-09-05T12:00:02Z", "remote_addr": "198.51.100.9"}
    alert = make_alert()
    artifacts = [
        DeterministicSyntheticCollector(CollectorCategory.PROCESS_TREE, [record_process]).collect(
            CollectionContext("INC-SHARED", "SYNTH_HOST_01", alert)
        ),
        DeterministicSyntheticCollector(CollectorCategory.NETWORK_CONNECTIONS, [record_network]).collect(
            CollectionContext("INC-SHARED", "SYNTH_HOST_01", alert)
        ),
    ]
    normalized = EventNormalizer("INC-SHARED").normalize(alert, artifacts)
    timeline = TimelineBuilder("INC-SHARED").add_normalized_events(normalized.events).build(
        generated_at_utc="2026-09-05T12:00:03Z"
    )
    correlations = correlate(normalized.events)
    findings = build_findings(normalized.events, correlations=correlations)
    assert len(correlations) == 1
    assert findings[0].evidence_refs == correlations[0].evidence_refs
    assert set(findings[0].evidence_refs) == {event.event_id for event in timeline.events if event.category != "alert"}


def test_normalized_event_schema_accepts_canonical_serialization() -> None:
    event = NormalizedEvent.from_record(
        {"event_id": "schema-event", "timestamp_utc": "2026-09-05T12:00:00Z"},
        category="event_logs",
        source="fixture",
        host="SYNTH_HOST_01",
        collected_at_utc="2026-09-05T12:00:01Z",
    )
    assert validate_instance("normalized-event", dataclasses.asdict(event)) == []


def test_normalizer_deduplicates_and_preserves_untimed_semantics() -> None:
    alert = make_alert()
    records = [{"event_id": "duplicate", "pid": 1, "image": "lab.exe"}, {"event_id": "duplicate", "pid": 1, "image": "lab.exe"}]
    provenance = ArtifactProvenance.create("INC-TIME", alert.host_id, "fixture", "process_tree", records, "2026-09-05T12:00:01Z")
    artifact = Artifact(provenance, CollectorStatus.SUCCESS, records)
    normalized = EventNormalizer("INC-TIME").normalize(alert, [artifact])
    assert [event.evidence_id for event in normalized.events].count("duplicate") == 1
    untimed = next(event for event in normalized.events if event.evidence_id == "duplicate")
    assert untimed.event_time_utc is None and untimed.event_time_status == "unavailable"
    assert correlate(normalized.events) == []
    timeline = TimelineBuilder("INC-TIME").add_normalized_events(normalized.events).build(
        generated_at_utc="2026-09-05T12:00:02Z"
    )
    assert next(event for event in timeline.events if event.event_id == "duplicate").timestamp_utc is None


def test_detection_attack_context_is_not_promoted_to_finding_support(tmp_path: Path) -> None:
    fixture = json.loads((ROOT / "fixtures" / "unified_incident.json").read_text(encoding="utf-8"))
    case_dir = tmp_path / "case"
    pipeline = TraceIRPipeline.create_synthetic_pipeline(fixture["collectors"])
    incident, _, _, _ = pipeline.run(
        fixture["alert"], case_dir, incident_id="INC-ATTACK-CONTEXT",
        collection_options={"collection_time_utc": "2026-09-05T12:05:00Z", "generated_at_utc": "2026-09-05T12:05:00Z"},
    )
    assert incident.findings
    for finding in incident.findings:
        assert finding.attack_techniques == ()
        assert all(item["support"] == "context_only" for item in finding.attack_context)
        assert any("does not independently establish" in limitation for limitation in finding.limitations)


@pytest.mark.parametrize(
    ("schema_name", "instance"),
    [
        ("incident", {}),
        ("timeline", {"incident_id": "I", "generated_at_utc": "x", "total_events": "bad", "events": []}),
        ("finding", {"classification": "derived"}),
        ("completeness", {"coverage": "bad", "status": "PARTIAL"}),
        ("manifest", {"files": {}, "bundle_digest": "bad"}),
        ("verification", {"verified": "yes", "errors": []}),
        ("artifact", {"provenance": {}, "status": "success", "records": "bad"}),
        ("custody", {"case_id": "I"}),
    ],
)
def test_schema_validation_rejects_malformed_documents(schema_name: str, instance: dict) -> None:
    assert validate_instance(schema_name, instance)


def test_case_validation_runs_schema_then_semantic_checks(tmp_path: Path) -> None:
    case_dir = tmp_path / "case"
    shutil.copytree(ROOT / "examples" / "sample-incident", case_dir)
    incident = json.loads((case_dir / "incident.json").read_text(encoding="utf-8"))
    incident.pop("incident_id")
    (case_dir / "incident.json").write_text(json.dumps(incident), encoding="utf-8")
    valid, errors = validate_case(case_dir)
    assert not valid
    assert any(error.startswith("STRUCTURE [incident.json]") for error in errors)


def test_committed_sample_regeneration_has_no_drift() -> None:
    result = subprocess.run(
        [sys.executable, "scripts/regenerate_sample.py", "--check"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_explorer_uses_staged_relative_path_and_text_rendering() -> None:
    app = (ROOT / "docs" / "case-explorer" / "app.js").read_text(encoding="utf-8")
    assert 'const base = "../examples/sample-incident/"' in app
    assert "textContent" in app
    assert "innerHTML" not in app
    assert "https://" not in app
