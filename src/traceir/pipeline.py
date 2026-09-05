"""
TraceIR Incident Response Pipeline.
Orchestrates: Alert Intake -> Telemetry Collection -> Timeline Reconstruction -> Bundle Generation.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from traceir.collectors.base import BaseCollector, CollectionContext, CollectorCategory, CollectorRegistry
from traceir.collectors.redact import PrivacyRedactor
from traceir.collectors.synthetic import DeterministicSyntheticCollector
from traceir.generator.bundle import BundleGenerator
from traceir.models.alert import Alert
from traceir.models.artifact import Artifact, CollectorStatus
from traceir.models.incident import CollectorExecutionStatus, IncidentRecord
from traceir.models.manifest import IncidentManifest
from traceir.models.timeline import Timeline
from traceir.timeline.builder import TimelineBuilder


class TraceIRPipeline:
    """
    Main defensive pipeline for TraceIR Phase 1.
    Adheres strictly to deterministic execution, safe failures, privacy redaction,
    and cryptographic integrity.
    """

    def __init__(
        self,
        registry: CollectorRegistry | None = None,
        redactor: PrivacyRedactor | None = None,
    ) -> None:
        self.registry = registry or CollectorRegistry()
        self.redactor = redactor or PrivacyRedactor()

    @classmethod
    def create_synthetic_pipeline(
        cls,
        fixtures_data: dict[str, list[dict[str, Any]]] | None = None,
        redactor: PrivacyRedactor | None = None,
        failure_categories: set[str] | None = None,
    ) -> TraceIRPipeline:
        """
        Factory helper to initialize a pipeline wired with deterministic synthetic collectors
        covering all required Phase 1 categories.
        """
        reg = CollectorRegistry()
        red = redactor or PrivacyRedactor()
        fixtures = fixtures_data or {}
        fails = failure_categories or set()

        for cat in CollectorCategory:
            cat_name = cat.value
            cat_records = fixtures.get(cat_name, [])
            should_fail = cat_name in fails
            collector = DeterministicSyntheticCollector(
                category=cat,
                fixture_records=cat_records,
                redactor=red,
                force_fail=should_fail,
                failure_reason=f"Simulated collector outage for {cat_name}" if should_fail else "",
            )
            reg.register(collector)

        return cls(registry=reg, redactor=red)

    def run(
        self,
        alert: Alert | dict[str, Any] | Path | str,
        output_dir: Path | str,
        incident_id: str | None = None,
        collection_options: dict[str, Any] | None = None,
    ) -> tuple[IncidentRecord, Timeline, IncidentManifest, list[Artifact]]:
        """
        Execute full incident intake, collection, timeline building, and bundle generation.
        """
        # 1. Alert Intake
        if isinstance(alert, (str, Path)):
            alert_path = Path(alert)
            alert_data = json.loads(alert_path.read_text(encoding="utf-8"))
            parsed_alert = Alert.from_dict(alert_data)
        elif isinstance(alert, dict):
            parsed_alert = Alert.from_dict(alert)
        elif isinstance(alert, Alert):
            parsed_alert = alert
        else:
            raise TypeError(f"Invalid alert input type: {type(alert)}")

        inc_id = incident_id or f"INC-{parsed_alert.alert_id}"
        host_id = parsed_alert.host_id

        context = CollectionContext(
            incident_id=inc_id,
            host_id=host_id,
            alert=parsed_alert,
            options=collection_options or {},
        )

        # 2. Collector Execution
        collected_artifacts: list[Artifact] = []
        health_statuses: list[CollectorExecutionStatus] = []

        all_collectors = self.registry.all_collectors()
        for col in all_collectors:
            try:
                artifact = col.collect(context)
            except Exception as exc:
                # Guarantee safe failure: never allow unhandled error to masquerade as success
                from traceir.models.artifact import ArtifactProvenance
                prov = ArtifactProvenance.create(
                    incident_id=inc_id,
                    host_id=host_id,
                    collector_name=col.name,
                    category=col.category.value,
                    records=[],
                )
                artifact = Artifact(
                    provenance=prov,
                    status=CollectorStatus.ERROR,
                    records=[],
                    error_message=f"Unhandled collector crash: {str(exc)}",
                )

            collected_artifacts.append(artifact)
            health_statuses.append(
                CollectorExecutionStatus(
                    category=artifact.provenance.category,
                    collector=artifact.provenance.collector_name,
                    status=artifact.status.value,
                    record_count=len(artifact.records),
                    error_message=artifact.error_message,
                )
            )

        # 3. Timeline Reconstruction
        tb = TimelineBuilder(incident_id=inc_id)
        tb.add_alert(parsed_alert)
        tb.add_artifacts(collected_artifacts)
        timeline = tb.build()

        # 4. Incident Contract Formulation
        artifact_files = [
            f"artifacts/{art.provenance.category}.json"
            for art in collected_artifacts
        ]
        case_status = "partial" if any(a.status != CollectorStatus.SUCCESS for a in collected_artifacts) else "investigating"
        incident_record = IncidentRecord.create(
            incident_id=inc_id,
            host_id=host_id,
            alert=parsed_alert,
            collector_health=health_statuses,
            timeline_summary={
                "total_events": timeline.total_events,
                "start_time_utc": timeline.start_time_utc,
                "end_time_utc": timeline.end_time_utc,
            },
            evidence_files=artifact_files,
            status=case_status,
        )

        # 5. Bundle Generation
        generator = BundleGenerator(output_dir=output_dir)
        manifest = generator.generate(
            incident=incident_record,
            timeline=timeline,
            artifacts=collected_artifacts,
        )

        return incident_record, timeline, manifest, collected_artifacts
