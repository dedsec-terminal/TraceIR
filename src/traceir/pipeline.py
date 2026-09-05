"""
TraceIR Incident Response Pipeline.
Orchestrates: Alert Intake -> Telemetry Collection -> Timeline Reconstruction -> Bundle Generation.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from traceir.collectors.base import CollectionContext, CollectorCategory, CollectorRegistry
from traceir.collectors.redact import PrivacyRedactor
from traceir.collectors.synthetic import DeterministicSyntheticCollector
from traceir.generator.bundle import BundleGenerator
from traceir.models.alert import Alert
from traceir.models.artifact import Artifact, CollectorStatus
from traceir.models.incident import CollectorExecutionStatus, IncidentRecord
from traceir.models.manifest import IncidentManifest
from traceir.models.timeline import Timeline
from traceir.timeline.builder import TimelineBuilder
from traceir.routing import CollectionPlan, DetectionRouter
from traceir.findings import build_findings
from traceir.normalization import EventNormalizer


class TraceIRPipeline:
    """
    Main defensive pipeline for TraceIR.
    Adheres strictly to deterministic execution, safe failures, privacy redaction,
    and cryptographic integrity.
    """

    def __init__(
        self,
        registry: CollectorRegistry | None = None,
        redactor: PrivacyRedactor | None = None,
        router: DetectionRouter | None = None,
        allow_generic_fallback: bool = False,
        case_mode: str = "operational",
    ) -> None:
        self.registry = registry or CollectorRegistry()
        self.redactor = redactor or PrivacyRedactor()
        self.router = router or DetectionRouter()
        self.allow_generic_fallback = allow_generic_fallback
        self.case_mode = case_mode

    @classmethod
    def create_synthetic_pipeline(
        cls,
        fixtures_data: dict[str, list[dict[str, Any]]] | None = None,
        redactor: PrivacyRedactor | None = None,
        failure_categories: set[str] | None = None,
        unavailable_categories: set[str] | None = None,
        partial_categories: set[str] | None = None,
    ) -> TraceIRPipeline:
        """
        Factory helper to initialize a pipeline wired with deterministic synthetic collectors
        covering the standard endpoint evidence categories.
        """
        reg = CollectorRegistry()
        red = redactor or PrivacyRedactor()
        fixtures = fixtures_data or {}
        fails = failure_categories or set()
        unavailable = unavailable_categories or set()
        partial = partial_categories or set()

        for cat in CollectorCategory:
            cat_name = cat.value
            cat_records = fixtures.get(cat_name, [])
            should_fail = cat_name in fails
            collector = DeterministicSyntheticCollector(
                category=cat,
                fixture_records=cat_records,
                redactor=red,
                force_fail=should_fail,
                failure_reason=(
                    f"Simulated collector outage for {cat_name}" if should_fail
                    else f"Simulated telemetry unavailable for {cat_name}" if cat_name in unavailable
                    else f"Partial synthetic telemetry for {cat_name}" if cat_name in partial
                    else ""
                ),
                unavailable=cat_name in unavailable,
                partial=cat_name in partial,
            )
            reg.register(collector)

        return cls(registry=reg, redactor=red, allow_generic_fallback=True, case_mode="synthetic")

    def run(
        self,
        alert: Alert | dict[str, Any] | Path | str,
        output_dir: Path | str,
        incident_id: str | None = None,
        collection_options: dict[str, Any] | None = None,
        profile_id: str | None = None,
        allow_generic_fallback: bool | None = None,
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

        # Alert metadata is evidence too: apply the same privacy boundary before
        # it reaches the case contract or any collector context.
        parsed_alert.host_id = self.redactor.redact_host(parsed_alert.host_id)
        parsed_alert.details = self.redactor.redact(parsed_alert.details)

        inc_id = incident_id or f"INC-{parsed_alert.alert_id}"
        host_id = parsed_alert.host_id
        plan = self.router.resolve(
            parsed_alert,
            profile_id=profile_id,
            allow_generic_fallback=self.allow_generic_fallback if allow_generic_fallback is None else allow_generic_fallback,
        )
        if plan.detection_rule_id:
            # Replace caller-supplied rule details with the repository-approved
            # metadata used for routing, preventing report/context drift.
            parsed_alert.detection_metadata = self.router.registry.require(plan.detection_rule_id).to_metadata()

        context = CollectionContext(
            incident_id=inc_id,
            host_id=host_id,
            alert=parsed_alert,
            options=collection_options or {},
        )

        # 2. Collector Execution
        collected_artifacts: list[Artifact] = []
        health_statuses: list[CollectorExecutionStatus] = []

        planned_categories = [CollectorCategory(name) for name in plan.requested_collectors]
        for category in planned_categories:
            registered = self.registry.get_collectors(category)
            col = registered[0] if registered else None
            if col is None:
                from traceir.models.artifact import ArtifactProvenance
                prov = ArtifactProvenance.create(
                    incident_id=inc_id, host_id=host_id, collector_name=f"unavailable:{category.value}",
                    category=category.value, records=[],
                )
                artifact = Artifact(provenance=prov, status=CollectorStatus.ERROR, records=[],
                                    error_message="No collector registered for requested category")
                collected_artifacts.append(artifact)
                health_statuses.append(CollectorExecutionStatus(
                    category=category.value, collector=prov.collector_name, status=artifact.status.value,
                    record_count=0, error_message=artifact.error_message,
                ))
                continue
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

        # 3. Canonical normalization, then shared timeline/correlation inputs.
        normalized_events = EventNormalizer(inc_id).normalize(parsed_alert, collected_artifacts)
        generated_at_utc = (collection_options or {}).get("generated_at_utc") or (collection_options or {}).get("collection_time_utc")
        timeline = TimelineBuilder(incident_id=inc_id).add_normalized_events(normalized_events.events).build(
            generated_at_utc=generated_at_utc,
        )

        # 4. Incident Contract Formulation
        artifact_files = [
            f"artifacts/{art.provenance.category}.json"
            for art in collected_artifacts
        ]
        completeness_data = self.router.profiles[plan.profile_id].assess([
            {"category": h.category, "status": h.status, "error_message": h.error_message}
            for h in health_statuses
        ])
        findings = build_findings(
            normalized_events.events,
            detection_attack_context=plan.detection_attack_context,
        )
        case_status = "partial" if completeness_data["status"] != "COMPLETE" else "investigating"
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
            profile_id=plan.profile_id,
            collection_plan={
                "requested_collectors": list(plan.requested_collectors),
                "required_collectors": list(plan.required_collectors),
                "optional_collectors": list(plan.optional_collectors),
                "before_seconds": plan.before_seconds,
                "after_seconds": plan.after_seconds,
                "expected_categories": list(plan.expected_categories),
                "attack_context": list(plan.attack_context),
                "detection_rule_id": plan.detection_rule_id,
                "detection_attack_context": list(plan.detection_attack_context),
            },
            completeness=completeness_data,
            findings=findings,
            created_at_utc=generated_at_utc,
            case_mode=self.case_mode,
        )

        # 5. Bundle Generation
        generator = BundleGenerator(output_dir=output_dir)
        manifest = generator.generate(
            incident=incident_record,
            timeline=timeline,
            artifacts=collected_artifacts,
        )

        return incident_record, timeline, manifest, collected_artifacts
