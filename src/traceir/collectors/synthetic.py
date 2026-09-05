"""
Deterministic synthetic telemetry collector.
Reads fixture data for the required categories, applies privacy-safe redaction,
and adheres strictly to safe-failure semantics.
"""

from __future__ import annotations

from typing import Any
from traceir.collectors.base import BaseCollector, CollectorCategory, CollectionContext
from traceir.collectors.redact import PrivacyRedactor
from traceir.models.artifact import Artifact, ArtifactProvenance, CollectorStatus


class DeterministicSyntheticCollector(BaseCollector):
    """
    Synthetic collector that produces deterministic evidence artifacts
    from provided synthetic fixture datasets.
    """

    def __init__(
        self,
        category: CollectorCategory,
        fixture_records: list[dict[str, Any]] | None = None,
        redactor: PrivacyRedactor | None = None,
        collector_name: str = "synthetic_local_collector",
        force_fail: bool = False,
        failure_reason: str = "Synthetic collector injected fault",
        unavailable: bool = False,
        partial: bool = False,
    ) -> None:
        self._category = category
        self._fixture_records = fixture_records or []
        self._redactor = redactor or PrivacyRedactor()
        self._collector_name = collector_name
        self._force_fail = force_fail
        self._failure_reason = failure_reason
        self._unavailable = unavailable
        self._partial = partial

    @property
    def category(self) -> CollectorCategory:
        return self._category

    @property
    def name(self) -> str:
        return self._collector_name

    def collect(self, context: CollectionContext) -> Artifact:
        """
        Perform synthetic evidence retrieval.
        Fails safely: any configuration indicating failure or unexpected exception
        is captured as CollectorStatus.ERROR with error metadata and empty/partial records.
        """
        if self._force_fail:
            provenance = ArtifactProvenance.create(
                incident_id=context.incident_id,
                host_id=context.host_id,
                collector_name=self.name,
                category=self.category.value,
                records=[],
            )
            return Artifact(
                provenance=provenance,
                status=CollectorStatus.ERROR,
                records=[],
                error_message=self._failure_reason,
            )

        if self._unavailable:
            provenance = ArtifactProvenance.create(
                incident_id=context.incident_id,
                host_id=context.host_id,
                collector_name=self.name,
                category=self.category.value,
                records=[],
                collected_at_utc=context.options.get("collection_time_utc"),
            )
            return Artifact(
                provenance=provenance,
                status=CollectorStatus.UNAVAILABLE,
                records=[],
                error_message=self._failure_reason or "Synthetic telemetry source unavailable",
            )

        try:
            # Check context options for category-specific failure injection
            cat_options = context.options.get(self.category.value, {})
            if cat_options.get("simulate_error", False):
                err_msg = cat_options.get("error_message", "Collector telemetry source unreachable")
                prov = ArtifactProvenance.create(
                    incident_id=context.incident_id,
                    host_id=context.host_id,
                    collector_name=self.name,
                    category=self.category.value,
                    records=[],
                )
                return Artifact(
                    provenance=prov,
                    status=CollectorStatus.ERROR,
                    records=[],
                    error_message=err_msg,
                )

            # Redact records
            sanitized_records: list[dict[str, Any]] = []
            for raw_record in self._fixture_records:
                cleaned = self._redactor.redact(raw_record)
                if isinstance(cleaned, dict):
                    sanitized_records.append(cleaned)
                else:
                    sanitized_records.append({"value": cleaned})

            provenance = ArtifactProvenance.create(
                incident_id=context.incident_id,
                host_id=context.host_id,
                collector_name=self.name,
                category=self.category.value,
                records=sanitized_records,
                collected_at_utc=context.options.get("collection_time_utc"),
            )

            return Artifact(
                provenance=provenance,
                status=CollectorStatus.PARTIAL if self._partial else CollectorStatus.SUCCESS,
                records=sanitized_records,
                error_message=(self._failure_reason if self._partial else None),
            )
        except Exception as exc:
            # Safe failure fallback
            prov = ArtifactProvenance.create(
                incident_id=context.incident_id,
                host_id=context.host_id,
                collector_name=self.name,
                category=self.category.value,
                records=[],
            )
            return Artifact(
                provenance=prov,
                status=CollectorStatus.ERROR,
                records=[],
                error_message=f"Collector internal exception: {str(exc)}",
            )
