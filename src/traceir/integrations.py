"""Phase 3 provider adapter contracts.

These adapters deliberately depend on an injected transport. TraceIR never
creates a network client, stores credentials, or executes provider queries.
"""
from __future__ import annotations

import dataclasses
from typing import Any, Protocol

from traceir.collectors.base import CollectorCategory, CollectionContext
from traceir.collectors.redact import PrivacyRedactor
from traceir.models.artifact import Artifact, ArtifactProvenance, CollectorStatus


class ReadOnlyTransport(Protocol):
    def query(self, provider: str, request: "AdapterRequest") -> "AdapterResponse": ...


@dataclasses.dataclass(frozen=True)
class AdapterRequest:
    provider: str
    query: str
    parameters: dict[str, Any] = dataclasses.field(default_factory=dict)
    limit: int = 1000


@dataclasses.dataclass(frozen=True)
class AdapterResponse:
    records: list[dict[str, Any]]
    source: str
    provider_request_id: str | None = None


class ProviderAdapter:
    """Common contract for Wazuh, Elastic, Sentinel, and Velociraptor bridges."""
    provider = "unknown"

    def __init__(self, transport: ReadOnlyTransport, category: CollectorCategory,
                 query: str, redactor: PrivacyRedactor | None = None, limit: int = 1000) -> None:
        self.transport, self._category, self.query = transport, category, query
        self.redactor, self.limit = redactor or PrivacyRedactor(), min(max(limit, 1), 10000)

    @property
    def category(self) -> CollectorCategory: return self._category
    @property
    def name(self) -> str: return f"{self.provider}_readonly_adapter"

    def collect(self, context: CollectionContext) -> Artifact:
        try:
            request = AdapterRequest(self.provider, self.query,
                                     {"incident_id": context.incident_id, "host_id": context.host_id}, self.limit)
            response = self.transport.query(self.provider, request)
            if len(response.records) > self.limit:
                raise ValueError("provider returned more records than requested limit")
            records = [self.redactor.redact(r) for r in response.records]
            return Artifact(
                provenance=ArtifactProvenance.create(context.incident_id, context.host_id, self.name,
                                                     self.category.value, records),
                status=CollectorStatus.SUCCESS, records=records,
                metadata={"provider": self.provider, "source": response.source,
                          "provider_request_id": response.provider_request_id, "read_only": True},
            )
        except Exception as exc:
            return Artifact(
                provenance=ArtifactProvenance.create(context.incident_id, context.host_id, self.name,
                                                     self.category.value, []),
                status=CollectorStatus.ERROR, records=[],
                error_message=f"Read-only {self.provider} adapter failed: {exc}",
                metadata={"provider": self.provider, "read_only": True},
            )


class WazuhAdapter(ProviderAdapter): provider = "wazuh"
class ElasticAdapter(ProviderAdapter): provider = "elastic"
class SentinelAdapter(ProviderAdapter): provider = "sentinel"
class VelociraptorAdapter(ProviderAdapter): provider = "velociraptor"
