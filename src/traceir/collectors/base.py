"""
Abstract interfaces and registry for TraceIR collectors.
Provides a pluggable foundation for future Sysmon, Velociraptor, Wazuh, Elastic,
and Sentinel enterprise endpoint/SIEM adapters.
"""

from __future__ import annotations

import abc
import dataclasses
import enum
from typing import Any, Callable, Type
from traceir.models.alert import Alert
from traceir.models.artifact import Artifact, ArtifactProvenance, CollectorStatus


class CollectorCategory(str, enum.Enum):
    """Standard incident response evidence categories."""
    PROCESS_TREE = "process_tree"
    NETWORK_CONNECTIONS = "network_connections"
    EVENT_LOGS = "event_logs"
    FILE_HASHES = "file_hashes"
    PERSISTENCE = "persistence"
    USER_SESSIONS = "user_sessions"


@dataclasses.dataclass(frozen=True)
class CollectionContext:
    """Execution context passed to collectors during an incident run."""
    incident_id: str
    host_id: str
    alert: Alert
    options: dict[str, Any] = dataclasses.field(default_factory=dict)


class BaseCollector(abc.ABC):
    """Abstract base class that all forensic and telemetry collectors implement."""

    @property
    @abc.abstractmethod
    def category(self) -> CollectorCategory:
        """The forensic category this collector satisfies."""
        pass

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Unique human-readable identifier for this collector."""
        pass

    @abc.abstractmethod
    def collect(self, context: CollectionContext) -> Artifact:
        """
        Execute evidence collection within the given context.
        Must fail safely by returning an Artifact with CollectorStatus.ERROR
        rather than raising unhandled exceptions or masquerading as success.
        """
        pass


class CollectorRegistry:
    """Pluggable registry of active evidence collectors."""

    def __init__(self) -> None:
        self._collectors: dict[CollectorCategory, list[BaseCollector]] = {
            cat: [] for cat in CollectorCategory
        }

    def register(self, collector: BaseCollector) -> None:
        """Register a collector instance under its category."""
        self._collectors[collector.category].append(collector)

    def get_collectors(self, category: CollectorCategory) -> list[BaseCollector]:
        """Return all registered collectors for a specific category."""
        return list(self._collectors.get(category, []))

    def all_collectors(self) -> list[BaseCollector]:
        """Return flat list of all registered collectors."""
        out: list[BaseCollector] = []
        for cat in CollectorCategory:
            out.extend(self._collectors[cat])
        return out


# --- Enterprise Adapter Specification Stubs (Pluggable Roadmap) ---

class EnterpriseAdapterStub(BaseCollector):
    """
    Base specification for upcoming external telemetry adapters
    (Sysmon, Velociraptor, Wazuh, Elastic, Sentinel).
    The core enforces a strict non-execution policy, so these adapters
    remain explicit interface definitions for separately reviewed integrations.
    """
    def __init__(self, category: CollectorCategory, adapter_name: str, config: dict[str, Any] | None = None) -> None:
        self._category = category
        self._name = adapter_name
        self._config = config or {}

    @property
    def category(self) -> CollectorCategory:
        return self._category

    @property
    def name(self) -> str:
        return self._name

    def collect(self, context: CollectionContext) -> Artifact:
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
            error_message=f"Adapter '{self.name}' requires an explicitly configured provider or endpoint integration.",
            records=[],
        )
