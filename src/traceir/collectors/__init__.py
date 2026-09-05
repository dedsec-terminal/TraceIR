"""
TraceIR Collector Interfaces, Registry, and Implementations.
"""

from traceir.collectors.base import (
    BaseCollector,
    CollectionContext,
    CollectorCategory,
    CollectorRegistry,
    EnterpriseAdapterStub,
)
from traceir.collectors.redact import PrivacyRedactor
from traceir.collectors.synthetic import DeterministicSyntheticCollector
from traceir.collectors.adapters import AuditdTextCollector, OsqueryJsonlCollector, SysmonXmlCollector

__all__ = [
    "BaseCollector",
    "CollectionContext",
    "CollectorCategory",
    "CollectorRegistry",
    "EnterpriseAdapterStub",
    "PrivacyRedactor",
    "DeterministicSyntheticCollector",
    "SysmonXmlCollector",
    "OsqueryJsonlCollector",
    "AuditdTextCollector",
]
