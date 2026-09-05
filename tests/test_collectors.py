"""
Unit tests for collector interfaces, registry, and failure semantics.
"""

from traceir.collectors.base import (
    CollectionContext,
    CollectorCategory,
    CollectorRegistry,
    EnterpriseAdapterStub,
)
from traceir.collectors.synthetic import DeterministicSyntheticCollector
from traceir.models.alert import Alert
from traceir.models.artifact import CollectorStatus


def make_context() -> CollectionContext:
    alert = Alert(
        alert_id="ALT-TEST",
        title="Test Alert",
        severity="medium",
        timestamp_utc="2026-09-05T12:00:00Z",
        host_id="HOST-01",
        summary="Testing context",
    )
    return CollectionContext(
        incident_id="INC-TEST",
        host_id="HOST-01",
        alert=alert,
    )


def test_synthetic_collector_success():
    records = [{"pid": 1234, "image": "cmd.exe"}]
    col = DeterministicSyntheticCollector(
        category=CollectorCategory.PROCESS_TREE,
        fixture_records=records,
    )
    context = make_context()
    artifact = col.collect(context)

    assert artifact.status == CollectorStatus.SUCCESS
    assert len(artifact.records) == 1
    assert artifact.records[0]["pid"] == 1234
    assert artifact.provenance.category == "process_tree"
    assert artifact.provenance.record_count == 1
    assert artifact.verify_payload_integrity() is True


def test_collector_safe_failure_on_force_fail():
    """
    Quality constraint: collector failures are represented as status/error metadata
    and must not silently become successful evidence.
    """
    col = DeterministicSyntheticCollector(
        category=CollectorCategory.NETWORK_CONNECTIONS,
        fixture_records=[{"connection": "1.2.3.4"}],
        force_fail=True,
        failure_reason="Simulated collector interface timeout",
    )
    context = make_context()
    artifact = col.collect(context)

    # Must NOT be success
    assert artifact.status == CollectorStatus.ERROR
    assert artifact.records == []
    assert "Simulated collector interface timeout" in (artifact.error_message or "")
    assert artifact.provenance.record_count == 0


def test_collector_safe_failure_on_context_simulation():
    col = DeterministicSyntheticCollector(
        category=CollectorCategory.EVENT_LOGS,
        fixture_records=[{"event": "log"}],
    )
    ctx = CollectionContext(
        incident_id="INC-TEST",
        host_id="HOST-01",
        alert=make_context().alert,
        options={"event_logs": {"simulate_error": True, "error_message": "Event log service stopped"}},
    )
    artifact = col.collect(ctx)

    assert artifact.status == CollectorStatus.ERROR
    assert "Event log service stopped" in (artifact.error_message or "")
    assert artifact.records == []


def test_collector_registry():
    registry = CollectorRegistry()
    c1 = DeterministicSyntheticCollector(CollectorCategory.PROCESS_TREE, collector_name="c1")
    c2 = DeterministicSyntheticCollector(CollectorCategory.PROCESS_TREE, collector_name="c2")
    c3 = DeterministicSyntheticCollector(CollectorCategory.FILE_HASHES, collector_name="c3")

    registry.register(c1)
    registry.register(c2)
    registry.register(c3)

    assert len(registry.get_collectors(CollectorCategory.PROCESS_TREE)) == 2
    assert len(registry.get_collectors(CollectorCategory.FILE_HASHES)) == 1
    assert len(registry.all_collectors()) == 3


def test_enterprise_adapter_stub_safe_status():
    stub = EnterpriseAdapterStub(
        category=CollectorCategory.PERSISTENCE,
        adapter_name="velociraptor_adapter",
    )
    context = make_context()
    artifact = stub.collect(context)

    assert artifact.status == CollectorStatus.ERROR
    assert "explicitly configured" in (artifact.error_message or "")
