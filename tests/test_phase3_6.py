from pathlib import Path

from traceir.collectors.base import CollectionContext, CollectorCategory
from traceir.collectors.synthetic import DeterministicSyntheticCollector
from traceir.correlation import correlate
from traceir.integrations import AdapterRequest, AdapterResponse, ElasticAdapter
from traceir.models.alert import Alert
from traceir.storage import EvidenceIndex


def ctx() -> CollectionContext:
    alert = Alert.from_dict({"alert_id": "A-36", "title": "test", "severity": "low",
                             "timestamp_utc": "2026-09-05T00:00:00Z", "host_id": "LAB"})
    return CollectionContext("INC-36", "LAB", alert)


class FakeTransport:
    def query(self, provider: str, request: AdapterRequest) -> AdapterResponse:
        assert provider == "elastic" and request.limit == 10
        return AdapterResponse([{"event_id": "e1", "timestamp_utc": "2026-09-05T00:00:01Z"}], "fixture")


def test_provider_adapter_is_read_only_and_bounded() -> None:
    artifact = ElasticAdapter(FakeTransport(), CollectorCategory.EVENT_LOGS, "lab-query", limit=10).collect(ctx())
    assert artifact.status.value == "success"
    assert artifact.metadata["read_only"] is True


def test_provider_failure_is_explicit() -> None:
    class Broken:
        def query(self, provider, request): raise RuntimeError("offline")
    artifact = ElasticAdapter(Broken(), CollectorCategory.EVENT_LOGS, "q").collect(ctx())
    assert artifact.status.value == "error" and "offline" in artifact.error_message


def test_sqlite_index_and_process_network_correlation(tmp_path: Path) -> None:
    proc = DeterministicSyntheticCollector(CollectorCategory.PROCESS_TREE, [{"event_id": "p1", "pid": 7,
        "timestamp_utc": "2026-09-05T00:00:01Z", "image": "lab.exe"}]).collect(ctx())
    net = DeterministicSyntheticCollector(CollectorCategory.NETWORK_CONNECTIONS, [{"event_id": "n1", "pid": 7,
        "timestamp_utc": "2026-09-05T00:00:02Z", "remote_addr": "198.51.100.5"}]).collect(ctx())
    assert len(correlate([proc, net])) == 1
    with EvidenceIndex(tmp_path / "evidence.db") as index:
        index.add_artifact(proc); index.add_artifact(net)
        rows = list(index.search("INC-36", "process_tree"))
    assert len(rows) == 1 and rows[0]["record_count"] == 1
