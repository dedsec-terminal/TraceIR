"""
Unit tests for chronological timeline builder and multi-source event interleaving.
"""

from traceir.models.alert import Alert
from traceir.models.artifact import Artifact, ArtifactProvenance, CollectorStatus
from traceir.timeline.builder import TimelineBuilder


def test_timeline_chronological_ordering():
    tb = TimelineBuilder(incident_id="INC-TIME-01")

    alert = Alert(
        alert_id="ALT-1",
        title="Initial Trigger Alert",
        severity="high",
        timestamp_utc="2026-09-05T12:00:00Z",
        host_id="HOST-1",
        summary="Trigger alert",
    )
    tb.add_alert(alert)

    # Artifact with events spanning before and after the alert
    records_proc = [
        {
            "event_id": "proc-late",
            "timestamp_utc": "2026-09-05T12:05:00Z",
            "image": "whoami.exe",
            "command_line": "whoami /priv",
        },
        {
            "event_id": "proc-early",
            "timestamp_utc": "2026-09-05T11:50:00Z",
            "image": "explorer.exe",
        },
    ]
    prov_proc = ArtifactProvenance.create(
        incident_id="INC-TIME-01",
        host_id="HOST-1",
        collector_name="proc_col",
        category="process_tree",
        records=records_proc,
    )
    art_proc = Artifact(provenance=prov_proc, status=CollectorStatus.SUCCESS, records=records_proc)

    # Network artifact with ISO offset (+03:00 -> 12:01 UTC)
    records_net = [
        {
            "event_id": "net-mid",
            "timestamp_utc": "2026-09-05T15:01:00+03:00",
            "remote_addr": "198.51.100.10",
            "remote_port": 443,
        }
    ]
    prov_net = ArtifactProvenance.create(
        incident_id="INC-TIME-01",
        host_id="HOST-1",
        collector_name="net_col",
        category="network_connections",
        records=records_net,
    )
    art_net = Artifact(provenance=prov_net, status=CollectorStatus.SUCCESS, records=records_net)

    tb.add_artifacts([art_proc, art_net])
    timeline = tb.build()

    assert timeline.total_events == 4
    # Expected order:
    # 1. 11:50:00Z (proc-early)
    # 2. 12:00:00Z (alert)
    # 3. 12:01:00Z (net-mid, converted from 15:01+03:00)
    # 4. 12:05:00Z (proc-late)
    event_ids = [e.event_id for e in timeline.events]
    assert event_ids == ["proc-early", "evt_alert_ALT-1", "net-mid", "proc-late"]
    assert timeline.start_time_utc == "2026-09-05T11:50:00Z"
    assert timeline.end_time_utc == "2026-09-05T12:05:00Z"


def test_timeline_ignores_failed_artifacts():
    tb = TimelineBuilder(incident_id="INC-TIME-02")
    records = [{"event_id": "failed-evt", "timestamp_utc": "2026-09-05T12:00:00Z"}]
    prov = ArtifactProvenance.create(
        incident_id="INC-TIME-02",
        host_id="HOST-1",
        collector_name="failed_col",
        category="event_logs",
        records=records,
    )
    # Failed collector artifact
    art = Artifact(
        provenance=prov,
        status=CollectorStatus.ERROR,
        records=records,
        error_message="Log channel unavailable",
    )
    tb.add_artifacts([art])
    timeline = tb.build()
    assert timeline.total_events == 0
