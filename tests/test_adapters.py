from pathlib import Path

from traceir.collectors.adapters import AuditdTextCollector, OsqueryJsonlCollector, SysmonXmlCollector
from traceir.collectors.base import CollectionContext, CollectorCategory
from traceir.collectors.redact import PrivacyRedactor
from traceir.models.alert import Alert


ROOT = Path(__file__).parents[1]


def context() -> CollectionContext:
    alert = Alert.from_dict({"alert_id": "A-1", "title": "fixture", "severity": "low",
                             "timestamp_utc": "2026-09-05T12:00:00Z", "host_id": "LAB-HOST"})
    return CollectionContext("INC-A-1", "LAB-HOST", alert)


def test_sysmon_xml_maps_events_and_redacts() -> None:
    artifact = SysmonXmlCollector(ROOT / "fixtures/sysmon_sample.xml", redactor=PrivacyRedactor()).collect(context())
    assert artifact.status.value == "success"
    assert len(artifact.records) == 2
    assert artifact.records[0]["timestamp_utc"] == "2026-09-05T12:00:00Z"
    assert artifact.records[1]["remote_addr"] == "198.51.100.5"
    assert artifact.provenance.collector_name == "sysmon_xml_export"


def test_osquery_and_auditd_are_file_only_parsers() -> None:
    osq = OsqueryJsonlCollector(ROOT / "fixtures/osquery_sample.jsonl", CollectorCategory.PROCESS_TREE).collect(context())
    aud = AuditdTextCollector(ROOT / "fixtures/auditd_sample.log", CollectorCategory.USER_SESSIONS).collect(context())
    assert osq.status.value == "success" and osq.records[0]["timestamp_utc"] == "2026-09-05T10:00:02Z"
    assert aud.status.value == "success" and aud.records[0]["acct"] == "lab-user"


def test_malformed_source_fails_closed(tmp_path: Path) -> None:
    source = tmp_path / "broken.xml"
    source.write_text("<Events>", encoding="utf-8")
    artifact = SysmonXmlCollector(source).collect(context())
    assert artifact.status.value == "error"
    assert artifact.records == []
    assert artifact.error_message
