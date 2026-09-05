"""Read-only Phase 2 adapters for exported endpoint telemetry.

Adapters consume files only. They never execute endpoint commands or contact a
remote service; callers can register them beside the Phase 1 collectors.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from traceir.collectors.base import BaseCollector, CollectionContext, CollectorCategory
from traceir.collectors.redact import PrivacyRedactor
from traceir.models.artifact import Artifact, ArtifactProvenance, CollectorStatus
from traceir.serialization import normalize_utc_timestamp


class FileTelemetryCollector(BaseCollector):
    """Base for deterministic, read-only exported telemetry collectors."""

    def __init__(self, source: Path | str, redactor: PrivacyRedactor | None = None) -> None:
        self.source = Path(source)
        self.redactor = redactor or PrivacyRedactor()

    def _artifact(self, context: CollectionContext, records: list[dict[str, Any]],
                  status: CollectorStatus = CollectorStatus.SUCCESS,
                  error: str | None = None, metadata: dict[str, Any] | None = None) -> Artifact:
        clean = [self.redactor.redact(r) for r in records]
        return Artifact(
            provenance=ArtifactProvenance.create(
                incident_id=context.incident_id, host_id=context.host_id,
                collector_name=self.name, category=self.category.value, records=clean,
            ), status=status, records=clean, error_message=error, metadata=metadata or {},
        )

    def collect(self, context: CollectionContext) -> Artifact:
        try:
            records, metadata = self.parse()
            return self._artifact(context, records, metadata=metadata)
        except (OSError, ValueError, ET.ParseError) as exc:
            return self._artifact(context, [], CollectorStatus.ERROR,
                                  f"Unable to parse telemetry source: {exc}")

    def parse(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        raise NotImplementedError


class SysmonXmlCollector(FileTelemetryCollector):
    """Parse exported Sysmon XML events without invoking wevtutil or PowerShell."""
    _event_categories = {1: CollectorCategory.PROCESS_TREE, 3: CollectorCategory.NETWORK_CONNECTIONS,
                         11: CollectorCategory.FILE_HASHES, 13: CollectorCategory.PERSISTENCE}

    def __init__(self, source: Path | str, category: CollectorCategory | None = None,
                 redactor: PrivacyRedactor | None = None) -> None:
        super().__init__(source, redactor)
        self._selected = category

    @property
    def category(self) -> CollectorCategory:
        return self._selected or CollectorCategory.EVENT_LOGS

    @property
    def name(self) -> str:
        return "sysmon_xml_export"

    def parse(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        root = ET.parse(self.source).getroot()
        records: list[dict[str, Any]] = []
        skipped = 0
        for event in root.iter():
            if event.tag.rsplit("}", 1)[-1] != "Event":
                continue
            system = next((x for x in event if x.tag.rsplit("}", 1)[-1] == "System"), None)
            if system is None:
                skipped += 1
                continue
            eid_node = next((x for x in system if x.tag.rsplit("}", 1)[-1] == "EventID"), None)
            try:
                event_id = int(eid_node.text or "0") if eid_node is not None else 0
            except ValueError:
                skipped += 1
                continue
            category = self._event_categories.get(event_id, CollectorCategory.EVENT_LOGS)
            if self._selected and category != self._selected:
                continue
            data = {}
            for node in event.iter():
                if node.tag.rsplit("}", 1)[-1] == "Data" and node.attrib.get("Name"):
                    data[node.attrib["Name"]] = node.text or ""
            time_node = next((x for x in system.iter() if x.tag.rsplit("}", 1)[-1] == "TimeCreated"), None)
            timestamp = time_node.attrib.get("SystemTime") if time_node is not None else None
            if not timestamp:
                skipped += 1
                continue
            record: dict[str, Any] = {"event_id": f"sysmon-{event_id}-{len(records)+1}",
                                      "event_code": event_id, "timestamp_utc": normalize_utc_timestamp(timestamp),
                                      "provider": "Microsoft-Windows-Sysmon", "fields": data}
            if event_id == 1:
                record.update({"image": data.get("Image", ""), "command_line": data.get("CommandLine", ""),
                               "pid": data.get("ProcessId"), "ppid": data.get("ParentProcessId")})
            elif event_id == 3:
                record.update({"protocol": data.get("Protocol", ""), "local_addr": data.get("SourceIp", ""),
                               "local_port": data.get("SourcePort", ""), "remote_addr": data.get("DestinationIp", ""),
                               "remote_port": data.get("DestinationPort", "")})
            elif event_id == 11:
                record.update({"path": data.get("TargetFilename", "")})
            elif event_id == 13:
                record.update({"mechanism": "registry_value_set", "name": data.get("TargetObject", "")})
            records.append(record)
        return records, {"format": "sysmon-xml", "skipped_events": skipped, "source_path": self.source.name}


class OsqueryJsonlCollector(FileTelemetryCollector):
    """Parse newline-delimited osquery snapshot rows."""
    def __init__(self, source: Path | str, category: CollectorCategory,
                 redactor: PrivacyRedactor | None = None) -> None:
        super().__init__(source, redactor); self._category = category

    @property
    def category(self) -> CollectorCategory: return self._category
    @property
    def name(self) -> str: return "osquery_jsonl_export"

    def parse(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        records = []
        for line_no, line in enumerate(self.source.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip(): continue
            row = json.loads(line)
            if not isinstance(row, dict): raise ValueError(f"line {line_no} is not an object")
            row.setdefault("event_id", f"osquery-{line_no}")
            if "timestamp_utc" in row: row["timestamp_utc"] = normalize_utc_timestamp(row["timestamp_utc"])
            records.append(row)
        return records, {"format": "osquery-jsonl", "source_path": self.source.name}


class AuditdTextCollector(FileTelemetryCollector):
    """Parse conservative auditd key=value exports; quoted values are supported."""
    def __init__(self, source: Path | str, category: CollectorCategory,
                 redactor: PrivacyRedactor | None = None) -> None:
        super().__init__(source, redactor); self._category = category

    @property
    def category(self) -> CollectorCategory: return self._category
    @property
    def name(self) -> str: return "auditd_text_export"

    def parse(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        records = []
        for line_no, line in enumerate(self.source.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip(): continue
            row = {k: (v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v)
                   for k, v in re.findall(r'(\w+)=("[^"]*"|\S+)', line)}
            if not row: continue
            row["event_id"] = row.get("event_id", f"auditd-{line_no}")
            if "timestamp_utc" in row: row["timestamp_utc"] = normalize_utc_timestamp(row["timestamp_utc"])
            records.append(row)
        return records, {"format": "auditd-key-value", "source_path": self.source.name}
