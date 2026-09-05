"""
Alert and detection metadata models for TraceIR.
Includes Sigma-style detection specification.
"""

from __future__ import annotations

import dataclasses
from typing import Any
from traceir.serialization import normalize_utc_timestamp
from traceir.schema_validation import validate_alert_payload


@dataclasses.dataclass(frozen=True)
class DetectionMetadata:
    """Sigma-style detection rule metadata."""
    rule_id: str
    rule_title: str
    status: str
    level: str
    description: str
    author: str = "Swaraj Singh"
    date: str = "2026-09-01"
    references: list[str] = dataclasses.field(default_factory=list)
    tags: list[str] = dataclasses.field(default_factory=list)
    logsource: dict[str, Any] = dataclasses.field(default_factory=dict)
    detection: dict[str, Any] = dataclasses.field(default_factory=dict)
    falsepositives: list[str] = dataclasses.field(default_factory=list)
    investigation_profile: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DetectionMetadata:
        return cls(
            rule_id=str(data.get("rule_id", data.get("id", "unknown-rule"))),
            rule_title=str(data.get("rule_title", data.get("title", "Untitled Rule"))),
            status=str(data.get("status", "experimental")),
            level=str(data.get("level", "medium")),
            description=str(data.get("description", "")),
            author=str(data.get("author", "Swaraj Singh")),
            date=str(data.get("date", "2026-09-01")),
            references=list(data.get("references", [])),
            tags=list(data.get("tags", [])),
            logsource=dict(data.get("logsource", {})),
            detection=dict(data.get("detection", {})),
            falsepositives=list(data.get("falsepositives", [])),
            investigation_profile=data.get("investigation_profile"),
        )


@dataclasses.dataclass
class Alert:
    """Standard defensive alert intake model."""
    alert_id: str
    title: str
    severity: str
    timestamp_utc: str
    host_id: str
    summary: str
    details: dict[str, Any] = dataclasses.field(default_factory=dict)
    detection_metadata: DetectionMetadata | None = None

    def __post_init__(self) -> None:
        self.timestamp_utc = normalize_utc_timestamp(self.timestamp_utc)
        self.severity = self.severity.lower()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Alert:
        validation_data = dict(data)
        validation_data.setdefault("title", "Untitled Alert")
        validation_data.setdefault("severity", "medium")
        validation_data.setdefault("summary", "")
        validation_data.setdefault("host_id", "UNKNOWN_HOST")
        if "timestamp_utc" not in validation_data and "timestamp" in validation_data:
            validation_data["timestamp_utc"] = validation_data["timestamp"]
        if "severity" in validation_data:
            validation_data["severity"] = str(validation_data["severity"]).lower()
        if "detection_metadata" not in validation_data and isinstance(validation_data.get("detection"), dict):
            validation_data["detection_metadata"] = validation_data["detection"]
        schema_errors = validate_alert_payload(validation_data)
        if schema_errors:
            raise ValueError("invalid alert input: " + "; ".join(schema_errors))
        det_data = data.get("detection_metadata") or data.get("detection")
        det_meta = DetectionMetadata.from_dict(det_data) if isinstance(det_data, dict) else None

        return cls(
            alert_id=str(data["alert_id"]),
            title=str(data.get("title", "Untitled Alert")),
            severity=str(data.get("severity", "medium")),
            timestamp_utc=normalize_utc_timestamp(data.get("timestamp_utc") or data.get("timestamp")),
            host_id=str(data.get("host_id", "UNKNOWN_HOST")),
            summary=str(data.get("summary", "")),
            details=dict(data.get("details", {})),
            detection_metadata=det_meta,
        )
