"""Validation for the on-disk TraceIR case evidence contract."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from traceir.generator.bundle import BundleGenerator
from traceir.schema_validation import validate_case_documents

ALLOWED_COMPLETENESS = {"COMPLETE", "PARTIAL", "FAILED", "ERROR", "UNAVAILABLE", "NOT_REQUESTED"}
ALLOWED_CUSTODY_OPERATIONS = {"INGESTED", "COLLECTED", "NORMALIZED", "HASHED", "CORRELATED", "FINDING_CREATED", "PACKAGED", "VERIFIED", "EXPORTED"}


def _load(path: Path, errors: list[str]) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"{path.name} is not valid JSON: {exc}")
        return None


def validate_case(case_dir: Path | str) -> tuple[bool, list[str]]:
    """Validate structure, integrity, and cross-document case semantics."""
    root = Path(case_dir)
    if not root.is_dir():
        return False, ["case directory not found"]
    required = ("incident.json", "timeline.json", "findings.json", "completeness.json", "manifest.json", "verification.json", "custody.jsonl")
    errors: list[str] = []
    for name in required:
        if not (root / name).is_file():
            errors.append(f"required case file missing: {name}")
    docs = {name: _load(root / name, errors) for name in required if name != "custody.jsonl" and (root / name).is_file()}
    if not (root / "custody.jsonl").is_file():
        errors.append("custody.jsonl is required")

    # Structural validation is deliberately separate from integrity and
    # semantic validation so callers can distinguish malformed documents from
    # a validly-shaped but tampered or cross-inconsistent case.
    errors.extend(validate_case_documents(root))
    valid_manifest, manifest_errors = BundleGenerator.verify_bundle_manifest(root)
    errors.extend(f"INTEGRITY {error}" for error in manifest_errors)
    incident = docs.get("incident.json")
    timeline = docs.get("timeline.json")
    manifest = docs.get("manifest.json")
    verification = docs.get("verification.json")
    if not isinstance(incident, dict):
        errors.append("incident.json must be an object")
    else:
        for field in ("schema_version", "incident_id", "host_id", "created_at_utc", "alert", "collector_health", "collection_plan", "completeness"):
            if field not in incident:
                errors.append(f"incident.json missing {field}")
        if not isinstance(incident.get("collector_health"), list):
            errors.append("incident.json collector_health must be an array")
    case_id = incident.get("incident_id") if isinstance(incident, dict) else None
    if isinstance(timeline, dict):
        if timeline.get("incident_id") != case_id:
            errors.append("timeline.json incident_id does not match incident.json")
        event_ids = [event.get("event_id") for event in timeline.get("events", []) if isinstance(event, dict)]
        if len(event_ids) != len(set(event_ids)):
            errors.append("timeline.json contains duplicate event IDs")
        for event in timeline.get("events", []):
            if event.get("timestamp_utc") is None and event.get("event_time_status") not in {"unavailable", "invalid"}:
                errors.append(f"untimed event {event.get('event_id')} lacks unavailable/invalid status")
    findings_doc = docs.get("findings.json")
    if isinstance(findings_doc, list) and isinstance(timeline, dict):
        event_ids = {event.get("event_id") for event in timeline.get("events", []) if isinstance(event, dict)}
        for finding in findings_doc:
            if not isinstance(finding, dict):
                errors.append("findings.json entries must be objects")
                continue
            for reference in finding.get("evidence_refs", []):
                if reference not in event_ids:
                    errors.append(f"finding {finding.get('finding_id')} references unknown evidence {reference}")
            context = finding.get("attack_context", [])
            promoted = set(finding.get("attack_techniques", []))
            for item in context:
                if isinstance(item, dict) and item.get("support") == "context_only" and item.get("technique") in promoted:
                    errors.append(f"finding {finding.get('finding_id')} promotes detection-only ATT&CK context")
    completeness_doc = docs.get("completeness.json")
    if isinstance(completeness_doc, dict):
        categories = completeness_doc.get("category_status") or completeness_doc.get("categories", {})
        for category, item in categories.items():
            if not isinstance(item, dict) or item.get("status") not in ALLOWED_COMPLETENESS:
                errors.append(f"unsupported completeness status for {category}")
    if isinstance(manifest, dict) and manifest.get("incident_id") != case_id:
        errors.append("manifest incident_id does not match incident.json")
    if isinstance(incident, dict) and isinstance(manifest, dict):
        manifest_files = set((manifest.get("files") or {}).keys())
        for evidence_file in incident.get("evidence_files", []):
            if evidence_file not in manifest_files:
                errors.append(f"incident.json references unmanifested evidence file {evidence_file}")
    if isinstance(verification, dict) and verification.get("verified") is not True:
        errors.append("verification.json does not confirm a verified case")

    custody_path = root / "custody.jsonl"
    operations: set[str] = set()
    if custody_path.is_file():
        for line_number, line in enumerate(custody_path.read_text(encoding="utf-8").splitlines(), 1):
            try:
                record = json.loads(line)
            except Exception as exc:
                errors.append(f"custody.jsonl line {line_number} is invalid: {exc}")
                continue
            operations.add(str(record.get("operation")))
            if record.get("case_id") != case_id:
                errors.append(f"custody.jsonl line {line_number} has mismatched case_id")
            if record.get("operation") not in ALLOWED_CUSTODY_OPERATIONS:
                errors.append(f"custody.jsonl line {line_number} has unsupported operation")
            if not record.get("evidence_id"):
                errors.append(f"custody.jsonl line {line_number} has no evidence_id")
    for operation in ("INGESTED", "COLLECTED", "PACKAGED", "VERIFIED"):
        if operation not in operations:
            errors.append(f"custody log missing {operation} operation")
    return valid_manifest and not errors, errors
