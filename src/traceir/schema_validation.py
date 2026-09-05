"""Offline JSON Schema enforcement for TraceIR case documents."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from jsonschema import Draft202012Validator, SchemaError, ValidationError


SCHEMA_FILES = {
    "incident": "incident.schema.json",
    "timeline": "timeline.schema.json",
    "finding": "finding.schema.json",
    "completeness": "completeness.schema.json",
    "manifest": "manifest.schema.json",
    "verification": "verification.schema.json",
    "artifact": "artifact.schema.json",
    "custody": "custody.schema.json",
    "normalized-event": "normalized-event.schema.json",
    "alert": "alert.schema.json",
}


def repository_schema_dir() -> Path:
    """Locate the repository's checked-in schemas without network access."""
    return Path(__file__).resolve().parents[2] / "schemas"


def _path_text(path: Iterable[Any]) -> str:
    values = [str(item) for item in path]
    return "/" + "/".join(values) if values else "/"


def _validator(schema_name: str, schema_dir: Path) -> Draft202012Validator:
    filename = SCHEMA_FILES.get(schema_name)
    if filename is None:
        raise ValueError(f"unknown TraceIR schema: {schema_name}")
    path = schema_dir / filename
    if not path.is_file():
        raise FileNotFoundError(f"required schema not found: {path}")
    try:
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
    except (OSError, json.JSONDecodeError, SchemaError) as exc:
        raise ValueError(f"unable to load schema {filename}: {exc}") from exc
    return Draft202012Validator(schema)


def validate_instance(
    schema_name: str,
    instance: Any,
    *,
    schema_dir: Path | str | None = None,
    label: str | None = None,
) -> list[str]:
    """Return deterministic structural errors for one in-memory document."""
    root = Path(schema_dir) if schema_dir is not None else repository_schema_dir()
    display = label or schema_name
    try:
        validator = _validator(schema_name, root)
    except (FileNotFoundError, ValueError) as exc:
        return [f"STRUCTURE [{display}] schema unavailable: {exc}"]
    errors = []
    for error in sorted(validator.iter_errors(instance), key=lambda item: (_path_text(item.absolute_path), item.message)):
        errors.append(f"STRUCTURE [{display}] {_path_text(error.absolute_path)}: {error.message}")
    return errors


def validate_alert_payload(data: dict[str, Any], *, schema_dir: Path | str | None = None) -> list[str]:
    """Validate an alert representation using the bundled input schema."""
    return validate_instance("alert", data, schema_dir=schema_dir, label="alert input")


def validate_case_documents(case_dir: Path | str, *, schema_dir: Path | str | None = None) -> list[str]:
    """Validate every structural document in a case directory offline.

    This function intentionally does not perform manifest or cross-document
    checks; those remain semantic/integrity validation in ``case_contract``.
    """
    root = Path(case_dir)
    schema_root = Path(schema_dir) if schema_dir is not None else repository_schema_dir()
    errors: list[str] = []
    json_targets = {
        "incident.json": "incident",
        "timeline.json": "timeline",
        "completeness.json": "completeness",
        "manifest.json": "manifest",
        "verification.json": "verification",
    }
    documents: dict[str, Any] = {}
    for filename, schema_name in json_targets.items():
        path = root / filename
        if not path.is_file():
            errors.append(f"STRUCTURE [{filename}] required document is missing")
            continue
        try:
            documents[filename] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"STRUCTURE [{filename}] is not valid JSON: {exc}")
            continue
        errors.extend(validate_instance(schema_name, documents[filename], schema_dir=schema_root, label=filename))

    findings_path = root / "findings.json"
    findings: Any = None
    if not findings_path.is_file():
        errors.append("STRUCTURE [findings.json] required document is missing")
    else:
        try:
            findings = json.loads(findings_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"STRUCTURE [findings.json] is not valid JSON: {exc}")
        if isinstance(findings, list):
            for index, finding in enumerate(findings):
                errors.extend(validate_instance("finding", finding, schema_dir=schema_root, label=f"findings.json[{index}]"))
        elif findings is not None:
            errors.extend(validate_instance("finding", findings, schema_dir=schema_root, label="findings.json"))

    artifacts_dir = root / "artifacts"
    if artifacts_dir.is_dir():
        for path in sorted(artifacts_dir.glob("*.json")):
            try:
                artifact = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"STRUCTURE [artifacts/{path.name}] is not valid JSON: {exc}")
                continue
            errors.extend(validate_instance("artifact", artifact, schema_dir=schema_root, label=f"artifacts/{path.name}"))
    else:
        errors.append("STRUCTURE [artifacts] required directory is missing")

    custody_path = root / "custody.jsonl"
    if not custody_path.is_file():
        errors.append("STRUCTURE [custody.jsonl] required document is missing")
    else:
        try:
            lines = custody_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            errors.append(f"STRUCTURE [custody.jsonl] cannot be read: {exc}")
            lines = []
        for line_number, line in enumerate(lines, 1):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"STRUCTURE [custody.jsonl:{line_number}] is not valid JSON: {exc}")
                continue
            errors.extend(validate_instance("custody", record, schema_dir=schema_root, label=f"custody.jsonl:{line_number}"))

    incident = documents.get("incident.json")
    if isinstance(incident, dict) and isinstance(incident.get("alert"), dict):
        errors.extend(validate_instance("alert", incident["alert"], schema_dir=schema_root, label="incident.alert"))
    return errors
