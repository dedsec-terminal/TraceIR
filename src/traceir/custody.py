"""Append-only provenance operation log."""
from __future__ import annotations
import json
from pathlib import Path
from traceir.serialization import current_utc_timestamp

def append_custody(path: Path | str, case_id: str, evidence_id: str, operation: str,
                   component: str, sha256: str | None = None,
                   timestamp_utc: str | None = None, details: dict | None = None) -> None:
    record = {"timestamp_utc": timestamp_utc or current_utc_timestamp(), "case_id": case_id, "evidence_id": evidence_id,
              "operation": operation, "component": component}
    if sha256: record["sha256"] = sha256
    if details: record["details"] = details
    target = Path(path); target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
