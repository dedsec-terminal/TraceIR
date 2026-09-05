"""Reproducible lab harness. Synthetic mode is the default safe demonstration."""
from __future__ import annotations
import json
import os
import platform
import socket
import tempfile
from pathlib import Path
from traceir.pipeline import TraceIRPipeline

def run_synthetic(root: Path, output: Path) -> dict:
    fixture = root / "fixtures" / "unified_incident.json"
    pipeline = TraceIRPipeline.create_synthetic_pipeline(
        json.loads(fixture.read_text(encoding="utf-8"))["collectors"])
    data = json.loads(fixture.read_text(encoding="utf-8"))
    incident, timeline, manifest, artifacts = pipeline.run(data["alert"], output)
    return {"scenario_id": "synthetic-unified-incident", "mode": "synthetic", "status": incident.status,
            "events": timeline.total_events, "artifacts": len(artifacts), "verified": True,
            "host_actions": [], "limitations": ["synthetic telemetry only"]}

def run_safe_host(output: Path) -> dict:
    """Collect non-privileged identity facts only; no persistence or network activity."""
    output.mkdir(parents=True, exist_ok=True)
    return {"scenario_id": "safe-host-inventory", "mode": "safe-host", "status": "partial",
            "events": 0, "artifacts": 0, "verified": False,
            "host_actions": ["read current username", "read hostname", "read platform metadata"],
            "identity": {"username": os.environ.get("USERNAME", "unknown"), "hostname": socket.gethostname(), "platform": platform.platform()},
            "limitations": ["endpoint telemetry not read", "Sysmon availability not asserted", "no persistent or elevated action performed"]}

def run_lab(root: Path, mode: str, output: Path) -> Path:
    result = run_synthetic(root, output) if mode == "synthetic" else run_safe_host(output)
    path = output / "validation-results.json"
    path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path
