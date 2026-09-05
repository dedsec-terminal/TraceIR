"""
CLI entry point for TraceIR.
Provides commands to execute incident response collection pipeline or verify bundles.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from traceir.collectors.redact import PrivacyRedactor
from traceir.generator.bundle import BundleGenerator
from traceir.pipeline import TraceIRPipeline
from traceir.lab import run_lab


def main(args: list[str] | None = None) -> int:
    """CLI execution entrypoint."""
    parser = argparse.ArgumentParser(
        prog="traceir",
        description="TraceIR: Evidence-First Defensive Incident Response Pipeline",
    )
    parser.add_argument(
        "--fixture",
        "-f",
        type=Path,
        help="Path to unified incident fixture JSON containing alert and collector records",
    )
    parser.add_argument(
        "--alert",
        "-a",
        type=Path,
        help="Path to dedicated alert JSON fixture",
    )
    parser.add_argument(
        "--collector-fixture",
        "-c",
        type=Path,
        help="Path to dedicated collector input telemetry JSON",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        help="Destination directory to emit incident bundle",
    )
    parser.add_argument(
        "--incident-id",
        type=str,
        help="Custom incident ID (defaults to INC-<alert_id>)",
    )
    parser.add_argument(
        "--no-redact",
        action="store_true",
        help="Disable automatic privacy redaction of IPs, users, and credentials",
    )
    parser.add_argument(
        "--fail-collector",
        type=str,
        help="Comma-separated forensic categories to inject simulated failure for",
    )
    parser.add_argument(
        "--verify",
        type=Path,
        help="Verify the cryptographic SHA-256 manifest of an existing incident bundle",
    )
    parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="Suppress informational console output",
    )
    parser.add_argument("--lab", choices=("synthetic", "safe-host"), help="Run the reproducible safe lab harness")

    parsed = parser.parse_args(args)

    # 1. Verification Mode
    if parsed.verify:
        bundle_dir = parsed.verify
        if not parsed.quiet:
            print(f"[TraceIR] Verifying bundle integrity at: {bundle_dir}")
        valid, errors = BundleGenerator.verify_bundle_manifest(bundle_dir)
        if valid:
            if not parsed.quiet:
                print("[TraceIR] Manifest verification PASSED: all SHA-256 digests match.")
            return 0
        else:
            print("[TraceIR] Manifest verification FAILED:")
            for err in errors:
                print(f"  - {err}")
            return 1

    # 2. Pipeline Run Mode
    if parsed.lab:
        output = parsed.output or Path("validation-output")
        path = run_lab(Path(__file__).resolve().parents[2], parsed.lab, output)
        if not parsed.quiet: print(f"[TraceIR] Lab validation written to: {path}")
        return 0

    if not parsed.output:
        print("[TraceIR] Error: --output directory is required when generating a bundle.", file=sys.stderr)
        return 2

    # Load alert and collector data
    alert_data: dict[str, Any] | None = None
    collectors_data: dict[str, Any] = {}

    if parsed.fixture:
        if not parsed.fixture.exists():
            print(f"[TraceIR] Error: Fixture file not found: {parsed.fixture}", file=sys.stderr)
            return 2
        fixture_json = json.loads(parsed.fixture.read_text(encoding="utf-8"))
        if "alert" in fixture_json:
            alert_data = fixture_json["alert"]
            collectors_data = fixture_json.get("collectors", {})
        else:
            alert_data = fixture_json

    if parsed.alert:
        if not parsed.alert.exists():
            print(f"[TraceIR] Error: Alert file not found: {parsed.alert}", file=sys.stderr)
            return 2
        alert_data = json.loads(parsed.alert.read_text(encoding="utf-8"))

    if parsed.collector_fixture:
        if not parsed.collector_fixture.exists():
            print(f"[TraceIR] Error: Collector fixture not found: {parsed.collector_fixture}", file=sys.stderr)
            return 2
        collectors_data = json.loads(parsed.collector_fixture.read_text(encoding="utf-8"))

    if not alert_data:
        print("[TraceIR] Error: No valid alert provided. Specify --fixture or --alert.", file=sys.stderr)
        return 2

    fail_cats = set()
    if parsed.fail_collector:
        fail_cats = {c.strip() for c in parsed.fail_collector.split(",") if c.strip()}

    redactor = PrivacyRedactor(enabled=not parsed.no_redact)
    pipeline = TraceIRPipeline.create_synthetic_pipeline(
        fixtures_data=collectors_data,
        redactor=redactor,
        failure_categories=fail_cats,
    )

    if not parsed.quiet:
        print(f"[TraceIR] Ingesting alert: {alert_data.get('title', 'Untitled')}")
        print(f"[TraceIR] Generating bundle in: {parsed.output}")

    incident, timeline, manifest, artifacts = pipeline.run(
        alert=alert_data,
        output_dir=parsed.output,
        incident_id=parsed.incident_id,
    )

    if not parsed.quiet:
        print(f"[TraceIR] Bundle generation complete for Incident {incident.incident_id}.")
        print(f"[TraceIR] Total Timeline Events: {timeline.total_events}")
        print(f"[TraceIR] Total Artifacts: {len(artifacts)}")
        print(f"[TraceIR] Manifest Digest: {manifest.bundle_digest[:16]}...")
        # Verify immediately
        valid, errs = BundleGenerator.verify_bundle_manifest(parsed.output)
        print(f"[TraceIR] Self-Verification: {'PASS' if valid else 'FAIL'}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
