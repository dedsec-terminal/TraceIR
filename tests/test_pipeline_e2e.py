"""
End-to-end integration tests for TraceIR pipeline and CLI.
"""

import json
from pathlib import Path
from traceir.cli import main as cli_main
from traceir.generator.bundle import BundleGenerator
from traceir.pipeline import TraceIRPipeline


def test_pipeline_e2e_bundle_generation(tmp_path: Path):
    fixture_path = Path("fixtures/unified_incident.json")
    assert fixture_path.exists()

    fixture_data = json.loads(fixture_path.read_text(encoding="utf-8"))
    alert = fixture_data["alert"]
    collectors = fixture_data["collectors"]

    out_dir = tmp_path / "bundle_output"

    pipeline = TraceIRPipeline.create_synthetic_pipeline(fixtures_data=collectors)
    incident, timeline, manifest, artifacts = pipeline.run(
        alert=alert,
        output_dir=out_dir,
    )

    # Verify return types and data
    assert incident.incident_id.startswith("INC-")
    assert timeline.total_events > 0
    assert len(artifacts) == 6

    # Verify generated bundle files on disk
    expected_files = [
        "incident.json",
        "timeline.json",
        "manifest.json",
        "report.md",
        "report.html",
        "artifacts/process_tree.json",
        "artifacts/network_connections.json",
        "artifacts/event_logs.json",
        "artifacts/file_hashes.json",
        "artifacts/persistence.json",
        "artifacts/user_sessions.json",
    ]
    for rel_path in expected_files:
        p = out_dir / rel_path
        assert p.exists(), f"Expected bundle file missing: {rel_path}"
        assert p.stat().st_size > 0, f"Bundle file is empty: {rel_path}"

    # Verify bundle cryptographic manifest
    is_valid, errors = BundleGenerator.verify_bundle_manifest(out_dir)
    assert is_valid is True, f"Manifest verification failed: {errors}"
    assert errors == []


def test_pipeline_with_collector_failure(tmp_path: Path):
    """
    Test that injected collector failure is captured in collector health
    and does NOT silently masquerade as successful evidence.
    """
    fixture_data = json.loads(Path("fixtures/unified_incident.json").read_text(encoding="utf-8"))
    alert = fixture_data["alert"]
    collectors = fixture_data["collectors"]

    out_dir = tmp_path / "failing_bundle"

    # Invert network_connections to fail
    pipeline = TraceIRPipeline.create_synthetic_pipeline(
        fixtures_data=collectors,
        failure_categories={"network_connections"},
    )
    incident, timeline, manifest, artifacts = pipeline.run(
        alert=alert,
        output_dir=out_dir,
    )

    # Check collector health
    net_health = [h for h in incident.collector_health if h.category == "network_connections"]
    assert len(net_health) == 1
    assert net_health[0].status == "error"
    assert "Simulated collector outage" in (net_health[0].error_message or "")

    # Check artifact on disk
    net_art_file = out_dir / "artifacts" / "network_connections.json"
    assert net_art_file.exists()
    net_art = json.loads(net_art_file.read_text(encoding="utf-8"))
    assert net_art["status"] == "error"
    assert net_art["records"] == []


def test_cli_end_to_end_invocation(tmp_path: Path):
    out_dir = tmp_path / "cli_bundle"

    exit_code = cli_main([
        "--fixture", "fixtures/unified_incident.json",
        "--output", str(out_dir),
        "--incident-id", "INC-CLI-TEST",
    ])
    assert exit_code == 0

    assert (out_dir / "manifest.json").exists()
    assert (out_dir / "report.html").exists()

    # Test CLI --verify flag on the produced bundle
    verify_exit_code = cli_main([
        "--verify", str(out_dir),
    ])
    assert verify_exit_code == 0
