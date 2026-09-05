import json
from pathlib import Path

from traceir.case_contract import validate_case
from traceir.generator.bundle import BundleGenerator


ROOT = Path(__file__).resolve().parents[1]
SLUGS = ("powershell-network", "authentication-anomaly", "persistence-indicator", "partial-telemetry")


def test_committed_demo_cases_are_verified_and_valid() -> None:
    catalog = json.loads((ROOT / "examples" / "demo-cases" / "catalog.json").read_text(encoding="utf-8"))
    assert [item["slug"] for item in catalog["cases"]] == list(SLUGS)
    for slug in SLUGS:
        case_dir = ROOT / "examples" / "demo-cases" / slug
        verified, verify_errors = BundleGenerator.verify_bundle_manifest(case_dir)
        valid, contract_errors = validate_case(case_dir)
        assert verified, (slug, verify_errors)
        assert valid, (slug, contract_errors)
        incident = json.loads((case_dir / "incident.json").read_text(encoding="utf-8"))
        assert incident["case_mode"] == "synthetic"


def test_partial_demo_preserves_unavailable_and_not_requested_states() -> None:
    incident = json.loads((ROOT / "examples" / "demo-cases" / "partial-telemetry" / "incident.json").read_text(encoding="utf-8"))
    categories = incident["completeness"]["category_status"]
    assert categories["process_tree"]["status"] == "COMPLETE"
    assert categories["network_connections"]["status"] == "COMPLETE"
    assert categories["event_logs"]["status"] == "COMPLETE"
    assert categories["file_hashes"]["status"] == "UNAVAILABLE"
    assert categories["persistence"]["status"] == "NOT_REQUESTED"
    assert categories["user_sessions"]["status"] == "PARTIAL"
    assert incident["status"] == "partial"


def test_demo_findings_keep_scenario_limitations() -> None:
    auth_findings = json.loads((ROOT / "examples" / "demo-cases" / "authentication-anomaly" / "findings.json").read_text(encoding="utf-8"))
    persistence_findings = json.loads((ROOT / "examples" / "demo-cases" / "persistence-indicator" / "findings.json").read_text(encoding="utf-8"))
    assert any("credential compromise is not established" in item for item in auth_findings[0]["limitations"])
    assert any("No persistence action was performed" in item for item in persistence_findings[0]["limitations"])
