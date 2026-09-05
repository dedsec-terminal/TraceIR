from pathlib import Path

from scripts.check_public_privacy import scan_files


def test_repository_public_paths_pass_privacy_guard() -> None:
    root = Path(__file__).resolve().parents[1]
    assert scan_files(root) == []


def test_privacy_guard_reports_rule_without_secret_value(tmp_path: Path) -> None:
    public_file = tmp_path / "README.md"
    public_file.write_text(
        "source_ip=10.10.10.10\nAuthorization: Bearer super-secret-value\n",
        encoding="utf-8",
    )
    findings = scan_files(tmp_path, ["README.md"])
    assert any("non-approved IPv4 address" in item for item in findings)
    assert any("bearer authorization" in item for item in findings)
    assert all("super-secret-value" not in item for item in findings)
