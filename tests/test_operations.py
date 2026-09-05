from pathlib import Path

import pytest

from traceir.operations import export_case, retention_cutoff, verify_export


def test_export_case_verifies_and_emits_hmac(tmp_path: Path) -> None:
    source = Path(__file__).parents[1] / "examples" / "sample-incident"
    archive = export_case(source, tmp_path / "case.zip", signing_key=b"fixture-key")
    assert archive.exists() and not archive.with_suffix(".zip.sig").exists()
    assert archive.with_suffix(".zip.hmac-sha256").exists()
    assert verify_export(archive, archive.with_suffix(".zip.hmac-sha256"), b"fixture-key") == (True, [])
    assert verify_export(archive, archive.with_suffix(".zip.hmac-sha256"), b"wrong-key")[0] is False
    tampered = tmp_path / "tampered.zip"
    tampered.write_bytes(archive.read_bytes() + b"tamper")
    tampered_sidecar = tampered.with_suffix(".zip.hmac-sha256")
    tampered_sidecar.write_text(archive.with_suffix(".zip.hmac-sha256").read_text(), encoding="ascii")
    assert verify_export(tampered, tampered_sidecar, b"fixture-key")[0] is False


def test_export_case_refuses_tampering(tmp_path: Path) -> None:
    source = tmp_path / "bundle"; source.mkdir()
    (source / "manifest.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError): export_case(source, tmp_path / "bad.zip")


def test_retention_cutoff_requires_positive_days() -> None:
    assert retention_cutoff(1, __import__("datetime").datetime(2026, 1, 2, tzinfo=__import__("datetime").timezone.utc)) == "2026-01-01T00:00:00Z"
    with pytest.raises(ValueError): retention_cutoff(0)
