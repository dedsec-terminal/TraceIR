"""
Unit tests for canonical serialization and SHA-256 manifest integrity verification.
"""

import json
from pathlib import Path
from traceir.generator.bundle import BundleGenerator
from traceir.models.manifest import FileHashEntry, IncidentManifest
from traceir.serialization import compute_sha256, to_canonical_json


def test_canonical_json_determinism():
    # Key order should not matter in input
    obj_a = {"z": 1, "a": 2, "m": [3, 2, 1]}
    obj_b = {"a": 2, "m": [3, 2, 1], "z": 1}

    json_a = to_canonical_json(obj_a)
    json_b = to_canonical_json(obj_b)

    assert json_a == json_b
    assert json_a.endswith("\n")


def test_manifest_verification_success(tmp_path: Path):
    f1 = tmp_path / "file1.txt"
    f2 = tmp_path / "sub" / "file2.txt"
    f2.parent.mkdir(parents=True)

    f1.write_text("content 1\n", encoding="utf-8")
    f2.write_text("content 2\n", encoding="utf-8")

    h1 = compute_sha256(f1.read_bytes())
    h2 = compute_sha256(f2.read_bytes())

    manifest = IncidentManifest.create(
        incident_id="INC-MANIFEST-TEST",
        files={
            "file1.txt": FileHashEntry("file1.txt", h1, len(f1.read_bytes())),
            "sub/file2.txt": FileHashEntry("sub/file2.txt", h2, len(f2.read_bytes())),
        },
    )
    (tmp_path / "manifest.json").write_text(to_canonical_json(manifest), encoding="utf-8")

    is_valid, errors = BundleGenerator.verify_bundle_manifest(tmp_path)
    assert is_valid is True
    assert errors == []


def test_manifest_tamper_detection(tmp_path: Path):
    f1 = tmp_path / "evidence.txt"
    f1.write_text("clean evidence", encoding="utf-8")
    h1 = compute_sha256(f1.read_bytes())

    manifest = IncidentManifest.create(
        incident_id="INC-TAMPER-TEST",
        files={
            "evidence.txt": FileHashEntry("evidence.txt", h1, len(f1.read_bytes())),
        },
    )
    (tmp_path / "manifest.json").write_text(to_canonical_json(manifest), encoding="utf-8")

    # Tamper with file
    f1.write_text("tampered evidence!", encoding="utf-8")

    is_valid, errors = BundleGenerator.verify_bundle_manifest(tmp_path)
    assert is_valid is False
    assert len(errors) == 1
    assert "Checksum mismatch" in errors[0]
