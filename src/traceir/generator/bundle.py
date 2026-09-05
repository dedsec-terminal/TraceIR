"""
Bundle generator for TraceIR.
Assembles the complete incident directory bundle, canonical JSON serializations,
reports, and manifest with SHA-256 hashes.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from traceir.generator.reporter import generate_html_report, generate_markdown_report
from traceir.models.artifact import Artifact
from traceir.models.incident import IncidentRecord
from traceir.models.manifest import FileHashEntry, IncidentManifest
from traceir.models.timeline import Timeline
from traceir.serialization import compute_sha256, to_canonical_json
from traceir.findings import build_findings, completeness
from traceir.custody import append_custody


class BundleGenerator:
    """
    Generates a secure, self-contained, cryptographically signed-by-hash incident bundle.
    """

    def __init__(self, output_dir: Path | str) -> None:
        self.output_dir = Path(output_dir)

    def generate(
        self,
        incident: IncidentRecord,
        timeline: Timeline,
        artifacts: list[Artifact],
    ) -> IncidentManifest:
        """
        Write all bundle components to output_dir and return verified IncidentManifest.
        """
        self.output_dir.mkdir(parents=True, exist_ok=True)
        artifacts_dir = self.output_dir / "artifacts"
        artifacts_dir.mkdir(parents=True, exist_ok=True)

        generated_files: dict[str, Path] = {}

        # 1. Write individual artifacts
        for art in artifacts:
            filename = f"{art.provenance.category}.json"
            art_path = artifacts_dir / filename
            art_json = to_canonical_json(art)
            art_path.write_text(art_json, encoding="utf-8")
            generated_files[f"artifacts/{filename}"] = art_path

        # 2. Write timeline.json
        timeline_path = self.output_dir / "timeline.json"
        timeline_path.write_text(to_canonical_json(timeline), encoding="utf-8")
        generated_files["timeline.json"] = timeline_path

        # 3. Write incident.json
        incident_path = self.output_dir / "incident.json"
        incident_path.write_text(to_canonical_json(incident), encoding="utf-8")
        generated_files["incident.json"] = incident_path

        # 4. Write reports
        md_report = generate_markdown_report(incident, timeline)
        md_path = self.output_dir / "report.md"
        md_path.write_text(md_report, encoding="utf-8")
        generated_files["report.md"] = md_path

        html_report = generate_html_report(incident, timeline)
        html_path = self.output_dir / "report.html"
        html_path.write_text(html_report, encoding="utf-8")
        generated_files["report.html"] = html_path

        findings_path = self.output_dir / "findings.json"
        findings_path.write_text(to_canonical_json(build_findings(artifacts)), encoding="utf-8")
        generated_files["findings.json"] = findings_path

        completeness_path = self.output_dir / "completeness.json"
        completeness_path.write_text(to_canonical_json(completeness(incident.collector_health, [a.provenance.category for a in artifacts])), encoding="utf-8")
        generated_files["completeness.json"] = completeness_path

        custody_path = self.output_dir / "custody.jsonl"
        for art in artifacts:
            append_custody(custody_path, incident.incident_id, art.provenance.category,
                           "COLLECTED", art.provenance.collector_name, art.provenance.payload_sha256)
        generated_files["custody.jsonl"] = custody_path

        # 5. Compute SHA-256 for all generated bundle files
        file_entries: dict[str, FileHashEntry] = {}
        for rel_path, file_path in generated_files.items():
            content_bytes = file_path.read_bytes()
            digest = compute_sha256(content_bytes)
            file_entries[rel_path] = FileHashEntry(
                relative_path=rel_path,
                sha256=digest,
                size_bytes=len(content_bytes),
            )

        # 6. Generate and write manifest.json
        manifest = IncidentManifest.create(
            incident_id=incident.incident_id,
            files=file_entries,
        )
        manifest_path = self.output_dir / "manifest.json"
        manifest_path.write_text(to_canonical_json(manifest), encoding="utf-8")

        verification_path = self.output_dir / "verification.json"
        verified, errors = self.verify_bundle_manifest(self.output_dir)
        verification_path.write_text(to_canonical_json({"verified": verified, "errors": errors}), encoding="utf-8")

        return manifest

    @staticmethod
    def verify_bundle_manifest(bundle_dir: Path | str) -> tuple[bool, list[str]]:
        """
        Verify that all files listed in manifest.json exist and match SHA-256 digests.
        Returns (is_valid, list_of_errors).
        """
        b_dir = Path(bundle_dir)
        manifest_path = b_dir / "manifest.json"
        if not manifest_path.exists():
            return False, ["manifest.json not found in bundle directory"]

        import json
        try:
            manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return False, [f"Failed to parse manifest.json: {exc}"]

        errors: list[str] = []
        files = manifest_data.get("files", {})
        if not isinstance(files, dict) or not files:
            return False, ["manifest contains no hashed bundle files"]
        if not manifest_data.get("incident_id") or not manifest_data.get("bundle_digest"):
            return False, ["manifest is missing incident_id or bundle_digest"]

        for rel_path, meta in files.items():
            target = b_dir / rel_path
            if not target.exists():
                errors.append(f"Missing file: {rel_path}")
                continue

            actual_digest = compute_sha256(target.read_bytes())
            expected_digest = meta.get("sha256")
            if actual_digest != expected_digest:
                errors.append(
                    f"Checksum mismatch for {rel_path}: expected {expected_digest}, got {actual_digest}"
                )

        return len(errors) == 0, errors
