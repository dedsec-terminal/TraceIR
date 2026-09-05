"""Generate and verify self-contained TraceIR case bundles."""
from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from traceir.custody import append_custody
from traceir.findings import build_findings, completeness
from traceir.generator.reporter import generate_html_report, generate_markdown_report
from traceir.models.artifact import Artifact
from traceir.models.incident import IncidentRecord
from traceir.models.manifest import FileHashEntry, IncidentManifest
from traceir.models.timeline import Timeline
from traceir.serialization import compute_sha256, to_canonical_json


class BundleGenerator:
    """Write a case contract and a manifest-backed evidence bundle."""

    REQUIRED_CASE_FILES = (
        "incident.json", "timeline.json", "findings.json", "completeness.json",
        "custody.jsonl", "manifest.json", "verification.json", "report.md", "report.html",
    )
    _SHA256 = re.compile(r"^[0-9a-f]{64}$")

    def __init__(self, output_dir: Path | str) -> None:
        self.output_dir = Path(output_dir)

    @staticmethod
    def _write_text(path: Path, content: str) -> None:
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)

    @staticmethod
    def _file_entries(files: dict[str, Path]) -> dict[str, FileHashEntry]:
        return {
            rel: FileHashEntry(rel, compute_sha256(path.read_bytes()), path.stat().st_size)
            for rel, path in sorted(files.items())
        }

    def _write_manifest(
        self,
        incident_id: str,
        generated_files: dict[str, Path],
        *,
        generated_at_utc: str | None = None,
    ) -> IncidentManifest:
        manifest = IncidentManifest.create(
            incident_id=incident_id,
            files=self._file_entries(generated_files),
            generated_at_utc=generated_at_utc,
            required_files=self.REQUIRED_CASE_FILES,
        )
        self._write_text(self.output_dir / "manifest.json", to_canonical_json(manifest))
        return manifest

    def generate(self, incident: IncidentRecord, timeline: Timeline, artifacts: list[Artifact]) -> IncidentManifest:
        """Generate a case and leave the final manifest self-verifiable."""
        self.output_dir.mkdir(parents=True, exist_ok=True)
        artifacts_dir = self.output_dir / "artifacts"
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        generated_files: dict[str, Path] = {}

        for artifact in artifacts:
            filename = f"{artifact.provenance.category}.json"
            path = artifacts_dir / filename
            self._write_text(path, to_canonical_json(artifact))
            generated_files[f"artifacts/{filename}"] = path

        def write_json(relative: str, value: object) -> None:
            path = self.output_dir / relative
            self._write_text(path, to_canonical_json(value))
            generated_files[relative] = path

        write_json("timeline.json", timeline)
        write_json("incident.json", incident)
        findings = incident.findings or build_findings(artifacts)
        write_json("findings.json", findings)
        case_completeness = incident.completeness or completeness(
            incident.collector_health,
            tuple(incident.collection_plan.get("expected_categories", ())) or tuple(a.provenance.category for a in artifacts),
        )
        write_json("completeness.json", case_completeness)

        report_md = self.output_dir / "report.md"
        self._write_text(report_md, generate_markdown_report(incident, timeline))
        generated_files["report.md"] = report_md
        report_html = self.output_dir / "report.html"
        self._write_text(report_html, generate_html_report(incident, timeline))
        generated_files["report.html"] = report_html

        custody_path = self.output_dir / "custody.jsonl"
        timestamp = incident.created_at_utc
        append_custody(custody_path, incident.incident_id, f"alert:{incident.alert.alert_id}", "INGESTED", "alert_intake", timestamp_utc=timestamp)
        for artifact in artifacts:
            append_custody(custody_path, incident.incident_id, artifact.provenance.category, "COLLECTED",
                           artifact.provenance.collector_name, artifact.provenance.payload_sha256, timestamp_utc=timestamp)
        for event in timeline.events:
            if event.category != "alert":
                append_custody(custody_path, incident.incident_id, event.event_id, "NORMALIZED", "timeline",
                               timestamp_utc=timestamp)
        for finding in findings:
            finding_id = getattr(finding, "finding_id", "unknown-finding")
            append_custody(custody_path, incident.incident_id, finding_id, "FINDING_CREATED", "findings",
                           timestamp_utc=timestamp)
        append_custody(custody_path, incident.incident_id, incident.incident_id, "CORRELATED", "correlation",
                       timestamp_utc=timestamp)
        append_custody(custody_path, incident.incident_id, incident.incident_id, "PACKAGED", "bundle",
                       timestamp_utc=timestamp)
        generated_files["custody.jsonl"] = custody_path

        manifest = self._write_manifest(
            incident.incident_id, generated_files, generated_at_utc=incident.created_at_utc,
        )
        # The manifest excludes itself and verification.json to avoid circular hashing.
        verification_path = self.output_dir / "verification.json"
        self._write_text(verification_path, to_canonical_json({"verified": False, "errors": ["verification pending"]}))
        append_custody(custody_path, incident.incident_id, manifest.bundle_digest, "HASHED", "manifest",
                       sha256=manifest.bundle_digest, timestamp_utc=timestamp)
        manifest = self._write_manifest(
            incident.incident_id, generated_files, generated_at_utc=incident.created_at_utc,
        )
        valid, errors = self.verify_bundle_manifest(self.output_dir)
        append_custody(custody_path, incident.incident_id, manifest.bundle_digest, "VERIFIED", "manifest",
                       sha256=manifest.bundle_digest, timestamp_utc=timestamp,
                       details={"verified": valid})
        manifest = self._write_manifest(
            incident.incident_id, generated_files, generated_at_utc=incident.created_at_utc,
        )
        valid, errors = self.verify_bundle_manifest(self.output_dir)
        self._write_text(verification_path, to_canonical_json({
            "verified": valid,
            "errors": errors,
            "manifest_bundle_digest": manifest.bundle_digest,
        }))
        return manifest

    @classmethod
    def verify_bundle_manifest(cls, bundle_dir: Path | str) -> tuple[bool, list[str]]:
        """Validate structure, paths, sizes, hashes, digest, and case cross-references."""
        base = Path(bundle_dir)
        manifest_path = base / "manifest.json"
        if not manifest_path.exists():
            return False, ["manifest.json not found in bundle directory"]
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return False, [f"Failed to parse manifest.json: {exc}"]
        errors: list[str] = []
        files = data.get("files")
        if not isinstance(files, dict) or not files:
            return False, ["manifest contains no hashed bundle files"]
        incident_id = data.get("incident_id")
        if not incident_id or not data.get("bundle_digest"):
            errors.append("manifest is missing incident_id or bundle_digest")

        safe_entries: list[tuple[str, dict]] = []
        for rel_path, meta in files.items():
            if not isinstance(rel_path, str) or "\\" in rel_path:
                errors.append(f"Unsafe manifest path: {rel_path!r}")
                continue
            parsed = PurePosixPath(rel_path)
            if parsed.is_absolute() or ".." in parsed.parts or not rel_path or "." in parsed.parts:
                errors.append(f"Unsafe manifest path: {rel_path}")
                continue
            if not isinstance(meta, dict) or meta.get("relative_path", rel_path) != rel_path:
                errors.append(f"Invalid manifest entry: {rel_path}")
                continue
            digest, size = meta.get("sha256"), meta.get("size_bytes")
            if not isinstance(digest, str) or not cls._SHA256.fullmatch(digest):
                errors.append(f"Invalid SHA-256 digest for {rel_path}")
            if not isinstance(size, int) or size < 0:
                errors.append(f"Invalid size for {rel_path}")
            safe_entries.append((rel_path, meta))

        for rel_path, meta in safe_entries:
            target = base / Path(*PurePosixPath(rel_path).parts)
            try:
                target.resolve().relative_to(base.resolve())
            except ValueError:
                errors.append(f"Manifest path escapes bundle: {rel_path}")
                continue
            if target.is_symlink() or not target.is_file():
                errors.append(f"Missing file: {rel_path}")
                continue
            actual_size = target.stat().st_size
            actual_digest = compute_sha256(target.read_bytes())
            if actual_digest != meta.get("sha256"):
                suffix = f"; size mismatch (expected {meta.get('size_bytes')}, got {actual_size})" if actual_size != meta.get("size_bytes") else ""
                errors.append(f"Checksum mismatch for {rel_path}: expected {meta.get('sha256')}, got {actual_digest}{suffix}")
            elif actual_size != meta.get("size_bytes"):
                errors.append(f"Size mismatch for {rel_path}: expected {meta.get('size_bytes')}, got {actual_size}")

        digest_material = "\n".join(f"{path}:{meta.get('sha256')}" for path, meta in sorted(safe_entries))
        if data.get("bundle_digest") != compute_sha256(digest_material):
            errors.append("bundle_digest does not match manifest file entries")

        required_files = data.get("required_files", ())
        if required_files:
            for required in required_files:
                if not isinstance(required, str) or "\\" in required or PurePosixPath(required).is_absolute() or ".." in PurePosixPath(required).parts:
                    errors.append(f"Unsafe required case path: {required}")
                    continue
                if not (base / Path(*PurePosixPath(required).parts)).is_file():
                    errors.append(f"Required case file missing: {required}")
                if required not in {"manifest.json", "verification.json"} and required not in files:
                    errors.append(f"Required case file is not covered by manifest: {required}")

        # Cross-document IDs are checked for generated case contracts.
        if required_files:
            documents: dict[str, dict] = {}
            for name in ("incident.json", "timeline.json", "findings.json", "completeness.json"):
                path = base / name
                if path.is_file():
                    try:
                        documents[name] = json.loads(path.read_text(encoding="utf-8"))
                    except Exception as exc:
                        errors.append(f"Failed to parse {name}: {exc}")
            for rel_path in files:
                if not rel_path.startswith("artifacts/") or not rel_path.endswith(".json"):
                    continue
                path = base / Path(*PurePosixPath(rel_path).parts)
                try:
                    artifact = json.loads(path.read_text(encoding="utf-8"))
                    provenance = artifact.get("provenance", {})
                    if provenance.get("incident_id") != incident_id:
                        errors.append(f"{rel_path} incident_id does not match manifest")
                    if provenance.get("category") != Path(rel_path).stem:
                        errors.append(f"{rel_path} category does not match its path")
                    records = artifact.get("records", [])
                    expected_payload = provenance.get("payload_sha256")
                    if expected_payload and compute_sha256(to_canonical_json(records)) != expected_payload:
                        errors.append(f"{rel_path} payload_sha256 does not match records")
                except Exception as exc:
                    errors.append(f"Failed to validate {rel_path}: {exc}")
            incident_document = documents.get("incident.json")
            timeline_document = documents.get("timeline.json")
            if not isinstance(incident_document, dict) or incident_document.get("incident_id") != incident_id:
                errors.append("incident.json incident_id does not match manifest")
            if not isinstance(timeline_document, dict) or timeline_document.get("incident_id") != incident_id:
                errors.append("timeline.json incident_id does not match manifest")
            verification = base / "verification.json"
            if verification.is_file():
                try:
                    verification_data = json.loads(verification.read_text(encoding="utf-8"))
                    if verification_data.get("manifest_bundle_digest") not in (None, data.get("bundle_digest")):
                        errors.append("verification.json manifest_bundle_digest does not match manifest")
                except Exception as exc:
                    errors.append(f"Failed to parse verification.json: {exc}")
            custody = base / "custody.jsonl"
            if custody.is_file():
                for line_number, line in enumerate(custody.read_text(encoding="utf-8").splitlines(), 1):
                    try:
                        record = json.loads(line)
                        if record.get("case_id") != incident_id:
                            errors.append(f"custody.jsonl line {line_number} has mismatched case_id")
                    except Exception as exc:
                        errors.append(f"Invalid custody record at line {line_number}: {exc}")

        return not errors, errors
