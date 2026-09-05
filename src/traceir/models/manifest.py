"""
Incident bundle manifest and cryptographic integrity models.
"""

from __future__ import annotations

import dataclasses
from typing import Any
from traceir.serialization import compute_sha256, current_utc_timestamp, normalize_utc_timestamp, to_canonical_json


@dataclasses.dataclass(frozen=True)
class FileHashEntry:
    """Manifest record of an individual bundle file."""
    relative_path: str
    sha256: str
    size_bytes: int


@dataclasses.dataclass
class IncidentManifest:
    """Cryptographic manifest securing all artifacts in an incident bundle."""
    manifest_version: str
    incident_id: str
    generated_at_utc: str
    pipeline_version: str
    files: dict[str, FileHashEntry] = dataclasses.field(default_factory=dict)
    bundle_digest: str = ""
    required_files: tuple[str, ...] = ()

    @classmethod
    def create(
        cls,
        incident_id: str,
        files: dict[str, FileHashEntry],
        generated_at_utc: str | None = None,
        pipeline_version: str = "0.1.0",
        manifest_version: str = "traceir.manifest.v1",
        required_files: tuple[str, ...] = (),
    ) -> IncidentManifest:
        utc_ts = normalize_utc_timestamp(generated_at_utc) if generated_at_utc is not None else current_utc_timestamp()
        # Compute bundle digest from ordered relative paths and their hashes
        sorted_hashes = [
            f"{path}:{entry.sha256}"
            for path, entry in sorted(files.items(), key=lambda x: x[0])
        ]
        digest = compute_sha256("\n".join(sorted_hashes))
        return cls(
            manifest_version=manifest_version,
            incident_id=incident_id,
            generated_at_utc=utc_ts,
            pipeline_version=pipeline_version,
            files=files,
            bundle_digest=digest,
            required_files=tuple(sorted(required_files)),
        )
