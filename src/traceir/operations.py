"""Phase 6 case-package and retention operations."""
from __future__ import annotations

import hashlib
import hmac
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from traceir.generator.bundle import BundleGenerator


def export_case(bundle_dir: Path | str, destination: Path | str, signing_key: bytes | None = None) -> Path:
    """Export a verified bundle; optionally emit an HMAC-SHA256 sidecar.

    The caller owns key custody. TraceIR never reads environment secrets or
    stores keys in the case package.
    """
    source, target = Path(bundle_dir), Path(destination)
    valid, errors = BundleGenerator.verify_bundle_manifest(source)
    if not valid:
        raise ValueError("refusing to export unverifiable bundle: " + "; ".join(errors))
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(source.rglob("*")):
            if path.is_file() and path.name != target.name:
                archive.write(path, path.relative_to(source).as_posix())
    if signing_key is not None:
        digest = hmac.new(signing_key, target.read_bytes(), hashlib.sha256).hexdigest()
        target.with_suffix(target.suffix + ".sig").write_text(digest + "\n", encoding="ascii")
    return target


def retention_cutoff(days: int, now: datetime | None = None) -> str:
    if days < 1: raise ValueError("retention days must be positive")
    current = now or datetime.now(timezone.utc)
    from datetime import timedelta
    return (current.astimezone(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
