"""Local SQLite index for derived evidence views (Phase 4)."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Iterator

from traceir.models.artifact import Artifact
from traceir.models.timeline import Timeline
from traceir.serialization import to_canonical_json


class EvidenceIndex:
    """Append-only local index; the manifest-backed bundle remains authoritative."""
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS artifacts (
          incident_id TEXT NOT NULL, category TEXT NOT NULL, collector TEXT NOT NULL,
          collected_at_utc TEXT NOT NULL, status TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
          record_count INTEGER NOT NULL, payload_json TEXT NOT NULL,
          PRIMARY KEY (incident_id, category, collector)
        );
        CREATE INDEX IF NOT EXISTS idx_artifacts_time ON artifacts(collected_at_utc);
        CREATE TABLE IF NOT EXISTS timeline_events (
          incident_id TEXT NOT NULL, event_id TEXT NOT NULL, timestamp_utc TEXT NOT NULL,
          category TEXT NOT NULL, severity TEXT NOT NULL, summary TEXT NOT NULL, payload_json TEXT NOT NULL,
          PRIMARY KEY (incident_id, event_id)
        );
        """)
        self.db.commit()

    def add_artifact(self, artifact: Artifact) -> None:
        p = artifact.provenance
        self.db.execute("INSERT OR REPLACE INTO artifacts VALUES (?,?,?,?,?,?,?,?)",
                        (p.incident_id, p.category, p.collector_name, p.collected_at_utc,
                         artifact.status.value, p.payload_sha256, p.record_count, to_canonical_json(artifact)))
        self.db.commit()

    def add_timeline(self, timeline: Timeline) -> None:
        self.db.executemany("INSERT OR REPLACE INTO timeline_events VALUES (?,?,?,?,?,?,?)",
                            [(timeline.incident_id, e.event_id, e.timestamp_utc, e.category,
                              e.severity, e.summary, to_canonical_json(e)) for e in timeline.events])
        self.db.commit()

    def search(self, incident_id: str, category: str | None = None) -> Iterator[dict]:
        sql = "SELECT * FROM artifacts WHERE incident_id = ?"
        params: list[str] = [incident_id]
        if category:
            sql += " AND category = ?"; params.append(category)
        sql += " ORDER BY collected_at_utc, category"
        for row in self.db.execute(sql, params):
            result = dict(row); result["payload"] = json.loads(result.pop("payload_json")); yield result

    def close(self) -> None: self.db.close()

    def purge_before(self, timestamp_utc: str) -> int:
        """Purge only derived index rows; source bundles are never touched."""
        cur = self.db.execute("DELETE FROM timeline_events WHERE timestamp_utc < ?", (timestamp_utc,))
        events = cur.rowcount
        self.db.execute("DELETE FROM artifacts WHERE collected_at_utc < ?", (timestamp_utc,))
        self.db.commit()
        return events

    def __enter__(self) -> "EvidenceIndex": return self
    def __exit__(self, *_: object) -> None: self.close()
