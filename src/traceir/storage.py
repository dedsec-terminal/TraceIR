"""Derived SQLite evidence index; the manifest-backed case remains authoritative."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Iterator

from traceir.models.artifact import Artifact
from traceir.models.timeline import Timeline
from traceir.serialization import to_canonical_json


class EvidenceIndex:
    """Local searchable index with explicit database-error propagation."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.db = sqlite3.connect(self.path)
            self.db.row_factory = sqlite3.Row
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS artifacts (
              incident_id TEXT NOT NULL, category TEXT NOT NULL, collector TEXT NOT NULL,
              host_id TEXT NOT NULL, collected_at_utc TEXT NOT NULL, status TEXT NOT NULL,
              payload_sha256 TEXT NOT NULL, record_count INTEGER NOT NULL, payload_json TEXT NOT NULL,
              PRIMARY KEY (incident_id, category, collector)
            );
            CREATE INDEX IF NOT EXISTS idx_artifacts_host ON artifacts(host_id);
            CREATE INDEX IF NOT EXISTS idx_artifacts_time ON artifacts(collected_at_utc);
            CREATE TABLE IF NOT EXISTS timeline_events (
              incident_id TEXT NOT NULL, event_id TEXT NOT NULL, timestamp_utc TEXT,
              category TEXT NOT NULL, severity TEXT NOT NULL, summary TEXT NOT NULL, payload_json TEXT NOT NULL,
              PRIMARY KEY (incident_id, event_id)
            );
            CREATE INDEX IF NOT EXISTS idx_events_category ON timeline_events(category);
            """)
            self.db.commit()
        except sqlite3.DatabaseError as exc:
            raise RuntimeError(f"unable to open evidence index: {exc}") from exc

    def add_artifact(self, artifact: Artifact) -> None:
        p = artifact.provenance
        try:
            self.db.execute("""INSERT OR REPLACE INTO artifacts
                (incident_id, category, collector, host_id, collected_at_utc, status,
                 payload_sha256, record_count, payload_json) VALUES (?,?,?,?,?,?,?,?,?)""",
                (p.incident_id, p.category, p.collector_name, p.host_id, p.collected_at_utc,
                 artifact.status.value, p.payload_sha256, p.record_count, to_canonical_json(artifact)))
            self.db.commit()
        except sqlite3.DatabaseError as exc:
            raise RuntimeError(f"unable to index artifact: {exc}") from exc

    def add_timeline(self, timeline: Timeline) -> None:
        try:
            self.db.executemany("INSERT OR REPLACE INTO timeline_events VALUES (?,?,?,?,?,?,?)",
                                [(timeline.incident_id, event.event_id, event.timestamp_utc, event.category,
                                  event.severity, event.summary, to_canonical_json(event)) for event in timeline.events])
            self.db.commit()
        except sqlite3.DatabaseError as exc:
            raise RuntimeError(f"unable to index timeline: {exc}") from exc

    @staticmethod
    def _with_payload(row: sqlite3.Row) -> dict:
        result = dict(row)
        result["payload"] = json.loads(result.pop("payload_json"))
        return result

    def search(self, incident_id: str, category: str | None = None, *, host: str | None = None,
               user: str | None = None, provider: str | None = None, sha256: str | None = None,
               evidence_id: str | None = None, start_utc: str | None = None,
               end_utc: str | None = None) -> Iterator[dict]:
        sql = "SELECT * FROM artifacts WHERE incident_id = ?"
        params: list[str] = [incident_id]
        if category:
            sql += " AND category = ?"; params.append(category)
        if host:
            sql += " AND host_id = ?"; params.append(host)
        if sha256:
            sql += " AND payload_sha256 = ?"; params.append(sha256)
        if start_utc:
            sql += " AND collected_at_utc >= ?"; params.append(start_utc)
        if end_utc:
            sql += " AND collected_at_utc <= ?"; params.append(end_utc)
        for field_value in (user, provider, evidence_id):
            if field_value:
                sql += " AND payload_json LIKE ?"; params.append(f"%{field_value}%")
        sql += " ORDER BY collected_at_utc, category, collector"
        try:
            rows = self.db.execute(sql, params).fetchall()
        except sqlite3.DatabaseError as exc:
            raise RuntimeError(f"evidence index query failed: {exc}") from exc
        yield from (self._with_payload(row) for row in rows)

    def search_events(self, incident_id: str, *, category: str | None = None,
                      host: str | None = None, user: str | None = None,
                      provider: str | None = None, evidence_id: str | None = None,
                      start_utc: str | None = None, end_utc: str | None = None) -> Iterator[dict]:
        sql = "SELECT * FROM timeline_events WHERE incident_id = ?"
        params: list[str] = [incident_id]
        if category:
            sql += " AND category = ?"; params.append(category)
        if start_utc:
            sql += " AND timestamp_utc >= ?"; params.append(start_utc)
        if end_utc:
            sql += " AND timestamp_utc <= ?"; params.append(end_utc)
        for field_value in (host, user, provider, evidence_id):
            if field_value:
                sql += " AND payload_json LIKE ?"; params.append(f"%{field_value}%")
        sql += " ORDER BY timestamp_utc, category, event_id"
        try:
            rows = self.db.execute(sql, params).fetchall()
        except sqlite3.DatabaseError as exc:
            raise RuntimeError(f"evidence event query failed: {exc}") from exc
        yield from (self._with_payload(row) for row in rows)

    def close(self) -> None:
        self.db.close()

    def purge_before(self, timestamp_utc: str) -> int:
        try:
            cur = self.db.execute("DELETE FROM timeline_events WHERE timestamp_utc < ?", (timestamp_utc,))
            events = cur.rowcount
            self.db.execute("DELETE FROM artifacts WHERE collected_at_utc < ?", (timestamp_utc,))
            self.db.commit()
            return events
        except sqlite3.DatabaseError as exc:
            raise RuntimeError(f"evidence index purge failed: {exc}") from exc

    def __enter__(self) -> "EvidenceIndex":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
