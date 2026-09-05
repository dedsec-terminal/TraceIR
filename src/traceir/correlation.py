"""Deterministic analyst-oriented correlations (Phase 5)."""
from __future__ import annotations

import dataclasses
from typing import Any

from traceir.models.artifact import Artifact


@dataclasses.dataclass(frozen=True)
class Correlation:
    correlation_id: str
    rule: str
    severity: str
    confidence: str
    summary: str
    evidence_refs: tuple[str, ...]


def correlate(artifacts: list[Artifact]) -> list[Correlation]:
    """Join process/network evidence by PID without asserting maliciousness."""
    processes = {str(r.get("pid")): r for a in artifacts if a.provenance.category == "process_tree"
                 for r in a.records if r.get("pid") is not None}
    findings: list[Correlation] = []
    for a in artifacts:
        if a.provenance.category != "network_connections": continue
        for r in a.records:
            pid = str(r.get("pid"))
            proc = processes.get(pid)
            if not proc: continue
            remote = r.get("remote_addr", "unknown")
            findings.append(Correlation(
                correlation_id=f"pid-{pid}-{r.get('event_id', 'network')}",
                rule="process-network-join", severity="informational", confidence="observed",
                summary=f"Process {proc.get('image', 'unknown')} (PID {pid}) has network evidence to {remote}.",
                evidence_refs=(str(proc.get("event_id", "")), str(r.get("event_id", ""))),
            ))
    return findings
