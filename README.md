# TraceIR — Python · Windows DFIR · SQLite · Sigma · MITRE ATT&CK

Built a defensive DFIR orchestration platform that normalizes endpoint evidence, performs explainable process/network correlation, reconstructs timelines, tracks evidence provenance and completeness, and generates integrity-verified analyst case bundles.

> Implemented pluggable read-only SIEM/EDR adapters, SHA-256 manifest verification, append-only custody tracking, tamper rejection, SQLite evidence indexing, and failure-aware partial investigations; validated with **31 automated tests** plus synthetic and read-only Windows lab workflows.

TraceIR is an evidence-first, defensive digital forensics and incident-response pipeline. It turns an endpoint alert into a deterministic incident bundle containing collector results, a normalized timeline, integrity manifests, and an analyst report.

## Phase 6 status

Phases 3–6 now provide injected-transport contracts for Wazuh, Elastic, Sentinel, and Velociraptor; a local SQLite evidence index; deterministic process/network correlation; and a foundation for analyst case workflows. Provider adapters are bounded, marked read-only, and fail closed. The immutable manifest-backed bundle remains authoritative over the derived SQLite index.

The reproducible harness is available as `python -m traceir.cli --lab synthetic --output validation-synthetic` or `--lab safe-host --output validation-safe-host`. Safe-host mode only reads non-privileged identity metadata; it does not install agents, alter security controls, create persistence, or contact external systems.

## Phase 2 status

Phase 2 adds read-only parsers for exported Sysmon XML, osquery JSONL, and auditd key/value text. They are file-based adapters and do not invoke endpoint tooling or remote APIs. Each adapter emits the same provenance-backed artifact contract as the synthetic collector.

## Phase 1 status

Phase 1 runs entirely on local synthetic fixtures. It does not execute payloads, contact external services, invoke endpoint commands, or collect from a real host. Every collector is behind a small interface so later Sysmon, Velociraptor, Wazuh, Elastic, and Sentinel integrations can be added without changing the bundle contract.

## Quick start

```powershell
python -m pip install -e ".[dev]"
pytest
python -m traceir.cli --fixture fixtures/unified_incident.json --output .\out\sample
python -m traceir.cli --verify .\out\sample
```

The output contains `incident.json`, `timeline.json`, `manifest.json`, six category artifacts, and Markdown/HTML reports. The sample incident is intentionally synthetic and uses documentation-only addresses and non-personal identities.

## Pipeline

`alert intake -> process tree -> network connections -> event logs -> file hashes -> persistence -> user/session context -> timeline -> incident bundle`

Each artifact carries incident and host identity, schema version, UTC collection time, collector name, source, record count, and collection status. The manifest stores SHA-256 digests over canonical artifact bytes and a bundle digest. Failed collectors produce explicit `error` artifacts and never become successful empty evidence.

## Safe lab design

The intended future lab is an isolated Windows endpoint with Sysmon configured for defensive telemetry and a separate analyst workstation. Optional Linux coverage can use osquery or auditd. Keep lab networks private, use snapshots, synthetic identities, and benign administrative activity. Phase 2 adapters must be read-only and require explicit operator configuration. Do not execute malware or offensive payloads.

## Phased roadmap

1. **Phase 1:** synthetic pipeline, contracts, deterministic reports, privacy redaction, integrity verification, and CI.
2. **Phase 2:** read-only Sysmon XML/event-log adapter and optional osquery/auditd adapters, with fixture parity tests.
3. **Phase 3:** provider adapter contracts with injected read-only transports, bounded queries, and authentication isolation.
4. **Phase 4:** SQLite evidence indexing as a derived local view.
5. **Phase 5:** deterministic evidence correlation and analyst-facing findings.
6. **Phase 6:** operational case workflows, retention policy, signed/exportable packages, and deployment hardening.

See [ARCHITECTURE.md](ARCHITECTURE.md) and [THREAT_MODEL.md](THREAT_MODEL.md) for trust boundaries and security assumptions.
