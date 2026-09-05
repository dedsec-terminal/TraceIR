# TraceIR architecture

## Runtime contract

TraceIR follows one explicit path:

`alert → detection metadata → profile router → CollectionPlan → requested collectors → NormalizedEvent → deterministic timeline → explainable correlation → evidence-backed findings → completeness → case validation → integrity-verified bundle`

The router is an enforcement point. A profile names requested, required, optional, and expected categories plus its time window and ATT&CK context. The pipeline executes only requested categories and records missing registered collectors as explicit errors.

## Components

- `models/` contains versioned alert, artifact, incident, normalized event, timeline, and manifest models.
- `routing.py` resolves an approved investigation profile and produces a validated `CollectionPlan`.
- `collectors/base.py` defines the read-only collector interface, immutable context, category enum, and registry.
- `collectors/synthetic.py` is the deterministic local collector used by tests and the safe lab.
- `collectors/adapters.py` parses exported Sysmon XML, osquery JSONL, and auditd key/value text without invoking endpoint tooling.
- `integrations.py` defines injected-transport contracts for future read-only Wazuh, Elastic, Sentinel, and Velociraptor adapters.
- `models/normalized.py` is the canonical internal event envelope. It keeps event time separate from collection time and preserves untimed evidence.
- `timeline/builder.py` is the production path that converts alert and successful artifact records to `NormalizedEvent` before timeline serialization.
- `correlation.py` creates derived relationships only when host, PID, identity compatibility, and a bounded time window support the join.
- `case_contract.py` and `generator/bundle.py` validate required documents, safe paths, sizes, hashes, bundle digest, IDs, completeness, and custody records.
- `storage.py` provides a derived SQLite search index. It is never the source of truth.
- `generator/reporter.py` emits escaped Markdown and self-contained HTML with evidence limitations.

## Trust boundaries

1. Alert and telemetry inputs are untrusted data. They are parsed, redacted, and serialized; they cannot select shell commands or network destinations.
2. Collectors are the boundary to endpoint or provider data. Current built-in paths are local synthetic data or exported files. Future adapters must be read-only, bounded, authenticated outside the core, and failure-aware.
3. Case output is written beneath the operator-selected directory. Manifest paths must be relative, non-traversing, and non-symlinked.
4. Reports and the case explorer treat evidence text as untrusted. HTML values are escaped and the explorer uses DOM text assignment.
5. The operator owns key custody. TraceIR accepts an explicit HMAC key file for export verification and never stores or discovers a key automatically.

## Time and provenance

Every event has `event_time_utc` plus `event_time_status`; every artifact/event has `collected_at_utc`. An absent or invalid event timestamp remains absent/invalid. `NormalizedEvent` includes host, source, source event ID, category, action, actor, evidence ID, evidence origin, provenance, and raw reference.

## Evidence lifecycle

1. Intake creates an alert and resolves a profile.
2. Requested collectors return success, partial, or error artifacts.
3. Successful records pass through `NormalizedEvent` and are redacted before storage.
4. The timeline retains timed and untimed evidence and sorts deterministically.
5. Correlation and findings are classified as derived and carry evidence references, basis, and limitations.
6. Completeness records every expected category, including unavailable and not-requested states.
7. The generator writes the case contract, append-only custody log, reports, and SHA-256 manifest.
8. Verification recomputes exact file sizes, hashes, bundle digest, and cross-document IDs.

## Extension points

New providers should implement `BaseCollector` or the injected read-only transport contract and map records into the existing artifact shape. They must not change the case contract to hide provider-specific failures. A future live Windows collector can gather Sysmon evidence through a separately reviewed, least-privilege acquisition service; the TraceIR core remains a parser/orchestrator.
