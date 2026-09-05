# TraceIR — Python · Windows DFIR · SQLite · Sigma · MITRE ATT&CK

Built a defensive DFIR orchestration platform that normalizes endpoint evidence, performs explainable process/network correlation, reconstructs timelines, tracks evidence provenance and completeness, and generates integrity-verified analyst case bundles.

> Implemented metadata-only detection routing, SHA-256 manifest verification, append-only custody tracking, tamper rejection, SQLite evidence indexing, and failure-aware partial investigations; covered by automated unit and integration tests across the supported CI matrix plus synthetic and read-only Windows lab workflows.

[Open the interactive sample case explorer →](https://dedsec-terminal.github.io/TraceIR/case-explorer/)

TraceIR converts an endpoint alert into an analyst-ready case package:

`alert intake → detection registry → investigation profile → requested collectors → artifacts → NormalizedEvent[] → timeline/correlation → findings → completeness → verified bundle`

The repository is safe to run with deterministic synthetic fixtures. Windows Sysmon and Linux osquery/auditd inputs are represented by read-only exported-file parsers. Wazuh, Elastic, Microsoft Sentinel, and Velociraptor are injected read-only transport contracts; provider credentials and network execution remain outside TraceIR's core. No collector executes payloads or arbitrary commands.

## Quick start

```powershell
python -m pip install -e ".[dev]"
pytest
python -m traceir investigate --fixture fixtures/unified_incident.json --output .\out\sample
python -m traceir verify .\out\sample
python -m traceir validate-case .\out\sample
```

Legacy flag-style commands remain available:

```powershell
python -m traceir.cli --fixture fixtures/unified_incident.json --output .\out\sample
python -m traceir.cli --verify .\out\sample
```

The generated case contains `incident.json`, `timeline.json`, `findings.json`, `completeness.json`, `custody.jsonl`, `manifest.json`, `verification.json`, six possible category artifacts, and Markdown/HTML reports. Collection status is explicit: `COMPLETE`, `PARTIAL`, `ERROR`, `UNAVAILABLE`, or `NOT_REQUESTED`.

## Evidence and safety boundaries

- Synthetic fixtures and documentation-only addresses are the default demonstration path.
- Event time and collection time are separate. Missing event time stays unavailable and is never replaced with the current time.
- Every artifact carries source, host, collector, collection timestamp, record count, and a SHA-256 payload digest.
- The manifest validates safe relative paths, file sizes, file digests, the bundle digest, required case files, and cross-document incident IDs.
- The custody log records intake, collection, normalization, correlation, finding creation, hashing, packaging, and verification operations.
- Redaction preserves Windows path structure while pseudonymizing account identifiers and addresses and removing credential-like values.
- The SQLite index is a derived, searchable convenience view. The manifest-backed case package remains authoritative.
- Reports describe analyst review and validation. They do not issue unconditional isolation, credential reset, or persistence-removal commands.

## CLI

```text
traceir investigate --fixture ALERT_AND_TELEMETRY.json --output CASE_DIR [--profile PROFILE_ID]
traceir verify CASE_DIR
traceir validate-case CASE_DIR
traceir export CASE_DIR --output CASE.zip [--hmac-key-file KEY_FILE]
traceir verify-export CASE.zip --hmac-key-file KEY_FILE
traceir lab synthetic --output CASE_DIR
traceir lab safe-host --output OUTPUT_DIR
python scripts/regenerate_sample.py --check
```

HMAC export keys are supplied explicitly by the operator and are never stored in a case package, read from environment variables, or logged by TraceIR. SHA-256 manifests provide integrity detection; HMAC-SHA256 is an optional shared-secret authenticity and integrity check for exported archives, written only as a `.hmac-sha256` sidecar.

## Extensibility

Collectors implement `BaseCollector` and return a typed `Artifact`. Repository detection definitions are loaded by `DetectionRegistry`; an approved rule ID maps to an existing investigation profile and bounded `CollectionPlan`. This is detection metadata routing, not a Sigma execution engine. Injected read-only transport contracts for Wazuh, Elastic, Microsoft Sentinel, and Velociraptor can feed reviewed adapters without changing the case contract.

Machine-readable contract documents live in [`schemas/`](schemas/), and `traceir validate-case` applies them before semantic checks. The static case explorer source is in [`docs/case-explorer/`](docs/case-explorer/); it loads only case JSON files from the same site and has no backend, remote JavaScript, or analytics. GitHub Pages publication requires repository Pages enablement.

## Safe lab design

Use an isolated, snapshot-backed Windows lab with Sysmon and a separate analyst workstation. Optional Linux coverage can use osquery or auditd exported files. Keep lab networks private, use synthetic identities, and review redaction before sharing. Do not execute malware or offensive payloads.

See [`ARCHITECTURE.md`](ARCHITECTURE.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md), and [`SECURITY.md`](SECURITY.md) for boundaries and review requirements.
