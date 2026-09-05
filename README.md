# TraceIR — Python · Windows DFIR · SQLite · Sigma · MITRE ATT&CK

Built a defensive DFIR orchestration platform that normalizes endpoint evidence, performs explainable process/network correlation, reconstructs timelines, tracks evidence provenance and completeness, and generates integrity-verified analyst case bundles.

> Implemented pluggable read-only SIEM/EDR adapters, SHA-256 manifest verification, append-only custody tracking, tamper rejection, SQLite evidence indexing, and failure-aware partial investigations; validated with **35 automated tests** plus synthetic and read-only Windows lab workflows.

TraceIR converts an endpoint alert into an analyst-ready case package:

`alert intake → detection metadata → investigation profile → requested collectors → NormalizedEvent → timeline → explainable correlation → findings → completeness → verified bundle`

The repository is currently safe to run with deterministic synthetic fixtures. Windows Sysmon and Linux osquery/auditd inputs are represented through read-only adapter interfaces and exported-file parsers; no collector executes payloads or arbitrary commands.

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
```

HMAC export keys are supplied explicitly by the operator and are never stored in a case package, read from environment variables, or logged by TraceIR. SHA-256 manifests provide integrity detection; HMAC is an optional separate authenticity check for exported archives.

## Extensibility

Collectors implement `BaseCollector` and return a typed `Artifact`. The registry is selected by an alert’s approved `investigation_profile`; the core does not loop through unrelated collectors. Future read-only adapters can target Sysmon, Velociraptor, Wazuh, Elastic, and Microsoft Sentinel without changing the case contract.

Machine-readable contract documents live in [`schemas/`](schemas/). The static, local-only case explorer is in [`docs/case-explorer/`](docs/case-explorer/) and loads only case JSON files from the same site; it has no backend, remote JavaScript, or analytics.

## Safe lab design

Use an isolated, snapshot-backed Windows lab with Sysmon and a separate analyst workstation. Optional Linux coverage can use osquery or auditd exported files. Keep lab networks private, use synthetic identities, and review redaction before sharing. Do not execute malware or offensive payloads.

See [`ARCHITECTURE.md`](ARCHITECTURE.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md), and [`SECURITY.md`](SECURITY.md) for boundaries and review requirements.
