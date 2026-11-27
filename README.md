# TraceIR

### From security alert to verified investigation case.

TraceIR is an evidence-first DFIR orchestration platform that routes alerts into bounded investigations, normalizes endpoint evidence, reconstructs timelines, correlates activity, and packages the results into an integrity-verified analyst case.

[Explore the live investigation demo →](https://dedsec-terminal.github.io/TraceIR/)

![TraceIR orchestration dashboard showing alert-to-verified-case workflow](docs/screenshots/observatory.webp)

Python · DFIR · Detection Engineering · MITRE ATT&CK · Security Automation

TraceIR is a final-year cybersecurity engineering portfolio project by Swaraj Singh. It explores how deterministic automation can make endpoint investigations more structured, explainable, privacy-aware, and reproducible.

## Why TraceIR

An alert is often only the beginning of an investigation. An analyst still needs to establish what process ran, which user or session was involved, what network activity occurred, what files or persistence indicators were observed, how evidence relates chronologically, and which evidence is missing.

TraceIR structures those questions into a case contract. It preserves source evidence, makes derived relationships explainable, and keeps collection failures visible instead of silently treating missing data as a clean result.

## What TraceIR does

- alert-driven investigation profiles and metadata-only detection routing
- bounded, pluggable read-only collection plans
- one canonical `NormalizedEvent` representation shared by timeline and correlation
- deterministic timeline reconstruction, including explicitly untimed evidence
- explainable process/network correlation with evidence references and limitations
- observed, derived, enriched, and inferred evidence distinctions
- explicit `COMPLETE`, `PARTIAL`, `ERROR`, `UNAVAILABLE`, and `NOT_REQUESTED` states
- artifact provenance, append-only custody records, and privacy-aware redaction
- JSON Schema enforcement plus semantic cross-document validation
- SHA-256 file manifests and bundle-digest verification
- optional HMAC-SHA256 export authentication via `.hmac-sha256` sidecar
- analyst-readable Markdown/HTML reports and a static case explorer

## Workflow

```mermaid
flowchart TD
    A[Security alert] --> B[Detection Registry]
    B --> C[Investigation Profile]
    C --> D[Bounded Collection Plan]
    D --> E[Read-only collectors]
    E --> F["NormalizedEvent[]"]
    F --> G[Timeline]
    F --> H[Correlation]
    G --> I[Findings]
    H --> I
    I --> J[Completeness]
    J --> K[Case Contract]
    K --> L[Schema + semantic validation]
    L --> M[Manifest + bundle digest]
    M --> N[Analyst case]
```

## Live synthetic investigations

The public explorer is a reusable case view backed by generated TraceIR output. Every case is sanitized, synthetic, deterministic, and independently verified.

1. **Suspicious PowerShell Execution With Outbound Activity** — routes PowerShell detection context into process, event-log, network, file, persistence, and session evidence, then shows a deterministic process/network relationship.
2. **Authentication Anomaly Investigation** — reconstructs repeated failed logons followed by success while explicitly stating that credential compromise is not established.
3. **Persistence Indicator Investigation** — presents scheduled-task telemetry as a data-only synthetic indicator; no persistence action is performed on a real machine.
4. **Investigation With Incomplete Endpoint Telemetry** — demonstrates `UNAVAILABLE`, `PARTIAL`, and `NOT_REQUESTED` evidence without collapsing them into a false success.

The generated source fixtures live in [`fixtures/demo/`](fixtures/demo/), and the reproducible generator is [`scripts/generate_demo_cases.py`](scripts/generate_demo_cases.py).

## Current implementation

Implemented in the repository:

- `DetectionRegistry` metadata routing from `detections/sigma/`; this is not a Sigma execution engine.
- Investigation profiles, collection plans, synthetic collectors, and failure-aware status handling.
- Read-only exported telemetry parsers for Windows Sysmon and Linux osquery/auditd formats where implemented.
- A canonical event-normalization stage consumed by timeline, correlation, and findings.
- Deterministic findings for process/network relationships and the curated authentication/persistence scenarios.
- JSON Schema, semantic case-contract, manifest, bundle-digest, and HMAC validation.
- SQLite evidence indexing as a derived convenience view; the manifest-backed case package remains authoritative.
- Static vanilla HTML/CSS/JavaScript product site and reusable case explorer.

### Provider boundary

Wazuh, Elastic, Microsoft Sentinel, and Velociraptor are currently represented as injected read-only transport contracts and integration targets. They are not claimed live deployments. Provider credentials, remote execution, and endpoint-side collection remain outside TraceIR’s core trust boundary.

## Case evidence contract

TraceIR checks both structure and meaning:

- JSON documents are validated against the bundled Draft 2020-12 schemas.
- Case IDs, evidence references, completeness, custody operations, and artifact categories are cross-checked.
- File sizes and SHA-256 digests are verified through `manifest.json`.
- The bundle digest covers the manifest’s hashed file entries.
- Verification records the final manifest digest and custody state.
- Optional archive export uses HMAC-SHA256 for shared-secret authenticity and integrity.

Detection ATT&CK tags are shown as **context only**. A detection tag is not promoted into evidence-supported attribution, and a derived process/network relationship does not establish maliciousness or compromise.

## Safe lab design

Use an isolated, snapshot-backed Windows lab with Sysmon and a separate analyst workstation. Optional Linux coverage can use exported osquery or auditd data. Keep lab networks private, use synthetic identities, review redaction before sharing, and do not execute malware or offensive payloads.

TraceIR is not an EDR, SIEM, malware sandbox, full Sigma execution engine, autonomous containment platform, legal forensic certification system, or production enterprise SOC deployment. It demonstrates the orchestration and evidence layer that can sit between detection systems and analysts.

## Quick start

```powershell
python -m pip install -e ".[dev]"
pytest
python -m traceir investigate --fixture fixtures/unified_incident.json --output .\out\sample
python -m traceir verify .\out\sample
python -m traceir validate-case .\out\sample
```

Generate and validate the public demonstrations:

```powershell
python scripts/generate_demo_cases.py
python scripts/generate_demo_cases.py --check
python scripts/check_public_privacy.py
```

Export an optional authenticated archive:

```powershell
Set-Content -NoNewline -Path .\hmac.key -Value "local-review-key"
python -m traceir export .\out\sample --output .\out\sample.zip --hmac-key-file .\hmac.key
python -m traceir verify-export .\out\sample.zip --hmac-key-file .\hmac.key
```

HMAC keys are supplied explicitly by the operator, never stored in a case package, read from environment variables, or logged by TraceIR.

## Validation

The repository validates:

- Python 3.11, 3.12, and 3.13 on Linux and Windows through GitHub Actions.
- Unit and integration tests, source compilation, and deterministic regeneration checks.
- Verification and schema/semantic validation for every committed public demo case.
- HMAC archive verification and tamper rejection on Linux and Windows.
- A lightweight public privacy guard for tracked public content.
- Static Pages deployment with the `/TraceIR/` project base path.

Run the complete local Python checks with:

```powershell
python -m compileall -q src scripts
pytest -v
python scripts/regenerate_sample.py --check
python scripts/generate_demo_cases.py --check
python scripts/check_public_privacy.py
```

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — runtime flow, trust boundaries, and extension points.
- [`THREAT_MODEL.md`](THREAT_MODEL.md) — assets, threats, mitigations, and residual risk.
- [`SECURITY.md`](SECURITY.md) — responsible security reporting and safe-use boundaries.
- [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md) — defensive lab and publication guidance.
- [`docs/VALIDATION.md`](docs/VALIDATION.md) — validation contract and failure semantics.

## License

TraceIR is released under the [Apache License 2.0](LICENSE).
