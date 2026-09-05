# TraceIR architecture

## Design goals

TraceIR prioritizes evidence provenance, reproducibility, explicit failure states, and safe extension points. Phase 1 has no network or host-execution capability; synthetic input is the only collection source.

## Components

Phase 2 adapters in `collectors/adapters.py` parse exported Sysmon XML, osquery JSONL, and auditd key/value text. They are intentionally source-file based; deployment-specific acquisition and authentication remain outside TraceIR.

Phase 3 provider integrations in `integrations.py` accept an injected `ReadOnlyTransport`; this keeps credentials, network clients, query execution, and provider-specific authentication outside the core. Phase 4 `EvidenceIndex` stores a derived SQLite view. Phase 5 `correlation.py` joins evidence by stable identifiers and labels results as observed correlations, not attribution.

- `models/` defines versioned alert, artifact, incident, timeline, and manifest contracts.
- `collectors/base.py` defines `BaseCollector`, `CollectionContext`, category names, and the registry. Enterprise adapter stubs fail closed until a later phase.
- `collectors/synthetic.py` reads deterministic records from JSON fixtures and applies privacy redaction.
- `collectors/redact.py` removes or pseudonymizes IP addresses, usernames, hostnames, and credential-like values before evidence is written.
- `timeline/builder.py` converts alert and artifact records into a stable UTC-ordered timeline.
- `generator/bundle.py` writes canonical JSON, SHA-256 manifests, and reports. `generator/reporter.py` emits Markdown and escaped self-contained HTML.
- `pipeline.py` owns orchestration and converts unexpected collector exceptions into explicit error artifacts.

## Trust boundaries

Untrusted alert and telemetry input is parsed as data. It cannot select executable commands or network destinations. The pipeline writes only beneath the caller-selected output directory. Reports are generated from escaped values. Future adapters must preserve the same boundary and must not receive raw credentials or uncontrolled shell input.

## Evidence lifecycle

1. Intake validates the alert and normalizes timestamps to UTC.
2. Collectors receive an immutable context and return a typed artifact.
3. Each artifact records provenance and status, including failure reasons.
4. Timeline events are sorted by UTC time, then category and stable record identity.
5. Bundle generation serializes artifacts canonically and hashes exact bytes.
6. Verification recomputes every digest and the bundle digest without trusting report content.

Future SQLite/JSONL indexing must remain a derived view of the immutable bundle, not a replacement for the manifest-backed case package.
