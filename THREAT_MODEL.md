# TraceIR threat model

## Scope

This model covers a local analyst running TraceIR against an alert and endpoint telemetry. Phase 1 uses only benign synthetic fixtures; Phase 2 parses exported Sysmon, osquery, and auditd files without executing endpoint commands; Phases 3–5 add injected read-only provider transports, local indexing, and deterministic correlation. It does not claim protection against a compromised collection host, a malicious Python runtime, or a trusted analyst intentionally altering files after generation.

## Assets

- forensic records and their provenance;
- alert context and analyst conclusions;
- SHA-256 manifest and bundle identity;
- privacy of usernames, hostnames, addresses, and credential-like strings;
- availability of partial evidence when one collector fails.

## Threats and controls

| Threat | Control | Residual risk |
| --- | --- | --- |
| Input contains command-like or malicious text | Treat input as data; no shell/network execution in Phase 1 | Future adapters must preserve this invariant |
| Evidence is modified after collection | Canonical serialization and SHA-256 manifest verification | Hashes do not provide non-repudiation; signing is future work |
| Collector silently returns no evidence | Typed status and explicit error artifact | A faulty collector can still return incorrect successful data |
| PII leaks into a case bundle | Recursive redaction and synthetic fixtures | Redaction is heuristic; review before external sharing |
| Time ordering is misleading | UTC normalization and deterministic tie-breaking | Source clock drift is not corrected |
| Report content causes HTML injection | HTML escaping and static report generation | Analysts must still treat rendered evidence as untrusted |
| Adapter exfiltrates telemetry | Explicit future adapter boundary, least privilege, no network in Phase 1 | Deployment controls are required in later phases |
| Provider query returns excessive data | Adapter enforces a bounded result limit and fails closed | Provider-side limits and rate limiting are still required |
| Derived index is mistaken for source evidence | SQLite is documented as a derived view; original bundle manifest remains authoritative | Analysts must preserve the original bundle |

## Safe operating rules

Use an isolated, snapshot-backed lab. Never run malware or offensive payloads for TraceIR demonstrations. Prefer synthetic records or established benign defensive test events. Keep raw endpoint telemetry private, redact before export, and verify the manifest after copying a bundle. Treat an `error` artifact as an investigation gap, not as proof that the activity was absent.

## Future security gates

Before enabling real endpoint adapters: authentication and authorization review, read-only permissions, egress allowlisting, retention policy, secret scanning, fixture parity tests, failure-injection tests, and an independent review of every command or query adapter.
