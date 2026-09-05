# TraceIR threat model

## Scope and assumptions

TraceIR is designed for an analyst processing alerts and endpoint evidence in an isolated defensive lab or an approved read-only workflow. It does not claim to protect a compromised analyst workstation, malicious Python dependencies, a dishonest trusted operator, or source telemetry that was already altered before ingestion.

## Assets

- endpoint evidence, alert context, and provenance;
- evidence completeness and failure diagnostics;
- case integrity, custody history, and analyst conclusions;
- privacy of account names, host identifiers, addresses, emails, and secrets;
- availability of partial evidence when a collector is unavailable.

## Threats and controls

| Threat | Control | Residual risk |
| --- | --- | --- |
| Command-like content in telemetry is executed | Inputs are data; built-in collection has no payload execution or arbitrary shell path | A future adapter could violate the boundary and requires independent review |
| Alert selects unrelated or excessive collection | Profile router creates a bounded `CollectionPlan` and executes only requested categories | Profiles and adapters still require governance |
| Missing event times create false chronology | Event time is nullable and status-coded; collection time is separate | Source clock drift and provider timestamp semantics remain limitations |
| Evidence is modified after collection | Canonical bytes, per-file SHA-256, size checks, bundle digest, and verification output | SHA-256 detects changes but is not non-repudiation |
| Manifest path escapes the case directory | Relative POSIX paths, traversal rejection, resolved containment, and symlink rejection | Filesystem permissions remain an operator responsibility |
| Collector returns empty data as a clean result | Typed errors, completeness states, and custody diagnostics | A faulty collector can still emit incorrect successful data |
| Derived relationship is mistaken for compromise | Findings state classification, evidence refs, basis, and limitations | Analysts can still over-interpret output |
| Private identity or secret is exported | Field-aware redaction, pseudonymization, and explicit sharing review | Redaction is heuristic and must be reviewed before publication |
| HTML/report injection | HTML escaping and local explorer text rendering | Evidence should still be treated as untrusted |
| Export archive is substituted | Optional operator-supplied HMAC sidecar verification | Key custody and distribution are external responsibilities |
| Derived index is treated as original evidence | SQLite is documented and implemented as a derived view | Operators must retain the original case package |

## Safe operating rules

Use snapshots and an isolated lab. Use synthetic telemetry or benign, approved defensive tests. Do not execute malware, offensive payloads, credential-dumping utilities, or persistence changes. Keep raw endpoint data private, redact before export, and treat `ERROR`, `UNAVAILABLE`, and `NOT_REQUESTED` as investigation gaps.

Before enabling a real endpoint adapter, review permissions, command/query construction, egress, authentication, retention, secret handling, fixture parity, failure injection, and independent validation of every host action.
