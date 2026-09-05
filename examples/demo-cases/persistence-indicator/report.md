# TraceIR Incident Investigation Report
> **SYNTHETIC DEMONSTRATION CASE**
> Malicious intent is not established. ATT&CK context describes detection/behavior context, not attribution.

**Incident ID**: `INC-DEMO-PERSIST-001`<br>
**Host Target**: `CORP-WS-117`<br>
**Investigation Timestamp (UTC)**: `2026-09-06T11:20:00Z`<br>
**Triage Status**: `INVESTIGATING`<br>
**Severity**: `MEDIUM`

---

## 1. Executive Summary
An automated forensic evidence collection cycle was executed for host `CORP-WS-117` triggered by alert **"Persistence Indicator Investigation"**.
TraceIR safely collected forensic artifacts across **3 discrete telemetry categories**, reconstructed an evidence timeline containing **4 events**, and generated an integrity-verified incident bundle.

- **Primary Alert**: Persistence Indicator Investigation
- **Summary**: Synthetic scheduled-task telemetry was observed and routed to a data-only persistence investigation.
- **Timeline Window**: `2026-09-06T11:04:52Z` through `2026-09-06T11:05:00Z`

---

## 2. Alert & Detection Context
- **Alert ID**: `ALR-DEMO-PERSIST-001`
- **Trigger Timestamp**: `2026-09-06T11:05:00Z`
- **Host ID**: `CORP-WS-117`

### Detection Rule Metadata (Sigma-Style)
- **Rule ID**: `sigma-persistence-indicator-synthetic-001`
- **Rule Title**: Synthetic Scheduled Task Persistence Indicator
- **Level**: `MEDIUM`
- **Status**: `experimental`
- **MITRE ATT&CK Tags**: `attack.persistence`, `attack.t1053.005`
- **Author**: Swaraj Singh
- **Rule Description**: Synthetic data-only detection metadata for a scheduled-task persistence indicator.

#### References
- https://attack.mitre.org/techniques/T1053/005/

#### ATT&CK Context
Detection context only: `T1053.005`


---

## 3. Evidence Collection Integrity & Health
Collector outcomes are surfaced explicitly below and cannot silently masquerade as successful evidence:

| Forensic Category | Collector Name | Status | Record Count | Error Details |
| :--- | :--- | :--- | :--- | :--- |
| `persistence` | `synthetic_local_collector` | ✅ SUCCESS | 1 | — |
| `process_tree` | `synthetic_local_collector` | ✅ SUCCESS | 1 | — |
| `event_logs` | `synthetic_local_collector` | ✅ SUCCESS | 1 | — |

---

## 4. Chronological Incident Timeline
Events are strictly ordered in UTC and normalized across all available telemetry feeds:

| Timestamp (UTC) | Category | Event Type | Severity | Event Summary |
| :--- | :--- | :--- | :--- | :--- |
| `2026-09-06T11:04:52Z` | `event_logs` | `scheduled_task_observed` | `MEDIUM` | Event log record observed: Microsoft-Windows-TaskScheduler/106 |
| `2026-09-06T11:04:52Z` | `persistence` | `scheduled_task_observed` | `MEDIUM` | Persistence evidence observed: ScheduledTask |
| `2026-09-06T11:04:52Z` | `process_tree` | `process_spawned` | `INFO` | Process observed: C:\Windows\System32\schtasks.exe |
| `2026-09-06T11:05:00Z` | `alert` | `alert_triggered` | `MEDIUM` | Alert triggered: Persistence Indicator Investigation |

---

## 5. Findings Requiring Analyst Review
- **Synthetic persistence telemetry requires analyst review** (`medium`) — classification: `observed`; evidence: persist-001; limitations: No persistence action was performed on the actual machine.; An observed persistence indicator does not establish execution, maliciousness, or compromise.; Detection ATT&CK context is inherited from the triggering rule; this derived relationship does not independently establish the technique.; ATT&CK context: T1053.005 (context_only)

Finding ATT&CK mappings are evidence-aware. Detection context is not presented as independently supported by a derived relationship.

## 6. Analyst Review Notes
1. Validate each relationship against the source endpoint and detection-provider context before making a disposition.
2. Treat `PARTIAL`, `ERROR`, `UNAVAILABLE`, and `NOT_REQUESTED` collection states as investigation limitations, not clean results.
3. Preserve the manifest, custody log, and original provider references with the case record.
4. This bundle is synthetic/read-only lab evidence unless the case metadata explicitly identifies an approved endpoint source.
