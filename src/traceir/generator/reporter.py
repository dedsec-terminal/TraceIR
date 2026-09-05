"""
Report generators for TraceIR.
Emits comprehensive Markdown and self-contained HTML analyst reports.
"""

from __future__ import annotations

import html
from typing import Any
from traceir.models.incident import IncidentRecord
from traceir.models.timeline import Timeline


def generate_markdown_report(incident: IncidentRecord, timeline: Timeline) -> str:
    """Generate professional Markdown analyst report."""
    alert = incident.alert
    det = alert.detection_metadata
    detection_context = tuple(incident.collection_plan.get("detection_attack_context", ()))
    case_banner = (
        "> **SYNTHETIC DEMONSTRATION CASE**\n> Malicious intent is not established. ATT&CK context describes detection/behavior context, not attribution.\n"
        if incident.case_mode == "synthetic" else ""
    )

    det_section = ""
    if det:
        tags_str = ", ".join(f"`{t}`" for t in det.tags) if det.tags else "None"
        refs_str = "\n".join(f"- {r}" for r in det.references) if det.references else "None"
        det_section = f"""
### Detection Rule Metadata (Sigma-Style)
- **Rule ID**: `{det.rule_id}`
- **Rule Title**: {det.rule_title}
- **Level**: `{det.level.upper()}`
- **Status**: `{det.status}`
- **MITRE ATT&CK Tags**: {tags_str}
- **Author**: {det.author}
- **Rule Description**: {det.description}

#### References
{refs_str}

#### ATT&CK Context
Detection context only: {', '.join(f'`{technique}`' for technique in detection_context) or 'None'}
"""

    # Collector Health Table
    health_rows = []
    for h in incident.collector_health:
        status_badge = "✅ SUCCESS" if h.status == "success" else f"❌ {h.status.upper()}"
        err = f"`{h.error_message}`" if h.error_message else "—"
        health_rows.append(
            f"| `{h.category}` | `{h.collector}` | {status_badge} | {h.record_count} | {err} |"
        )
    health_table = "\n".join(health_rows)

    # Timeline Table
    timeline_rows = []
    for evt in timeline.events:
        sev_badge = evt.severity.upper()
        event_time = evt.timestamp_utc or "UNTIMED EVIDENCE"
        timeline_rows.append(
            f"| `{event_time}` | `{evt.category}` | `{evt.event_type}` | `{sev_badge}` | {evt.summary} |"
        )
    timeline_table = "\n".join(timeline_rows)
    finding_rows = []
    for finding in incident.findings:
        attack_context = getattr(finding, "attack_context", ())
        context_text = ", ".join(
            f"{item.get('technique')} ({item.get('support')})" for item in attack_context
        ) or "None"
        finding_rows.append(
            f"- **{getattr(finding, 'title', 'Finding')}** (`{getattr(finding, 'severity', 'info')}`) — "
            f"classification: `{getattr(finding, 'classification', 'derived')}`; "
            f"evidence: {', '.join(getattr(finding, 'evidence_refs', ())) or 'none'}; "
            f"limitations: {'; '.join(getattr(finding, 'limitations', ())) or 'none'}; "
            f"ATT&CK context: {context_text}"
        )
    findings_section = "\n".join(finding_rows) or "No derived findings were produced."
    category_count = len(incident.collection_plan.get("expected_categories", ())) or len(incident.collector_health)

    md = f"""# TraceIR Incident Investigation Report
{case_banner}
**Incident ID**: `{incident.incident_id}`<br>
**Host Target**: `{incident.host_id}`<br>
**Investigation Timestamp (UTC)**: `{incident.created_at_utc}`<br>
**Triage Status**: `{incident.status.upper()}`<br>
**Severity**: `{alert.severity.upper()}`

---

## 1. Executive Summary
An automated forensic evidence collection cycle was executed for host `{incident.host_id}` triggered by alert **"{alert.title}"**.
TraceIR safely collected forensic artifacts across **{category_count} discrete telemetry categories**, reconstructed an evidence timeline containing **{timeline.total_events} events**, and generated an integrity-verified incident bundle.

- **Primary Alert**: {alert.title}
- **Summary**: {alert.summary}
- **Timeline Window**: `{timeline.start_time_utc or "N/A"}` through `{timeline.end_time_utc or "N/A"}`

---

## 2. Alert & Detection Context
- **Alert ID**: `{alert.alert_id}`
- **Trigger Timestamp**: `{alert.timestamp_utc}`
- **Host ID**: `{alert.host_id}`
{det_section}

---

## 3. Evidence Collection Integrity & Health
Collector outcomes are surfaced explicitly below and cannot silently masquerade as successful evidence:

| Forensic Category | Collector Name | Status | Record Count | Error Details |
| :--- | :--- | :--- | :--- | :--- |
{health_table}

---

## 4. Chronological Incident Timeline
Events are strictly ordered in UTC and normalized across all available telemetry feeds:

| Timestamp (UTC) | Category | Event Type | Severity | Event Summary |
| :--- | :--- | :--- | :--- | :--- |
{timeline_table}

---

## 5. Findings Requiring Analyst Review
{findings_section}

Finding ATT&CK mappings are evidence-aware. Detection context is not presented as independently supported by a derived relationship.

## 6. Analyst Review Notes
1. Validate each relationship against the source endpoint and detection-provider context before making a disposition.
2. Treat `PARTIAL`, `ERROR`, `UNAVAILABLE`, and `NOT_REQUESTED` collection states as investigation limitations, not clean results.
3. Preserve the manifest, custody log, and original provider references with the case record.
4. This bundle is synthetic/read-only lab evidence unless the case metadata explicitly identifies an approved endpoint source.
"""
    return md.strip() + "\n"


def generate_html_report(incident: IncidentRecord, timeline: Timeline) -> str:
    """Generate self-contained, air-gap safe HTML analyst report."""
    alert = incident.alert
    det = alert.detection_metadata
    detection_context = tuple(incident.collection_plan.get("detection_attack_context", ()))
    case_banner_html = (
        '<div class="case-banner"><strong>SYNTHETIC DEMONSTRATION CASE</strong><br>'
        'Malicious intent is not established. ATT&amp;CK context describes detection/behavior context, not attribution.</div>'
        if incident.case_mode == "synthetic" else ""
    )

    det_html = ""
    if det:
        tags_badges = "".join(f'<span class="badge badge-tag">{html.escape(t)}</span>' for t in det.tags)
        det_html = f"""
        <div class="card">
            <h3>Detection Rule Metadata (Sigma-Style)</h3>
            <div class="grid-2">
                <div><strong>Rule ID:</strong> <code>{html.escape(det.rule_id)}</code></div>
                <div><strong>Rule Title:</strong> {html.escape(det.rule_title)}</div>
                <div><strong>Level:</strong> <span class="badge badge-{det.level.lower()}">{det.level.upper()}</span></div>
                <div><strong>Status:</strong> {html.escape(det.status)}</div>
                <div><strong>Author:</strong> {html.escape(det.author)}</div>
                <div><strong>Rule Date:</strong> {html.escape(det.date)}</div>
            </div>
            <p style="margin-top: 10px;"><strong>Description:</strong> {html.escape(det.description)}</p>
            <div style="margin-top: 10px;"><strong>ATT&CK Tags:</strong> {tags_badges}</div>
            <p><strong>Detection ATT&amp;CK context:</strong> {html.escape(', '.join(detection_context) or 'None')} (context only)</p>
        </div>
        """

    collector_rows = []
    for h in incident.collector_health:
        st_class = "status-success" if h.status == "success" else "status-error"
        st_label = "SUCCESS" if h.status == "success" else h.status.upper()
        err = html.escape(h.error_message) if h.error_message else "&mdash;"
        collector_rows.append(f"""
        <tr>
            <td><code>{html.escape(h.category)}</code></td>
            <td><code>{html.escape(h.collector)}</code></td>
            <td><span class="status-pill {st_class}">{st_label}</span></td>
            <td style="text-align: right;">{h.record_count}</td>
            <td class="err-cell">{err}</td>
        </tr>
        """)
    collector_table_body = "\n".join(collector_rows)

    timeline_rows = []
    for evt in timeline.events:
        sev_class = f"badge-{evt.severity.lower()}"
        event_time = evt.timestamp_utc or "UNTIMED EVIDENCE"
        timeline_rows.append(f"""
        <tr>
            <td class="ts-cell"><code>{html.escape(event_time)}</code><small>{html.escape(evt.event_time_status)}</small></td>
            <td><code>{html.escape(evt.category)}</code></td>
            <td><span class="badge badge-tag">{html.escape(evt.event_type)}</span></td>
            <td><span class="badge {sev_class}">{html.escape(evt.severity.upper())}</span></td>
            <td>{html.escape(evt.summary)}</td>
        </tr>
        """)
    timeline_table_body = "\n".join(timeline_rows)
    finding_items = []
    for finding in incident.findings:
        attack_context = getattr(finding, "attack_context", ())
        context_text = ", ".join(
            f"{item.get('technique')} ({item.get('support')})" for item in attack_context
        ) or "none"
        finding_items.append(
            f"<li><strong>{html.escape(getattr(finding, 'title', 'Finding'))}</strong> "
            f"<span class=\"badge badge-{html.escape(getattr(finding, 'severity', 'info'))}\">{html.escape(getattr(finding, 'severity', 'info').upper())}</span> "
            f"<br>Evidence: {html.escape(', '.join(getattr(finding, 'evidence_refs', ())) or 'none')} "
            f"<br>ATT&amp;CK context: {html.escape(context_text)} "
            f"<br><small>Limitations: {html.escape('; '.join(getattr(finding, 'limitations', ())) or 'none')}</small></li>"
        )
    finding_html = "".join(finding_items) or "<li>No derived findings were produced.</li>"

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TraceIR Report - {html.escape(incident.incident_id)}</title>
    <style>
        :root {{
            --bg-primary: #0b0f19;
            --bg-card: #151d30;
            --bg-table-alt: #1c2640;
            --border-color: #2b395b;
            --text-main: #e2e8f0;
            --text-muted: #94a3b8;
            --accent-cyan: #38bdf8;
            --accent-blue: #3b82f6;
            --accent-green: #10b981;
            --accent-red: #ef4444;
            --accent-orange: #f97316;
            --font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif, "Apple Color Emoji", "Segoe UI Emoji";
        }}
        body {{
            background-color: var(--bg-primary);
            color: var(--text-main);
            font-family: var(--font-family);
            margin: 0;
            padding: 30px 20px;
            line-height: 1.5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        .header {{
            background: linear-gradient(135deg, #111827 0%, #1e293b 100%);
            border: 1px solid var(--border-color);
            border-left: 6px solid var(--accent-cyan);
            border-radius: 8px;
            padding: 24px;
            margin-bottom: 24px;
        }}
        h1, h2, h3, h4 {{
            margin-top: 0;
            color: #f8fafc;
        }}
        .header h1 {{
            margin-bottom: 8px;
            font-size: 26px;
            display: flex;
            align-items: center;
            gap: 12px;
        }}
        .meta-strip {{
            display: flex;
            flex-wrap: wrap;
            gap: 18px;
            margin-top: 14px;
            color: var(--text-muted);
            font-size: 14px;
        }}
        .meta-strip strong {{
            color: var(--text-main);
        }}
        .card {{
            background-color: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 24px;
        }}
        .grid-2 {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 12px;
        }}
        code {{
            background: #090d16;
            padding: 2px 6px;
            border-radius: 4px;
            font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, Courier, monospace;
            font-size: 13px;
            color: #7dd3fc;
        }}
        .status-pill {{
            padding: 3px 8px;
            border-radius: 9999px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
        }}
        .status-success {{
            background-color: rgba(16, 185, 129, 0.2);
            color: #34d399;
            border: 1px solid #059669;
        }}
        .status-error {{
            background-color: rgba(239, 68, 68, 0.2);
            color: #f87171;
            border: 1px solid #dc2626;
        }}
        .badge {{
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 600;
            display: inline-block;
        }}
        .badge-critical {{ background: #dc2626; color: #fff; }}
        .badge-high {{ background: #ea580c; color: #fff; }}
        .badge-medium {{ background: #d97706; color: #fff; }}
        .badge-low {{ background: #2563eb; color: #fff; }}
        .badge-info {{ background: #475569; color: #fff; }}
        .badge-tag {{ background: #1e293b; color: #94a3b8; border: 1px solid #334155; margin-right: 4px; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
            margin-top: 12px;
        }}
        th, td {{
            padding: 10px 12px;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
        }}
        th {{
            background-color: #0f172a;
            color: var(--text-muted);
            font-weight: 600;
            text-transform: uppercase;
            font-size: 11px;
            letter-spacing: 0.05em;
        }}
        tr:hover {{
            background-color: rgba(56, 189, 248, 0.04);
        }}
        .ts-cell {{
            white-space: nowrap;
        }}
        .err-cell {{
            color: #fca5a5;
            font-size: 12px;
        }}
        .case-banner {{
            background: rgba(249, 115, 22, 0.16);
            border: 1px solid #f97316;
            color: #fed7aa;
            border-radius: 8px;
            padding: 12px 16px;
            margin-bottom: 24px;
        }}
    </style>
</head>
<body>
    <div class="container">
        {case_banner_html}
        <div class="header">
            <h1>
                <span>TraceIR Defensive Forensics Report</span>
                <span class="badge badge-{alert.severity.lower()}">{alert.severity.upper()}</span>
            </h1>
            <div>{html.escape(alert.title)}</div>
            <div class="meta-strip">
                <div>Incident ID: <strong><code>{html.escape(incident.incident_id)}</code></strong></div>
                <div>Host: <strong><code>{html.escape(incident.host_id)}</code></strong></div>
                <div>Generated: <strong><code>{html.escape(incident.created_at_utc)}</code></strong></div>
                <div>Status: <strong>{html.escape(incident.status.upper())}</strong></div>
            </div>
        </div>

        <div class="card">
            <h3>Executive Summary</h3>
            <p>{html.escape(alert.summary)}</p>
            <div class="meta-strip">
                <div>Total Timeline Events: <strong>{timeline.total_events}</strong></div>
                <div>Timeline Span: <strong><code>{html.escape(timeline.start_time_utc or "N/A")}</code></strong> &rarr; <strong><code>{html.escape(timeline.end_time_utc or "N/A")}</code></strong></div>
            </div>
        </div>

        {det_html}

        <div class="card">
            <h3>Forensic Collection Integrity & Health</h3>
            <table>
                <thead>
                    <tr>
                        <th>Category</th>
                        <th>Collector Source</th>
                        <th>Status</th>
                        <th style="text-align: right;">Records</th>
                        <th>Error Diagnostic</th>
                    </tr>
                </thead>
                <tbody>
                    {collector_table_body}
                </tbody>
            </table>
        </div>

        <div class="card">
            <h3>Reconstructed Incident Timeline (UTC)</h3>
            <table>
                <thead>
                    <tr>
                        <th>Timestamp (UTC)</th>
                        <th>Category</th>
                        <th>Type</th>
                        <th>Severity</th>
                        <th>Event Summary</th>
                    </tr>
                </thead>
                <tbody>
                    {timeline_table_body}
                </tbody>
            </table>
        </div>

        <div class="card">
            <h3>Findings Requiring Analyst Review</h3>
            <ul>{finding_html}</ul>
            <p>Detection ATT&amp;CK context is not presented as independently supported by a derived relationship.</p>
        </div>
    </div>
</body>
</html>
"""
    return "\n".join(line.rstrip() for line in html_content.strip().splitlines()) + "\n"
