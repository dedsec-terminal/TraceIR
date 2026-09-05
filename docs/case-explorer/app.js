(() => {
  "use strict";
  // The Pages workflow stages this app at _site/case-explorer and the sample
  // at _site/examples/sample-incident.
  const base = "../examples/sample-incident/";
  const $ = (id) => document.getElementById(id);
  const text = (value, fallback = "—") => value === null || value === undefined || value === "" ? fallback : String(value);
  const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); };
  async function loadJson(name) {
    const response = await fetch(base + name, { cache: "no-store" });
    if (!response.ok) throw new Error(`${name} could not be loaded (${response.status})`);
    return response.json();
  }
  function card(label, value) { const item = document.createElement("div"); item.className = "card"; const caption = document.createElement("span"); caption.className = "label"; caption.textContent = label; const content = document.createElement("strong"); content.className = "value"; content.textContent = text(value); item.append(caption, content); return item; }
  function render(data) {
    const { incident, timeline, findings, completeness, verification } = data;
    const banner = $("case-banner");
    banner.hidden = incident.case_mode !== "synthetic";
    banner.textContent = "SYNTHETIC DEMONSTRATION CASE — Malicious intent is not established. ATT&CK context describes detection/behavior context, not attribution.";
    clear($("summary")); [card("Incident", incident.incident_id), card("Host", incident.host_id), card("Profile", incident.profile_id), card("Case status", incident.status), card("Timeline events", timeline.total_events), card("Bundle completeness", completeness.status), card("Case integrity", verification.verified ? "VERIFIED" : "NOT VERIFIED")].forEach((node) => $("summary").append(node));
    $("case-subtitle").textContent = `${text(incident.alert?.title)} · generated ${text(incident.created_at_utc)}`;
    clear($("completeness")); Object.entries(completeness.category_status || completeness.categories || {}).forEach(([category, item]) => { const node = document.createElement("div"); node.className = `status ${String(item.status).toLowerCase()}`; const name = document.createElement("strong"); name.textContent = category; const detail = document.createElement("span"); detail.textContent = `${text(item.status)} · ${text(item.reason)}`; node.append(name, detail); $("completeness").append(node); });
    clear($("findings")); if (!findings.length) { const empty = document.createElement("p"); empty.className = "empty"; empty.textContent = "No derived findings were produced."; $("findings").append(empty); } else findings.forEach((finding) => { const node = document.createElement("article"); node.className = "finding"; const title = document.createElement("h3"); title.textContent = `${text(finding.title)} · ${text(finding.severity)}`; const basis = document.createElement("p"); basis.textContent = `Basis: ${(finding.basis || []).join("; ")}`; const context = document.createElement("p"); context.textContent = `ATT&CK context: ${(finding.attack_context || []).map((item) => `${text(item.technique)} (${text(item.support)})`).join("; ") || "None"}`; const limits = document.createElement("p"); limits.textContent = `Limitations: ${(finding.limitations || []).join("; ")}`; node.append(title, basis, context, limits); $("findings").append(node); });
    clear($("timeline")); (timeline.events || []).forEach((event) => { const row = document.createElement("tr"); [event.timestamp_utc || "UNTIMED EVIDENCE", event.category, event.event_type, event.severity, event.summary].forEach((value) => { const cell = document.createElement("td"); cell.textContent = text(value); row.append(cell); }); $("timeline").append(row); });
  }
  async function refresh() { $("error").hidden = true; try { const [incident, timeline, findings, completeness, verification] = await Promise.all(["incident.json", "timeline.json", "findings.json", "completeness.json", "verification.json"].map(loadJson)); render({ incident, timeline, findings, completeness, verification }); } catch (error) { $("error").textContent = `Case loading failed: ${error.message}`; $("error").hidden = false; } }
  $("reload").addEventListener("click", refresh); refresh();
})();
