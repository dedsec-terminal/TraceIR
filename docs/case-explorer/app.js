(() => {
  "use strict";

  const catalogPath = "../examples/demo-cases/catalog.json";
  const defaultSlug = "powershell-network";
  // Legacy sample contract retained for downstream tooling; demo cases are the active source.
  // const base = "../examples/sample-incident/";
  const $ = (selector, root = document) => root.querySelector(selector);
  const text = (value, fallback = "—") => value === null || value === undefined || value === "" ? fallback : String(value);
  const clear = (element) => { while (element.firstChild) element.removeChild(element.firstChild); };
  const make = (tag, className, value) => {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (value !== undefined) element.textContent = text(value);
    return element;
  };
  const unique = (values) => [...new Set(values.filter(Boolean))];

  let catalog = [];

  function selectedSlug() {
    const query = new URLSearchParams(window.location.search).get("case");
    const hash = new URLSearchParams(window.location.hash.replace(/^#/, "")).get("case");
    const requested = query || hash || defaultSlug;
    return catalog.some((item) => item.slug === requested) ? requested : defaultSlug;
  }

  async function loadJson(path) {
    const response = await fetch(path, { cache: "no-store" });
    if (!response.ok) throw new Error(`${path} could not be loaded (${response.status})`);
    return response.json();
  }

  async function loadCase(slug) {
    const base = `../examples/demo-cases/${encodeURIComponent(slug)}/`;
    const [incident, timeline, findings, completeness, manifest, verification, custodyText] = await Promise.all([
      "incident.json", "timeline.json", "findings.json", "completeness.json", "manifest.json", "verification.json", "custody.jsonl",
    ].map(async (name) => {
      if (name === "custody.jsonl") {
        const response = await fetch(base + name, { cache: "no-store" });
        if (!response.ok) throw new Error(`${name} could not be loaded (${response.status})`);
        return response.text();
      }
      return loadJson(base + name);
    }));
    const evidenceFiles = Array.isArray(incident.evidence_files) ? incident.evidence_files : [];
    const artifacts = await Promise.all(evidenceFiles.map((name) => loadJson(base + name)));
    const custody = custodyText.split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
    return { incident, timeline, findings, completeness, manifest, verification, custody, artifacts };
  }

  function addDefinition(parent, label, value, accent = false) {
    const row = make("div", "definition-line");
    row.append(make("span", null, label), make("strong", accent ? "accent" : null, value));
    parent.append(row);
  }

  function addChipGroup(parent, title, values, className) {
    const group = make("div", "plan-group");
    group.append(make("p", "plan-title", title));
    const chips = make("div", "plan-chips");
    (values || []).forEach((value) => chips.append(make("span", `plan-chip ${className || ""}`, value)));
    if (!values || values.length === 0) chips.append(make("span", "plan-chip not-requested", "none"));
    group.append(chips);
    parent.append(group);
  }

  function renderStatuses(incident, verification, completeness) {
    const target = $("#case-statuses");
    clear(target);
    const values = [
      ["SEVERITY", text(incident.alert?.severity).toUpperCase(), "context"],
      ["CASE STATUS", text(incident.status).toUpperCase(), incident.status === "partial" ? "partial" : "complete"],
      ["COMPLETENESS", text(completeness.status).toUpperCase(), completeness.status === "COMPLETE" ? "complete" : "partial"],
      ["INTEGRITY", verification.verified === true ? "VERIFIED" : "FAILED", verification.verified === true ? "verified" : "failed"],
    ];
    values.forEach(([label, value, status]) => {
      const card = make("div", `status-card ${status}`);
      card.append(make("span", null, label), make("strong", null, value));
      target.append(card);
    });
  }

  function renderPath(incident, timeline, verification) {
    const target = $("#path-steps");
    clear(target);
    const plan = incident.collection_plan || {};
    const steps = [
      ["01", "Alert", incident.alert?.alert_id],
      ["02", "Profile", incident.profile_id],
      ["03", "Collectors", `${(plan.requested_collectors || []).length} bounded categories`],
      ["04", "Normalized events", `${text(timeline.total_events, "0")} shared events`],
      ["05", "Verified case", verification.verified === true ? "SHA-256 + custody" : "verification failed"],
    ];
    steps.forEach(([number, label, detail], index) => {
      const step = make("div", `path-step ${index === steps.length - 1 ? "active" : ""}`);
      step.append(make("span", null, number), make("strong", null, label), make("small", null, detail));
      target.append(step);
    });
  }

  function renderDetection(incident) {
    const target = $("#detection-context");
    clear(target);
    const detection = incident.alert?.detection_metadata || {};
    addDefinition(target, "Rule ID", detection.rule_id || "No rule metadata");
    addDefinition(target, "Rule title", detection.rule_title || "—");
    addDefinition(target, "Route", incident.profile_id || "—", true);
    addDefinition(target, "Level", detection.level || incident.alert?.severity || "—");
    if (detection.description) addDefinition(target, "Description", detection.description);
    const tags = make("div", "definition-line");
    tags.append(make("span", null, "ATT&CK tags"));
    const tagList = make("div", "tag-list");
    (detection.tags || []).forEach((tag) => tagList.append(make("span", "tag", tag)));
    if (!tagList.childElementCount) tagList.append(make("span", "empty-state", "None recorded"));
    tags.append(tagList);
    target.append(tags);
  }

  function renderPlan(incident) {
    const target = $("#collection-plan");
    clear(target);
    const plan = incident.collection_plan || {};
    addDefinition(target, "Window", `−${text(plan.before_seconds, "0")}s / +${text(plan.after_seconds, "0")}s`);
    addChipGroup(target, "Required", plan.required_collectors, "required");
    addChipGroup(target, "Optional", plan.optional_collectors, "optional");
    const expected = (plan.expected_categories || []).filter((item) => !(plan.requested_collectors || []).includes(item));
    addChipGroup(target, "Expected but not requested", expected, "not-requested");
  }

  function renderCompleteness(incident, completeness) {
    const target = $("#completeness");
    clear(target);
    const categories = completeness.category_status || completeness.categories || {};
    Object.entries(categories).forEach(([category, item]) => {
      const status = String(item?.status || "UNKNOWN").toLowerCase();
      const cell = make("div", `complete-cell ${status}`);
      cell.append(make("strong", null, category.replaceAll("_", " ")));
      cell.append(make("b", null, text(item?.status).toUpperCase()));
      cell.append(make("small", null, item?.reason || "No reason recorded"));
      target.append(cell);
    });
    const health = $("#health");
    clear(health);
    const header = make("div", "health-row head");
    ["Category", "Collector", "Status", "Records"].forEach((value) => header.append(make("span", null, value)));
    health.append(header);
    (incident.collector_health || []).forEach((item) => {
      const row = make("div", "health-row");
      row.append(make("span", null, item.category), make("span", null, item.collector));
      row.append(make("span", `health-status ${String(item.status).toLowerCase()}`, text(item.status).toUpperCase()));
      row.append(make("span", null, item.record_count));
      health.append(row);
    });
  }

  function artifactRecords(artifacts, category) {
    const artifact = artifacts.find((item) => item?.provenance?.category === category);
    return Array.isArray(artifact?.records) ? artifact.records : [];
  }

  function processDepth(record, records) {
    const byPid = new Map(records.filter((item) => item?.pid !== undefined).map((item) => [String(item.pid), item]));
    let depth = 0;
    let parent = record?.ppid;
    const visited = new Set();
    while (parent !== undefined && parent !== null && byPid.has(String(parent)) && !visited.has(String(parent)) && depth < 8) {
      visited.add(String(parent));
      depth += 1;
      parent = byPid.get(String(parent))?.ppid;
    }
    return depth;
  }

  function renderProcessTree(artifacts) {
    const target = $("#process-tree");
    clear(target);
    const records = artifactRecords(artifacts, "process_tree");
    if (!records.length) { target.append(make("p", "empty-state", "No process evidence was available.")); return; }
    records.forEach((record) => {
      const node = make("div", "process-node");
      node.style.setProperty("--indent", `${processDepth(record, records) * 18}px`);
      const branch = make("span", "process-branch", processDepth(record, records) ? "└" : "•");
      const content = make("div");
      const image = record.image || record.process_name || "unknown process";
      content.append(make("strong", null, image), make("small", null, `PID ${text(record.pid)} · PPID ${text(record.ppid)} · ${text(record.user || record.username, "identity unavailable")}`));
      node.append(branch, content, make("em", null, text(record.event_id)));
      target.append(node);
    });
  }

  function eventMap(timeline) {
    return new Map((timeline.events || []).map((event) => [event.event_id, event]));
  }

  function renderCorrelation(findings, timeline) {
    const target = $("#correlation");
    clear(target);
    const finding = findings.find((item) => item.classification === "derived" && Array.isArray(item.evidence_refs) && item.evidence_refs.length >= 2);
    if (!finding) { target.append(make("p", "empty-state", "No process/network relationship was derived in this case.")); return; }
    const events = eventMap(timeline);
    const first = events.get(finding.evidence_refs[0]);
    const second = events.get(finding.evidence_refs[1]);
    [["PROCESS EVENT", first], ["RELATED EVIDENCE", second]].forEach(([label, event]) => {
      const card = make("div", "corr-event");
      card.append(make("span", "corr-label", label));
      const content = make("div");
      content.append(make("strong", null, event ? `${event.category} / ${event.event_type}` : "Referenced event"), make("small", null, event ? `${event.event_id} · ${event.summary}` : finding.evidence_refs.join(" · ")));
      card.append(content);
      target.append(card);
      if (label === "PROCESS EVENT") target.append(make("div", "corr-join", (finding.basis || []).join(" · ")));
    });
    target.append(make("p", "corr-limit", (finding.limitations || ["Derived relationship requires analyst review."])[0]));
  }

  function renderTimeline(timeline) {
    const target = $("#timeline");
    clear(target);
    (timeline.events || []).forEach((event) => {
      const item = make("li", "timeline-item");
      const time = make("time", `timeline-time ${event.timestamp_utc ? "" : "untimed"}`, event.timestamp_utc || "UNTIMED EVIDENCE");
      if (event.timestamp_utc) time.dateTime = event.timestamp_utc;
      item.append(time, make("span", "timeline-meta", `${event.category} · ${event.event_time_status}`));
      const content = make("div", "timeline-content");
      content.append(make("strong", null, event.event_type), make("p", null, event.summary), make("small", null, `${event.event_id} · source ${event.source_collector}`));
      item.append(content);
      target.append(item);
    });
    $("#timeline-note").textContent = `${text(timeline.total_events, "0")} events · timed evidence is chronological; untimed evidence remains explicitly unavailable.`;
  }

  function renderFindings(findings) {
    const target = $("#findings");
    clear(target);
    if (!findings.length) { target.append(make("p", "empty-state", "No derived or observed finding was produced.")); return; }
    findings.forEach((finding) => {
      const card = make("article", "finding-card");
      card.append(make("span", "finding-class", `${text(finding.classification).toUpperCase()} · ${text(finding.severity).toUpperCase()}`));
      card.append(make("h3", null, finding.title));
      card.append(make("p", "refs", `Evidence: ${(finding.evidence_refs || []).join(" · ") || "none"}`));
      card.append(make("p", null, `Basis: ${(finding.basis || []).join("; ") || "none"}`));
      card.append(make("p", null, `Limitations: ${(finding.limitations || []).join("; ") || "none"}`));
      target.append(card);
    });
  }

  function renderAttackContext(findings) {
    const target = $("#attack-context");
    clear(target);
    const contexts = [];
    findings.forEach((finding) => (finding.attack_context || []).forEach((item) => contexts.push(item)));
    const seen = new Set();
    contexts.filter((item) => {
      const key = `${item.technique}|${item.support}`;
      if (seen.has(key)) return false;
      seen.add(key); return true;
    }).forEach((item) => {
      const row = make("div", "attack-item");
      row.append(make("strong", null, item.technique), make("span", null, `${item.support} · ${item.source}`));
      target.append(row);
    });
    if (!target.childElementCount) target.append(make("p", "empty-state", "No ATT&CK context recorded."));
    target.append(make("p", "attack-note", "ATT&CK entries shown here are detection context unless a finding explicitly establishes evidence support. Context is not attribution."));
  }

  function renderIntegrity(manifest, verification, custody) {
    $("#integrity-badge").textContent = verification.verified === true ? "VERIFIED" : "FAILED";
    const target = $("#integrity-grid");
    clear(target);
    const values = [
      ["Schema validation", verification.verified === true ? "PASS" : "REVIEW"],
      ["File digests", verification.verified === true ? `${Object.keys(manifest.files || {}).length} VERIFIED` : "REVIEW"],
      ["Bundle digest", manifest.bundle_digest ? "PASS" : "MISSING"],
      ["Evidence refs", verification.verified === true ? "RESOLVED" : "REVIEW"],
      ["Custody records", custody.length ? `${custody.length} RECORDED` : "MISSING"],
    ];
    values.forEach(([label, value]) => { const cell = make("div", "integrity-cell"); cell.append(make("span", null, label), make("strong", null, value)); target.append(cell); });
  }

  function renderCustody(custody) {
    const target = $("#custody");
    clear(target);
    custody.slice(-14).forEach((record) => {
      const item = make("li", "custody-item");
      item.append(make("strong", null, record.operation), make("span", null, record.evidence_id));
      const time = make("time", null, record.timestamp_utc || "untimed");
      if (record.timestamp_utc) time.dateTime = record.timestamp_utc;
      item.append(time);
      target.append(item);
    });
  }

  function renderLimitations(incident, findings, completeness) {
    const target = $("#limitations");
    clear(target);
    const values = ["All data in this view is synthetic and sanitized; validate against the source endpoint before action."];
    const note = incident.alert?.details?.scenario_note || incident.alert?.details?.safety_note;
    if (note) values.push(note);
    if (completeness.status !== "COMPLETE") values.push("Absence of evidence is not evidence of absence; this case contains incomplete collection.");
    findings.forEach((finding) => (finding.limitations || []).forEach((limitation) => values.push(limitation)));
    unique(values).forEach((value) => target.append(make("p", "limitation", value)));
  }

  function renderCase(data, slug) {
    const { incident, timeline, findings, completeness, manifest, verification, custody, artifacts } = data;
    $("#case-number").textContent = `· ${slug}`;
    $("#case-title").textContent = text(incident.alert?.title);
    $("#case-summary").textContent = text(incident.alert?.summary);
    $("#incident-id").textContent = text(incident.incident_id);
    $("#host-id").textContent = text(incident.host_id);
    $("#profile-id").textContent = text(incident.profile_id);
    $("#created-at").textContent = text(incident.created_at_utc);
    const flag = $("#case-flag");
    flag.textContent = incident.case_mode === "synthetic" ? "SYNTHETIC DEMONSTRATION CASE — Sanitized deterministic telemetry. Malicious intent is not established." : "CASE RECORD";
    renderStatuses(incident, verification, completeness);
    renderPath(incident, timeline, verification);
    renderDetection(incident);
    renderPlan(incident);
    renderCompleteness(incident, completeness);
    renderProcessTree(artifacts);
    renderCorrelation(findings, timeline);
    renderTimeline(timeline);
    renderFindings(findings);
    renderAttackContext(findings);
    renderIntegrity(manifest, verification, custody);
    renderCustody(custody);
    renderLimitations(incident, findings, completeness);
  }

  function populatePicker() {
    const picker = $("#case-picker");
    clear(picker);
    catalog.forEach((item) => {
      const option = document.createElement("option");
      option.value = item.slug;
      option.textContent = item.title;
      picker.append(option);
    });
    picker.value = selectedSlug();
    picker.addEventListener("change", () => {
      const slug = picker.value;
      window.history.replaceState({}, "", `${window.location.pathname}?case=${encodeURIComponent(slug)}`);
      openCase(slug);
    });
  }

  async function openCase(slug) {
    $("#error").hidden = true;
    $("#loading").hidden = false;
    $("#case-view").hidden = true;
    try {
      const data = await loadCase(slug);
      renderCase(data, slug);
      $("#loading").hidden = true;
      $("#case-view").hidden = false;
      $("#case-picker").value = slug;
      document.title = `TraceIR / ${data.incident.alert?.title || "Investigation"}`;
    } catch (error) {
      $("#loading").hidden = true;
      const target = $("#error");
      target.textContent = `Case loading failed: ${error.message}`;
      target.hidden = false;
    }
  }

  async function start() {
    try {
      const loaded = await loadJson(catalogPath);
      catalog = Array.isArray(loaded.cases) ? loaded.cases : [];
      if (!catalog.length) throw new Error("no generated demo cases are available");
      populatePicker();
      await openCase(selectedSlug());
    } catch (error) {
      $("#loading").hidden = true;
      const target = $("#error");
      target.textContent = `Investigation catalog unavailable: ${error.message}`;
      target.hidden = false;
    }
  }

  start();
})();
