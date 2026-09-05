(() => {
  "use strict";

  const catalogPath = "./examples/demo-cases/catalog.json";
  const stageCopy = {
    alert: {
      index: "01",
      title: "Alert intake",
      copy: "The alert becomes a typed, privacy-reviewed trigger with an explicit event timestamp. It is never allowed to silently become a broader collection request.",
      rule: "A trigger is evidence, not a verdict.",
    },
    route: {
      index: "02",
      title: "Detection registry",
      copy: "Approved metadata selects an investigation profile and bounded collection plan. TraceIR routes rules; it does not execute Sigma conditions or provider code.",
      rule: "Scope is selected before collection.",
    },
    collect: {
      index: "03",
      title: "Read-only collectors",
      copy: "Pluggable collectors return typed artifacts with provenance, status, and payload hashes. A missing provider is represented as a limitation, never hidden as success.",
      rule: "No collector executes payloads or arbitrary commands.",
    },
    normalize: {
      index: "04",
      title: "NormalizedEvent[]",
      copy: "One canonical event envelope feeds the timeline and correlation stages. Event time stays distinct from collection time, including when event time is unavailable.",
      rule: "Normalize once; share the same evidence identity.",
    },
    case: {
      index: "05",
      title: "Verified case",
      copy: "The case contract joins findings, completeness, custody, schema validation, SHA-256 file hashes, and a bundle digest into an analyst-readable package.",
      rule: "A report is useful only when its evidence can be checked.",
    },
  };

  const $ = (selector, root = document) => root.querySelector(selector);
  const text = (value, fallback = "—") => value === null || value === undefined || value === "" ? fallback : String(value);

  function activateReveal() {
    const nodes = document.querySelectorAll("[data-reveal]");
    if (!("IntersectionObserver" in window)) {
      nodes.forEach((node) => node.classList.add("is-visible"));
      return;
    }
    const observer = new IntersectionObserver((entries, current) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        entry.target.classList.add("is-visible");
        current.unobserve(entry.target);
      });
    }, { threshold: .08 });
    nodes.forEach((node) => observer.observe(node));
  }

  function setupWorkflow() {
    const buttons = document.querySelectorAll(".workflow-stage");
    const index = $("#stage-index");
    const title = $("#stage-title");
    const copy = $("#stage-copy");
    const rule = $("#stage-rule");
    buttons.forEach((button) => button.addEventListener("click", () => {
      buttons.forEach((item) => {
        const active = item === button;
        item.classList.toggle("is-active", active);
        item.setAttribute("aria-selected", active ? "true" : "false");
      });
      const stage = stageCopy[button.dataset.stage] || stageCopy.alert;
      index.textContent = stage.index;
      title.textContent = stage.title;
      copy.textContent = stage.copy;
      rule.textContent = stage.rule;
    }));
  }

  function setupMenu() {
    const toggle = $(".menu-toggle");
    const nav = $("#mobile-nav");
    if (!toggle || !nav) return;
    toggle.addEventListener("click", () => {
      const open = toggle.getAttribute("aria-expanded") === "true";
      toggle.setAttribute("aria-expanded", open ? "false" : "true");
      nav.hidden = open;
    });
    nav.querySelectorAll("a").forEach((link) => link.addEventListener("click", () => {
      toggle.setAttribute("aria-expanded", "false");
      nav.hidden = true;
    }));
  }

  function caseLink(slug) {
    return `./case-explorer/?case=${encodeURIComponent(slug)}`;
  }

  function renderCatalog(catalog) {
    const cases = Array.isArray(catalog?.cases) ? catalog.cases : [];
    const featured = cases.find((item) => item.slug === "powershell-network") || cases[0];
    if (featured) {
      $("#featured-title").textContent = text(featured.title);
      $("#featured-summary").textContent = text(featured.summary);
      $("#featured-profile").textContent = text(featured.profile_id);
      $("#featured-status").textContent = text(featured.status).toUpperCase();
      $("#featured-events").textContent = text(featured.timeline_events);
      $("#featured-severity").textContent = text(featured.severity).toUpperCase();
      $("#featured-link").href = caseLink(featured.slug);
    }
    const library = $("#case-library");
    while (library.firstChild) library.removeChild(library.firstChild);
    cases.forEach((item, position) => {
      const link = document.createElement("a");
      link.className = "case-card";
      link.href = caseLink(item.slug);
      const number = document.createElement("span");
      number.className = "card-no";
      number.textContent = `0${position + 1} / SYNTHETIC CASE`;
      const title = document.createElement("h3");
      title.textContent = text(item.title);
      const summary = document.createElement("p");
      summary.textContent = text(item.summary);
      const foot = document.createElement("span");
      foot.className = "card-foot";
      const status = document.createElement("span");
      status.textContent = `${text(item.completeness)} · ${text(item.timeline_events)} events`;
      const arrow = document.createElement("span");
      arrow.className = "card-arrow";
      arrow.textContent = "→";
      foot.append(status, arrow);
      link.append(number, title, summary, foot);
      library.append(link);
    });
  }

  async function loadCatalog() {
    try {
      const response = await fetch(catalogPath, { cache: "no-store" });
      if (!response.ok) throw new Error(`catalog unavailable (${response.status})`);
      renderCatalog(await response.json());
    } catch (error) {
      const library = $("#case-library");
      while (library.firstChild) library.removeChild(library.firstChild);
      const message = document.createElement("p");
      message.className = "loading-line";
      message.textContent = `Investigation library unavailable: ${error.message}`;
      library.append(message);
    }
  }

  setupMenu();
  setupWorkflow();
  activateReveal();
  loadCatalog();
})();
