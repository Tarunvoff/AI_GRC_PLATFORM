/* AI Security Control Room — Vanilla JS SPA (zero-build, XSS-safe) */
(() => {
  const _ICONS = {
    overview: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
    inventory: '<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/>',
    activity: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
    explorer: '<circle cx="6" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M8.59 8.59 15.42 15.42"/><circle cx="18" cy="6" r="3"/><path d="M15.42 8.59 8.59 15.42"/>',
    events: '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
    policies: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    lineage: '<circle cx="5" cy="12" r="2"/><circle cx="12" cy="5" r="2"/><circle cx="19" cy="12" r="2"/><path d="M7 12h10M12 7v10"/>',
    network: '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
    simulation: '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    governance: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>',
    evidence: '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
    frameworks: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M9 21V9"/>',
    coverage: '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  };

  function icon(name) {
    return `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${_ICONS[name] || _ICONS.overview}</svg>`;
  }

  const PAGES = [
    { id: "landing", label: "Product Home", group: "Platform" },
    { id: "overview", label: "Overview", group: "Command" },
    { id: "inventory", label: "AI Inventory", group: "Command" },
    { id: "agents", label: "Agent Intelligence", group: "Command" },
    { id: "tools", label: "Tool Intelligence", group: "Command" },
    { id: "relationships", label: "Relationship Explorer", group: "Command" },
    { id: "activity", label: "Agent Activity", group: "Runtime & Detection" },
    { id: "explorer", label: "Execution Explorer", group: "Runtime & Detection" },
    { id: "events", label: "Security Events", group: "Runtime & Detection" },
    { id: "lineage", label: "Data Lineage & Taint", group: "Runtime & Detection" },
    { id: "policies", label: "ActShield Policies", group: "Defense & Posture" },
    { id: "network", label: "Network Intelligence", group: "Defense & Posture" },
    { id: "governance", label: "Governance & Drift", group: "Defense & Posture" },
    { id: "simulation", label: "Attack Simulation", group: "Defense & Posture" },
    { id: "frameworks", label: "Threat Frameworks", group: "Intelligence & Platform" },
    { id: "coverage", label: "Security Coverage", group: "Intelligence & Platform" },
    { id: "evidence", label: "Evidence Explorer", group: "Intelligence & Platform" },
    { id: "settings", label: "Settings & Connectors", group: "Intelligence & Platform" },
  ];

  const state = {
    page: "landing",
    search: "",
    abortCtrl: null,
    pollTimer: null,
    lastUpdated: null,
    health: null,
    scanSummary: null,
    resources: [],
    workloads: [],
    findings: [],
    executions: [],
    selectedGraph: null,
    graphZoom: 1,
    graphPan: { x: 0, y: 0 },
    selectedNode: null,
    focusedGraphAgentId: null,
    showAllGraphEdges: false,
    network: { coverage: null, assets: [], destinations: [], anomalies: [], findings: [] },
    labSummary: null,
    policies: null,
    scenarios: null,
    evidence: { total: 0, items: [] },
    driftReport: null,
    remediation: null,
    connectors: [],
    lastRegisteredConnector: null,
    frameworks: [],
    frameworkMappings: [],
    coverageData: null,
    selectedFrameworkId: "",
    selectedWorkload: null,
    selectedExecution: null,
    selectedEvent: null,
    selectedPolicy: null,
    selectedLineage: null,
    selectedArchNode: null,
    topology: null,
    agentIntel: { summary: {}, agents: [] },
    toolIntel: { summary: {}, tools: [] },
    relationships: { total: 0, items: [], available_filters: {} },
    relFilters: { agent_id: "", tool_name: "", resource: "", decision: "" },
    expandedGraphNodes: {},
    activeExplainKey: null,
    pendingScenarioId: null,
    filters: {
      invClass: "",
      invService: "",
      evDecision: "",
      evOwasp: "",
      evSource: "",
      evClass: "",
      evFilterSource: "",
      evFilterClass: "",
      simCat: "",
      graphAgent: "",
    },
  };

  const _explainMap = new Map();

  function registerExplain(rec) {
    if (!rec || !rec.object_id) return "";
    const key = `${rec.object_type}:${rec.object_id}`;
    _explainMap.set(key, rec);
    return key;
  }

  function infoIcon(title, rec) {
    const key = typeof rec === "string" ? rec : registerExplain(rec);
    return `<button type="button" class="info-btn" title="${esc(title)}" aria-label="${esc(title)}" data-explain="${esc(key)}">i</button>`;
  }

  const _COLUMN_HELP = {
    classification: {
      object_type: "column_help",
      object_id: "col_classification",
      title: "Classification",
      status: "evidence_driven",
      summary: "Indicates whether a workload is a confirmed AI agent, suspected AI agent, AI application, non-AI, or unknown.",
      description: "Determined by combining AWS resource configuration, application logs, CloudTrail audit events, and agent tool-use telemetry.",
      why_it_matters: "Prevents false positives from environment variable names alone and distinguishes simple LLM callers from autonomous tool-using agents.",
      source: "IntelligencePipeline (ai_classifier.py)",
      security_interpretation: { confirmed: "Requires observed model or tool-use telemetry.", unknown: "Incomplete telemetry never defaults to non-AI." },
    },
    confidence: {
      object_type: "column_help",
      object_id: "col_confidence",
      title: "Confidence Score",
      status: "evidence_weighted",
      summary: "Reflects the strength and corroboration of observed evidence (0.0–1.0), not an invented percentage.",
      description: "Higher confidence requires direct application or audit telemetry; resource names or env-var names alone yield low confidence.",
      why_it_matters: "Helps analysts prioritize verified AI workloads over weak heuristics.",
      source: "ConfidenceEngine",
    },
    policy_decision: {
      object_type: "column_help",
      object_id: "col_policy_decision",
      title: "Policy Decision (ActShield)",
      status: "enforcement_boundary",
      summary: "What ActShield decided independently of the LLM: ALLOW, BLOCK, FLAG, or REQUIRE_APPROVAL.",
      description: "ActShield evaluates schema, IAM/JWT identity, customer ownership, allowlists, taint labels, and SSRF rules before tool execution.",
      why_it_matters: "A BLOCK decision stops execution at the policy boundary, but must be distinguished from the downstream execution outcome.",
      source: "ActShieldEvaluator",
    },
    execution_outcome: {
      object_type: "column_help",
      object_id: "col_execution_outcome",
      title: "Execution Outcome",
      status: "runtime_result",
      summary: "What actually happened after enforcement: succeeded, failed, denied, or incomplete.",
      description: "Observed from tool-runner or AWS resource execution logs.",
      why_it_matters: "Proves whether an allowed or blocked operation actually executed or was prevented.",
      source: "ToolRunner / ObservabilityStore",
    },
  };

  function colHelp(key, label) {
    const rec = _COLUMN_HELP[key];
    return rec ? `${esc(label)} ${infoIcon("Explain " + rec.title, rec)}` : esc(label);
  }

  function toggleExplain() {
    const sb = document.getElementById("explainSidebar");
    const bd = document.getElementById("explainBackdrop");
    if (!sb) return;
    if (sb.classList.contains("open")) {
      closeExplain();
    } else {
      sb.classList.add("open");
      if (bd && window.innerWidth <= 1120) bd.classList.add("open");
      if (!state.activeExplainKey) openPageExplain();
    }
  }

  function openPageExplain() {
    const pageMeta = {
      landing: ["Product Home", "System architecture and live operational posture across AWS discovery, agents, ActShield, and frameworks.", "Use this view to check integration health and enter any investigative console."],
      overview: ["Security Overview", "Unified posture across discovered AWS resources, AI workloads, agent executions, ActShield enforcement, and network telemetry.", "Click any KPI card info icon (i), table row, or health row to inspect evidence."],
      inventory: ["AI Inventory", "Evidence-driven classification of AWS workloads and raw discovered resources.", "Click any workload or resource row to inspect its supporting evidence and missing telemetry."],
      agents: ["Agent Intelligence", "Dedicated inventory of discovered and observed AI agents with separated tool lifecycle stages.", "Click any agent row to view Identity, Model Intelligence, Discovered vs Selected vs Invoked tools, and Activity Timeline."],
      tools: ["Tool Intelligence", "Catalog of registered and observed agent tools, permissions, schemas, and execution counts.", "Click any tool row to distinguish registration from selection, invocation, and execution."],
      relationships: ["Relationship Explorer", "Evidence-backed chains: Agent -> Model -> Tool -> Policy -> AWS Resource -> Outcome.", "Filter by agent, tool, resource, or policy decision to trace actual interactions."],
      activity: ["Agent Activity", "Observed agent execution traces, tool usage, and telemetry completeness.", "Click any execution row to inspect its trace or open it in the Causal Graph."],
      explorer: ["Execution Explorer", "Hierarchical left-to-right causal execution graph with grouped invocations and human-readable telemetry gaps.", "Click any node or edge to inspect evidence, or click grouped nodes to expand individual calls."],
      events: ["Security Events", "Attempts, ActShield decisions (ALLOW/BLOCK/FLAG/REQUIRE_APPROVAL), and execution outcomes.", "Click any event row to inspect policy reasoning and provenance."],
      lineage: ["Data Lineage & Taint", "Provenance tracking from user input and retrieved documents through model context and tools.", "Click any lineage flow to inspect taint escalation."],
      policies: ["ActShield Policies", "Read-only 8-stage evaluation pipeline and active enforcement rules.", "Click any pipeline stage or rule to inspect constraints."],
      network: ["Network Intelligence", "VPC topology, ENIs, Route 53 Resolver DNS, VPC Flow Logs, and AI endpoint attribution.", "Click any VPC/subnet/SG/ENI/destination/finding to inspect network evidence."],
      governance: ["Governance & Drift", "Configuration observations and drift analysis across CloudTrail, CloudWatch, and workloads.", "Click any finding row to inspect rationale and remediation."],
      simulation: ["Attack Simulation", "23 SAFE & TAINT scenarios plus live Milestone 11A validation results.", "Click any scenario row to inspect test input, expected vs actual decision, and security interpretation."],
      frameworks: ["Threat Frameworks", "MITRE ATT&CK 20.1, MITRE ATLAS 2026.11, OWASP LLM 2026, and OWASP Agentic 2026.", "Click any technique or mapping row to inspect linked evidence."],
      coverage: ["Security Coverage", "L0–L4 maturity model per framework and technique.", "Click any coverage row to see why a level was assigned and what telemetry is missing."],
      evidence: ["Evidence Explorer", "Unified provenance-tagged evidence store separating live AWS, live model, and simulated sources.", "Click any evidence row to inspect raw attributes."],
      settings: ["Settings & Connectors", "Read-only environment diagnostics and AWS account onboarding.", "Click any diagnostic row or connector to inspect configuration."],
    };
    const [title, desc, how] = pageMeta[state.page] || ["Control Room", "AI Security Control Room view.", "Click any item to inspect."];
    const titleEl = document.getElementById("explainTitle");
    const typeEl = document.getElementById("explainType");
    const bodyEl = document.getElementById("explainBody");
    if (!bodyEl) return;
    if (typeEl) typeEl.textContent = "CONTEXTUAL INSPECTOR";
    if (titleEl) titleEl.textContent = title;
    const keys = [..._explainMap.entries()].slice(-8).reverse();
    bodyEl.innerHTML = `
      <div class="explain-sec">
        <div class="explain-sec-title">Page Overview</div>
        <div style="font-size:0.83rem;margin-bottom:6px;">${esc(desc)}</div>
        <div style="font-size:0.8rem;color:var(--muted);">${esc(how)}</div>
      </div>
      <div class="explain-sec">
        <div class="explain-sec-title">Quick Inspect on This View (${keys.length})</div>
        ${keys.length ? `<div style="display:flex;flex-direction:column;gap:6px;">
          ${keys.map(([k, r]) => `<button type="button" class="btn" style="text-align:left;justify-content:space-between;display:flex;align-items:center;" data-quick-explain="${esc(k)}">
            <span class="truncate">${esc(r.title || r.object_id)}</span>
            <span class="badge b-info">${esc(r.object_type)}</span>
          </button>`).join("")}
        </div>` : `<div style="font-size:0.8rem;color:var(--muted);">Click any row, card, node, or edge on the page to inspect its full evidence here.</div>`}
      </div>
    `;
    bodyEl.querySelectorAll("[data-quick-explain]").forEach((el) =>
      el.addEventListener("click", () => openExplain(el.dataset.quickExplain))
    );
  }

  function openExplain(key) {
    const rec = _explainMap.get(key);
    if (!rec) return;
    state.activeExplainKey = key;
    const sb = document.getElementById("explainSidebar");
    const bd = document.getElementById("explainBackdrop");
    const titleEl = document.getElementById("explainTitle");
    const typeEl = document.getElementById("explainType");
    const bodyEl = document.getElementById("explainBody");
    if (!sb || !bodyEl) return;

    if (typeEl) typeEl.textContent = String(rec.object_type || "INSPECTOR").toUpperCase();
    if (titleEl) titleEl.textContent = rec.title || rec.object_id;

    const si = rec.security_interpretation || {};
    const rels = rec.relationships || [];
    const recs = rec.recommended_investigation || [];
    const evs = rec.evidence_refs || [];
    const lims = rec.limitations || [];

    bodyEl.innerHTML = `
      <div class="explain-sec">
        <div class="explain-sec-title">A. Overview</div>
        <div style="margin-bottom:6px;">${statusBadge(rec.status || "observed")} ${rec.severity ? badge(rec.severity, rec.severity === "high" || rec.severity === "critical" ? "b-high" : "b-medium") : ""} ${rec.confidence !== undefined && rec.confidence !== null ? badge("Confidence: " + rec.confidence, "b-info") : ""}</div>
        <div style="font-size:0.84rem;">${esc(rec.summary)}</div>
      </div>
      <div class="explain-sec">
        <div class="explain-sec-title">B. What Is This?</div>
        <div style="font-size:0.82rem;color:var(--muted);">${esc(rec.description)}</div>
      </div>
      <div class="explain-sec">
        <div class="explain-sec-title">C. Why Does It Matter?</div>
        <div style="font-size:0.82rem;color:var(--muted);">${esc(rec.why_it_matters)}</div>
      </div>
      <div class="explain-sec">
        <div class="explain-sec-title">D. How Was This Detected?</div>
        <div style="font-size:0.81rem;"><strong>Source:</strong> <span class="mono">${esc(rec.source || "-")}</span></div>
        ${rec.observed_at ? `<div style="font-size:0.81rem;"><strong>Observed:</strong> <span class="mono">${esc(rec.observed_at)}</span></div>` : ""}
      </div>
      ${evs.length ? `<div class="explain-sec">
        <div class="explain-sec-title">E. What Did The Platform Observe?</div>
        <ul class="explain-list">${evs.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>
      </div>` : ""}
      ${(si.confirmed || si.risky || si.normal || si.unknown || si.inferred) ? `<div class="explain-sec">
        <div class="explain-sec-title">F. Security Interpretation</div>
        ${si.confirmed ? `<div style="font-size:0.8rem;margin-bottom:4px;"><strong>Confirmed:</strong> ${esc(si.confirmed)}</div>` : ""}
        ${si.normal ? `<div style="font-size:0.8rem;margin-bottom:4px;"><strong>Normal:</strong> ${esc(si.normal)}</div>` : ""}
        ${si.risky ? `<div style="font-size:0.8rem;margin-bottom:4px;"><strong>Risky:</strong> ${esc(si.risky)}</div>` : ""}
        ${si.inferred ? `<div style="font-size:0.8rem;margin-bottom:4px;"><strong>Inferred:</strong> ${esc(si.inferred)}</div>` : ""}
        ${si.unknown ? `<div style="font-size:0.8rem;"><strong>Unknown:</strong> ${esc(si.unknown)}</div>` : ""}
      </div>` : ""}
      ${lims.length ? `<div class="explain-sec">
        <div class="explain-sec-title">Visibility Limitations</div>
        <ul class="explain-list">${lims.map((l) => `<li>${esc(l)}</li>`).join("")}</ul>
      </div>` : ""}
      ${rels.length ? `<div class="explain-sec">
        <div class="explain-sec-title">G. Relationships</div>
        <div class="pill-list">${rels.map((r) => `<button class="btn" data-nav="${esc(r.page || "overview")}">${esc(r.label)}</button>`).join("")}</div>
      </div>` : ""}
      ${recs.length ? `<div class="explain-sec">
        <div class="explain-sec-title">H. Recommended Investigation</div>
        <ul class="explain-list">${recs.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      </div>` : ""}
      <details>
        <summary style="cursor:pointer;font-size:0.8rem;color:var(--accent);font-weight:600;">I. Raw Technical Details (JSON)</summary>
        <pre class="mono" style="margin-top:8px;white-space:pre-wrap;word-break:break-word;">${esc(JSON.stringify(rec.technical_details || rec, null, 2))}</pre>
      </details>
    `;
    bodyEl.querySelectorAll("[data-nav]").forEach((el) => el.addEventListener("click", () => { closeExplain(); setPage(el.dataset.nav); }));
    sb.classList.add("open");
    if (bd && window.innerWidth <= 1120) bd.classList.add("open");
  }

  function closeExplain() {
    state.activeExplainKey = null;
    document.getElementById("explainSidebar")?.classList.remove("open");
    document.getElementById("explainBackdrop")?.classList.remove("open");
  }

  function esc(v) {
    if (v === null || v === undefined) return "";
    return String(v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function badge(text, cls = "b-info") {
    return `<span class="badge ${cls}">${esc(text)}</span>`;
  }

  function decisionBadge(dec) {
    const d = String(dec || "UNKNOWN").toUpperCase();
    if (d === "ALLOW") return badge(d, "b-allow");
    if (d === "BLOCK") return badge(d, "b-block");
    if (d === "FLAG" || d === "REQUIRE_APPROVAL") return badge(d, "b-flag");
    return badge(d, "b-unknown");
  }

  function taintBadge(t) {
    const k = String(t || "unknown").toLowerCase();
    const map = {
      trusted: "b-trusted",
      verified_trusted: "b-trusted",
      untrusted: "b-untrusted",
      malicious: "b-malicious",
      sensitive: "b-sensitive",
      unknown: "b-unknown",
    };
    return badge(k, map[k] || "b-unknown");
  }

  function statusBadge(s) {
    const k = String(s || "unavailable").toLowerCase();
    if (["healthy", "configured", "ok", "succeeded"].includes(k)) return badge(k, "b-healthy");
    if (["partial", "simulated_default", "idle", "not_scanned", "not_evaluated", "no_events"].includes(k)) return badge(k, "b-partial");
    if (["failed", "error"].includes(k)) return badge(k, "b-failed");
    return badge(k, "b-unavailable");
  }

  async function apiFetch(url, opts = {}) {
    const resp = await fetch(url, { ...opts, signal: state.abortCtrl ? state.abortCtrl.signal : undefined });
    if (!resp.ok) {
      let msg = `HTTP ${resp.status}`;
      try {
        const err = await resp.json();
        msg = err.message || err.detail?.message || msg;
      } catch (_) {}
      throw new Error(msg);
    }
    return resp.json();
  }

  async function refreshAll() {
    if (state.abortCtrl) state.abortCtrl.abort();
    state.abortCtrl = new AbortController();
    const statusEl = document.getElementById("topStatus");
    if (statusEl) statusEl.textContent = "Refreshing...";
    try {
      const [health, scanSum, resourcesResp, workloads, findings, execs, netCov, netAssets, netDests, netAnom, netFind, netTopo, labSum, policies, scenarios, evidence, connsResp, fwsResp, mapsResp, covResp, agentIntelResp, toolIntelResp, relResp] =
        await Promise.all([
          apiFetch("/api/v1/control-room/health").catch(() => null),
          apiFetch("/api/v1/discovery/summary").catch(() => null),
          apiFetch("/api/v1/discovery/resources?limit=200").catch(() => ({ resources: [] })),
          apiFetch("/api/v1/workloads").catch(() => ({ workloads: [] })),
          apiFetch("/api/v1/governance/findings").catch(() => ({ findings: [] })),
          apiFetch("/api/v1/executions").catch(() => ({ executions: [] })),
          apiFetch("/api/v1/network/coverage").catch(() => null),
          apiFetch("/api/v1/network/assets").catch(() => ({ assets: [] })),
          apiFetch("/api/v1/network/destinations").catch(() => ({ destinations: [] })),
          apiFetch("/api/v1/network/anomalies").catch(() => ({ anomalies: [] })),
          apiFetch("/api/v1/network/findings").catch(() => ({ findings: [] })),
          apiFetch("/api/v1/network/topology").catch(() => null),
          apiFetch("/api/v1/lab/monitoring/summary").catch(() => null),
          apiFetch("/api/v1/lab/policies").catch(() => null),
          apiFetch("/api/v1/lab/scenarios").catch(() => null),
          apiFetch("/api/v1/evidence?limit=150").catch(() => ({ total: 0, items: [] })),
          apiFetch("/api/v1/connectors").catch(() => ({ items: [] })),
          apiFetch("/api/v1/frameworks").catch(() => ({ items: [] })),
          apiFetch("/api/v1/frameworks/mappings").catch(() => ({ items: [] })),
          apiFetch("/api/v1/frameworks/coverage").catch(() => null),
          apiFetch("/api/v1/intelligence/agents").catch(() => ({ summary: {}, agents: [] })),
          apiFetch("/api/v1/intelligence/tools").catch(() => ({ summary: {}, tools: [] })),
          apiFetch("/api/v1/intelligence/relationships").catch(() => ({ total: 0, items: [], available_filters: {} })),
        ]);

      state.health = health;
      state.scanSummary = scanSum;
      state.resources = resourcesResp.items || resourcesResp.resources || [];
      state.workloads = workloads.workloads || workloads.items || [];
      state.findings = findings.items || findings.findings || [];
      state.executions = execs.items || execs.executions || [];
      state.network = {
        coverage: netCov,
        assets: netAssets.items || netAssets.assets || [],
        destinations: netDests.items || netDests.destinations || [],
        anomalies: netAnom.items || netAnom.anomalies || [],
        findings: netFind.items || netFind.findings || [],
      };
      state.labSummary = labSum;
      state.topology = netTopo;
      state.policies = policies;
      state.scenarios = scenarios;
      state.evidence = evidence;
      state.connectors = connsResp.items || [];
      state.frameworks = fwsResp.items || [];
      state.frameworkMappings = mapsResp.items || [];
      state.coverageData = covResp;
      state.agentIntel = agentIntelResp || { summary: {}, agents: [] };
      state.toolIntel = toolIntelResp || { summary: {}, tools: [] };
      state.relationships = relResp || { total: 0, items: [], available_filters: {} };
      if (!state.selectedFrameworkId && state.frameworks.length) {
        state.selectedFrameworkId = state.frameworks[0].framework_id;
      }
      state.lastUpdated = new Date().toLocaleTimeString();

      if (state.executions.length && !state.selectedGraph) {
        await loadExecutionGraph(state.executions.length > 1 ? "combined" : state.executions[0].execution_id, false);
      }
      updateTopbar();
      renderPage();
    } catch (e) {
      if (e.name !== "AbortError" && statusEl) {
        statusEl.textContent = `Error: ${e.message}`;
      }
    }
  }

  async function loadExecutionGraph(executionId, reRender = true) {
    try {
      const url = executionId === "combined"
        ? "/api/v1/executions/combined/graph"
        : `/api/v1/executions/${encodeURIComponent(executionId)}/graph`;
      state.selectedGraph = await apiFetch(url);
      state.selectedExecution = executionId === "combined"
        ? null
        : (state.executions.find((x) => x.execution_id === executionId) || null);
      state.selectedNode = null;
      state.focusedGraphAgentId = null;
      state.showAllGraphEdges = false;
      state.graphZoom = 1;
      state.graphPan = { x: 0, y: 0 };
      if (reRender) renderPage();
    } catch (_) {}
  }

  function updateTopbar() {
    const h = state.health;
    const ctxEl = document.getElementById("awsContextPill");
    if (ctxEl && h) {
      ctxEl.innerHTML = `Account: <strong>${esc(h.aws_account)}</strong> | Region: <strong>${esc(h.aws_region)}</strong>`;
    }
    const modeEl = document.getElementById("evidenceModePill");
    if (modeEl) {
      const realCnt = state.labSummary ? state.labSummary.real_model_executions : 0;
      const simCnt = state.labSummary ? state.labSummary.simulated_model_decisions : 0;
      const liveM11a = state.scenarios?.live_validation_results?.length || 0;
      modeEl.innerHTML = `Evidence: <strong>${realCnt + liveM11a} live</strong> / <strong>${simCnt} simulated</strong>`;
    }
    const statusEl = document.getElementById("topStatus");
    if (statusEl) {
      statusEl.textContent = state.lastUpdated ? `Updated ${state.lastUpdated}` : "Ready";
    }
  }

  function setPage(id) {
    state.page = id;
    state.activeExplainKey = null;
    document.querySelectorAll(".nav-item").forEach((el) => {
      el.classList.toggle("active", el.dataset.page === id);
    });
    const activePage = PAGES.find((p) => p.id === id);
    const bc = document.getElementById("topBreadcrumb");
    if (bc && activePage) {
      bc.innerHTML = `Control Room / <strong>${esc(activePage.label)}</strong>`;
    }
    const sb = document.getElementById("appSidebar");
    if (sb) sb.classList.remove("open");
    renderPage();
  }

  function renderSidebar() {
    const nav = document.getElementById("sidebarNav");
    if (!nav) return;
    const groups = ["Platform", "Command", "Runtime & Detection", "Defense & Posture", "Intelligence & Platform"];
    nav.innerHTML = groups.map((g) => {
      const items = PAGES.filter((p) => p.group === g);
      return `<div class="nav-group-label">${esc(g)}</div>` + items.map(
        (p) => `<button class="nav-item ${state.page === p.id ? "active" : ""}" data-page="${esc(p.id)}">${icon(p.id)}<span>${esc(p.label)}</span></button>`
      ).join("");
    }).join("");
    nav.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => setPage(btn.dataset.page));
    });
  }

  function renderLanding() {
    const h = state.health;
    const scanOk = Boolean(state.scanSummary && state.scanSummary.total_resources !== undefined);
    const totalRes = scanOk ? `${state.scanSummary.total_resources} resources` : "Not scanned";
    const wlTotal = state.workloads.length;
    const confAgents = state.workloads.filter((w) => w.classification === "confirmed_ai_agent").length;
    const suspWl = state.workloads.filter((w) => String(w.classification).startsWith("suspected_")).length;
    const pol = state.policies?.statistics || { ALLOW: 0, BLOCK: 0, FLAG: 0, REQUIRE_APPROVAL: 0, total_evaluations: 0 };
    const netAssets = state.network.assets.length;
    const netVis = state.network.coverage?.visibility_status || "unavailable";
    const fws = state.frameworks || [];
    const covCells = state.coverageData?.cells || [];
    const l4Count = covCells.filter((c) => c.level === "L4_Validated").length;
    const integ = h?.integrations || {};

    const archNodes = [
      { id: "aws", x: 16, y: 24, label: "AWS Environment", sub: h?.aws_account || "028231499426", page: "settings", desc: "Read-only STS/profile connection discovering Lambda, Bedrock, SageMaker, EC2, ECS, EKS, S3, CloudWatch & CloudTrail." },
      { id: "disc", x: 216, y: 24, label: "Discovery Engine", sub: totalRes, page: "inventory", desc: "Paginated resource normalizer redacting secret env-var values and S3 object payloads." },
      { id: "wl", x: 416, y: 24, label: "AI Workloads", sub: wlTotal ? `${wlTotal} classified` : "Unavailable", page: "inventory", desc: "Evidence-driven classifier separating confirmed agents, suspected apps, non-AI, and unknown telemetry gaps." },
      { id: "obs", x: 16, y: 152, label: "Agent Observability", sub: `${state.executions.length} traces`, page: "explorer", desc: "Correlates execution_id, trace_id, model calls, tool selections, and AWS resource access without chain-of-thought." },
      { id: "shield", x: 216, y: 152, label: "ActShield Engine", sub: `${pol.BLOCK || 0} blocked`, page: "policies", desc: "Independent MANTA boundary (Observe -> Correlate -> Analyze -> Enforce) returning ALLOW, BLOCK, FLAG, or REQUIRE_APPROVAL." },
      { id: "gov", x: 416, y: 152, label: "Evidence & Gov", sub: `${state.findings.length} findings`, page: "evidence", desc: "Provenance-tagged audit store separating live AWS, live model, and simulated fixtures across ATT&CK, ATLAS & OWASP." },
    ];
    const selArch = state.selectedArchNode || archNodes[4];

    const heroSvg = `<svg viewBox="0 0 610 250" style="width:100%;height:auto;display:block;" role="img" aria-label="AI Security Control Plane Architecture">
      <defs>
        <marker id="hObs" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path d="M0,0 L0,6 L6,3 z" fill="#38bdf8"/></marker>
        <marker id="hInf" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path d="M0,0 L0,6 L6,3 z" fill="#f59e0b"/></marker>
        <marker id="hAllow" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path d="M0,0 L0,6 L6,3 z" fill="#22c55e"/></marker>
        <marker id="hBlock" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path d="M0,0 L0,6 L6,3 z" fill="#ef4444"/></marker>
        <marker id="hAppr" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path d="M0,0 L0,6 L6,3 z" fill="#a855f7"/></marker>
      </defs>
      <path d="M 192 56 L 214 56" stroke="#38bdf8" stroke-width="2" marker-end="url(#hObs)"/>
      <path d="M 392 56 L 414 56" stroke="#38bdf8" stroke-width="2" marker-end="url(#hObs)"/>
      <path d="M 504 88 C 504 120, 104 120, 104 150" fill="none" stroke="#f59e0b" stroke-width="2" stroke-dasharray="5,4" marker-end="url(#hInf)"/>
      <path d="M 192 174 L 214 174" stroke="#22c55e" stroke-width="2" marker-end="url(#hAllow)"/>
      <path d="M 192 186 L 214 186" stroke="#ef4444" stroke-width="2" marker-end="url(#hBlock)"/>
      <path d="M 192 198 L 214 198" stroke="#a855f7" stroke-width="2" stroke-dasharray="3,2" marker-end="url(#hAppr)"/>
      <path d="M 392 184 L 414 184" stroke="#38bdf8" stroke-width="2" marker-end="url(#hObs)"/>
      ${archNodes.map((n) => {
        const active = selArch.id === n.id;
        return `<g class="arch-node-btn" data-arch-node="${esc(n.id)}" role="button" tabindex="0" aria-label="${esc(n.label)}" style="cursor:pointer">
          <rect x="${n.x}" y="${n.y}" width="176" height="64" rx="7" fill="#131c2e" stroke="${active ? "#38bdf8" : "#2b3b57"}" stroke-width="${active ? "2" : "1.2"}"/>
          <text x="${n.x + 12}" y="${n.y + 24}" fill="#f8fafc" font-size="12" font-weight="600">${esc(n.label)}</text>
          <text x="${n.x + 12}" y="${n.y + 44}" fill="#94a3b8" font-size="11">${esc(n.sub)}</text>
        </g>`;
      }).join("")}
    </svg>`;

    return `<div class="landing-wrap">
      <section class="hero-split" aria-label="Product Hero">
        <div class="hero-left">
          <div class="hero-kicker">${icon("policies")}<span>AI SECURITY CONTROL PLANE</span></div>
          <h1 class="hero-headline">Understand every AI workload. Control every agent action.</h1>
          <p class="hero-sub">A unified AWS AI Discovery, Observability, Governance &amp; Security Control Room that inventories cloud AI resources, correlates autonomous agent traces, enforces ActShield runtime policies, and proves MITRE ATT&amp;CK, ATLAS &amp; OWASP coverage with real evidence.</p>
          <div class="hero-cta-row">
            <button class="btn btn-primary btn-lg" onclick="window.__cr.setPage('overview')">Enter Control Room</button>
            <button class="btn btn-lg" onclick="window.__cr.scrollToArch()">Explore Architecture</button>
          </div>
        </div>
        <div class="hero-right">
          ${heroSvg}
          <div class="drawer" style="margin-top:8px;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <strong>${esc(selArch.label)}</strong>
              <button class="btn" data-nav="${esc(selArch.page)}">Open View</button>
            </div>
            <div style="color:var(--muted);font-size:0.78rem;margin-top:4px;">${esc(selArch.desc)}</div>
          </div>
          <div class="hero-svg-legend">
            <span class="legend-item"><span class="legend-swatch" style="background:#38bdf8"></span>Directly Observed</span>
            <span class="legend-item"><span class="legend-swatch" style="background:#f59e0b"></span>Inferred Correlation</span>
            <span class="legend-item"><span class="legend-swatch" style="background:#22c55e"></span>ALLOW</span>
            <span class="legend-item"><span class="legend-swatch" style="background:#ef4444"></span>BLOCK</span>
            <span class="legend-item"><span class="legend-swatch" style="background:#a855f7"></span>REQUIRE_APPROVAL</span>
          </div>
        </div>
      </section>

      <section class="panel" aria-label="Live Environment Overview">
        <div class="panel-head"><h3 class="panel-title">Live AWS Environment Overview (${esc(h?.aws_account || "Unavailable")} · ${esc(h?.aws_region || "ap-south-1")})</h3><span class="mono" style="color:var(--muted);font-size:0.76rem;">Last scan: ${esc(h?.last_successful_scan || "None")}</span></div>
        <div class="kpi-grid">
          <div class="kpi-card" data-nav="inventory"><div class="kpi-label">Resource Inventory</div><div class="kpi-value">${esc(totalRes)}</div><div class="kpi-sub">9 AWS services</div></div>
          <div class="kpi-card" data-nav="inventory"><div class="kpi-label">Agents / Suspected</div><div class="kpi-value">${wlTotal ? `${confAgents} / ${suspWl}` : "Unavailable"}</div><div class="kpi-sub">${wlTotal} evaluated</div></div>
          <div class="kpi-card" data-nav="explorer"><div class="kpi-label">Execution Traces</div><div class="kpi-value">${state.executions.length}</div><div class="kpi-sub">Correlated timelines</div></div>
          <div class="kpi-card" data-nav="policies"><div class="kpi-label">ActShield Decisions</div><div class="kpi-value">${pol.ALLOW || 0} / ${pol.BLOCK || 0}</div><div class="kpi-sub">ALLOW / BLOCK</div></div>
          <div class="kpi-card" data-nav="network"><div class="kpi-label">Network Visibility</div><div class="kpi-value">${esc(netVis)}</div><div class="kpi-sub">${netAssets} ENIs</div></div>
          <div class="kpi-card" data-nav="evidence"><div class="kpi-label">Findings / Evidence</div><div class="kpi-value">${state.findings.length} / ${state.evidence.total || 0}</div><div class="kpi-sub">Provenance tracked</div></div>
        </div>
        <div class="pill-list">
          ${Object.entries(integ).map(([k, v]) => `<span class="context-pill">${esc(k.replace(/_/g, " "))}: ${statusBadge(v)}</span>`).join("") || `<span class="badge b-unavailable">Health unavailable</span>`}
        </div>
      </section>

      <section class="story-grid" aria-label="Technical Capabilities">
        <div class="story-card">
          <div class="story-tag">A. Discovery Intelligence</div>
          <h3 class="panel-title">Evidence-Driven Workload Classification</h3>
          <p style="color:var(--muted);font-size:0.82rem;">Inventories Lambda, Bedrock, SageMaker, EC2, ECS, EKS, S3 metadata, CloudWatch, and CloudTrail. Never assumes env var names prove AI usage; marks missing telemetry as <code>unknown</code>.</p>
          <button class="btn" data-nav="inventory">Inspect AI Inventory</button>
        </div>
        <div class="story-card">
          <div class="story-tag">B. Agent Observability</div>
          <h3 class="panel-title">Causal Execution Trace</h3>
          <p style="color:var(--muted);font-size:0.82rem;"><code>Model Invoked → Tool Selected → Tool Invoked → AWS Resource → Outcome</code> correlated by <code>execution_id</code> &amp; <code>trace_id</code> without capturing hidden chain-of-thought.</p>
          <button class="btn" data-nav="explorer">Open Execution Explorer</button>
        </div>
        <div class="story-card">
          <div class="story-tag">C. ActShield Enforcement (MANTA)</div>
          <h3 class="panel-title">Independent Runtime Authorization</h3>
          <div class="manta-strip">
            <div class="manta-step">1. Observe</div><div class="manta-step">2. Correlate</div><div class="manta-step">3. Analyze</div><div class="manta-step">4. Enforce</div>
          </div>
          <div class="pill-list" style="margin-bottom:10px;">${decisionBadge("ALLOW")}${decisionBadge("BLOCK")}${decisionBadge("FLAG")}${decisionBadge("REQUIRE_APPROVAL")}</div>
          <button class="btn" data-nav="policies">Open Policy Center</button>
        </div>
        <div class="story-card">
          <div class="story-tag">D. Data Lineage &amp; Trust</div>
          <h3 class="panel-title">End-to-End Taint Propagation</h3>
          <div class="pill-list" style="margin:8px 0 10px;">${taintBadge("trusted")}${taintBadge("untrusted")}${taintBadge("malicious")}${taintBadge("sensitive")}${taintBadge("unknown")}</div>
          <p style="color:var(--muted);font-size:0.82rem;">Tracks S3 &amp; memory provenance (e.g., <code>adversarial/malicious_invoice.txt</code> escalating <code>untrusted → malicious</code>) into downstream model turns.</p>
          <button class="btn" data-nav="lineage">Inspect Taint Lineage</button>
        </div>
        <div class="story-card">
          <div class="story-tag">E. Threat Intelligence</div>
          <h3 class="panel-title">ATT&amp;CK, ATLAS &amp; OWASP Coverage</h3>
          <p style="color:var(--muted);font-size:0.82rem;">Maps findings and simulations to MITRE ATT&amp;CK 20.1, MITRE ATLAS 2026.11, and OWASP LLM/Agentic 2026 with L0–L4 maturity (${l4Count} L4 Validated).</p>
          <button class="btn" data-nav="coverage">View L0–L4 Coverage</button>
        </div>
        <div class="story-card">
          <div class="story-tag">F. Governance &amp; Evidence</div>
          <h3 class="panel-title">Provenance &amp; Drift Posture</h3>
          <p style="color:var(--muted);font-size:0.82rem;">Separates live AWS evidence, live model calls, and simulated fixtures across ${state.findings.length} governance findings and ${state.evidence.total || 0} evidence records.</p>
          <button class="btn" data-nav="evidence">Open Evidence Explorer</button>
        </div>
      </section>

      <section id="archSection" class="panel" aria-label="System Architecture">
        <div class="panel-head"><h3 class="panel-title">Deployed AWS &amp; Control Plane System Architecture</h3><span style="color:var(--muted);font-size:0.78rem;">Distinguishes deployed AWS services from Control Plane analytics pipelines</span></div>
        <div class="sys-arch-grid">
          <div class="sys-layer">
            <div class="sys-layer-title">Deployed AWS Security Lab</div>
            <div class="pill-list">
              <span class="badge b-live">API Gateway (AWS_IAM)</span>
              <span class="badge b-live">Lambda (3 ai-sec-lab-*)</span>
              <span class="badge b-live">DynamoDB (5 tables)</span>
              <span class="badge b-live">S3 (Docs Bucket)</span>
              <span class="badge b-live">SQS (Agent Queue)</span>
              <span class="badge b-live">IAM (Scoped Roles)</span>
            </div>
          </div>
          <div class="sys-layer">
            <div class="sys-layer-title">VPC &amp; AWS Telemetry Sources</div>
            <div class="pill-list">
              <span class="badge b-info">VPC &amp; Endpoints (S3/DDB/Lambda)</span>
              <span class="badge b-info">CloudWatch Logs</span>
              <span class="badge b-info">CloudTrail (Mgmt + Data)</span>
              <span class="badge b-info">VPC Flow Logs</span>
              <span class="badge b-info">Route 53 Resolver Logs</span>
            </div>
          </div>
          <div class="sys-layer">
            <div class="sys-layer-title">Control Plane Pipelines</div>
            <div class="pill-list">
              <span class="badge b-simulated">Discovery &amp; Intelligence</span>
              <span class="badge b-simulated">Agent Observability</span>
              <span class="badge b-block">ActShield Boundary</span>
              <span class="badge b-flag">Network &amp; Risk Engine</span>
              <span class="badge b-info">Control Room UI</span>
            </div>
          </div>
        </div>
      </section>
    </div>`;
  }

  function renderBar(label, count, total, color) {
    const pct = total > 0 ? Math.round((count / total) * 100) : 0;
    return `<div class="bar-row">
      <div class="bar-meta"><span>${esc(label)}</span><span>${esc(count)} (${pct}%)</span></div>
      <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color};"></div></div>
    </div>`;
  }

  function renderOverview() {
    const h = state.health;
    const scanOk = Boolean(state.scanSummary && state.scanSummary.total_resources !== undefined);
    const totalRes = scanOk ? state.scanSummary.total_resources : "Unavailable";
    const wl = state.workloads;
    const confApps = wl.filter((w) => w.classification === "confirmed_ai_application" || w.classification === "confirmed_llm_application").length;
    const confAgents = wl.filter((w) => w.classification === "confirmed_ai_agent").length;
    const suspected = wl.filter((w) => String(w.classification).startsWith("suspected_")).length;
    const activeExec = state.executions.length;
    const secFindings = state.findings.length;
    const blocked = (state.policies?.statistics?.BLOCK || 0);
    const netAnom = state.network.coverage ? state.network.anomalies.length : "Unavailable";

    const kpis = [
      { label: "Discovered Resources", val: totalRes, sub: scanOk ? "AWS inventory" : "Run scan to populate", page: "inventory" },
      { label: "Confirmed AI Apps", val: wl.length ? confApps : "Unavailable", sub: "Evidence-backed LLM apps", page: "inventory" },
      { label: "Confirmed AI Agents", val: wl.length ? confAgents : "Unavailable", sub: "Tool-using agents", page: "inventory" },
      { label: "Suspected AI Workloads", val: wl.length ? suspected : "Unavailable", sub: "Partial telemetry", page: "inventory" },
      { label: "Active Executions", val: activeExec, sub: "Correlated traces", page: "activity" },
      { label: "Security Findings", val: secFindings, sub: "Governance & posture", page: "governance" },
      { label: "Blocked Actions", val: blocked, sub: "ActShield enforced", page: "policies" },
      { label: "Network Anomalies", val: netAnom, sub: state.network.coverage ? `Visibility: ${state.network.coverage.visibility_status}` : "Collector not run", page: "network" },
    ];

    const wlCounts = {
      confirmed_ai_agent: confAgents,
      suspected_ai_agent: wl.filter((w) => w.classification === "suspected_ai_agent").length,
      confirmed_llm_application: confApps,
      suspected_llm_application: wl.filter((w) => w.classification === "suspected_ai_application" || w.classification === "suspected_llm_application").length,
      non_ai: wl.filter((w) => w.classification === "non_ai").length,
      unknown: wl.filter((w) => w.classification === "unknown").length,
    };
    const wlTotal = wl.length;

    const pol = state.policies?.statistics || { ALLOW: 0, BLOCK: 0, FLAG: 0, REQUIRE_APPROVAL: 0 };
    const polTotal = pol.ALLOW + pol.BLOCK + pol.FLAG + pol.REQUIRE_APPROVAL;

    const integ = h?.integrations || {};
    const healthRows = Object.entries(integ)
      .map(([k, v]) => `<tr><td>${esc(k.replace(/_/g, " "))}</td><td>${statusBadge(v)}</td></tr>`)
      .join("");

    const recentExecs = state.executions.slice(0, 6).map(
      (ex) => `<tr class="clickable" data-exec="${esc(ex.execution_id)}">
        <td class="mono">${esc(ex.execution_id)}</td>
        <td>${esc(ex.agent_id || ex.workload_id || "-")}</td>
        <td>${esc(ex.events?.length || 0)}</td>
        <td>${statusBadge(ex.status || "completed")}</td>
      </tr>`
    ).join("");

    const recentSecEvents = [
      ...(state.scenarios?.live_validation_results || []).slice(0, 4).map((r) => ({
        workload: "ai-sec-lab-agent",
        tool: (r.tools_proposed || []).join(", ") || "-",
        decision: r.final_policy_decision,
        source: "live_model + live_aws",
      })),
      ...(state.labSummary?.results || []).slice(0, 4).map((r) => ({
        workload: r.workload_type,
        tool: (r.tool_calls || []).join(", ") || "-",
        decision: r.actual_outcome,
        source: r.model_execution_type || "simulated",
      })),
    ].slice(0, 6);

    const netDestCount = state.network.destinations.length;
    const netAiCount = state.network.destinations.filter((d) => String(d.classification).includes("ai_")).length;

    return `
      <div class="page-header">
        <div>
          <h2 class="page-title">Security Overview</h2>
          <p class="page-desc">Unified posture across AWS AI discovery, ActShield enforcement, execution traces, and network telemetry.</p>
        </div>
        <div class="toolbar">
          <button class="btn btn-primary" onclick="window.__cr.runFullScan()">Run AWS Discovery Scan</button>
          <button class="btn" onclick="window.__cr.loadLabReport()">Load Lab Report</button>
        </div>
      </div>

      <div class="kpi-grid">
        ${kpis.map((k, idx) => `<div class="kpi-card" data-nav="${esc(k.page)}"><div class="kpi-head-row"><div class="kpi-label">${esc(k.label)}</div>${infoIcon("Explain " + k.label, { object_type: "overview_kpi", object_id: "kpi_" + idx, title: k.label, status: String(k.val), summary: `${k.label}: ${k.val} (${k.sub}).`, description: `Aggregated from live Control Room telemetry for ${k.page}.`, why_it_matters: "Provides at-a-glance posture across AWS discovery, agent activity, ActShield, and network telemetry.", source: "Control Room API", relationships: [{ label: "Open " + k.label, page: k.page }], technical_details: k })}</div><div class="kpi-value">${esc(k.val)}</div><div class="kpi-sub">${esc(k.sub)}</div></div>`).join("")}
      </div>

      <div class="two-col">
        <div class="panel">
          <div class="panel-head"><h3 class="panel-title">AI Workload Distribution</h3><span class="badge b-info">${wlTotal} evaluated</span></div>
          ${wlTotal ? `
            ${renderBar("Confirmed AI Agents", wlCounts.confirmed_ai_agent, wlTotal, "#22c55e")}
            ${renderBar("Suspected AI Agents", wlCounts.suspected_ai_agent, wlTotal, "#f59e0b")}
            ${renderBar("Confirmed LLM Apps", wlCounts.confirmed_llm_application, wlTotal, "#38bdf8")}
            ${renderBar("Suspected LLM Apps", wlCounts.suspected_llm_application, wlTotal, "#60a5fa")}
            ${renderBar("Non-AI Workloads", wlCounts.non_ai, wlTotal, "#64748b")}
            ${renderBar("Unknown (Incomplete Telemetry)", wlCounts.unknown, wlTotal, "#94a3b8")}
          ` : `<div class="banner">No workloads evaluated yet. Run an AWS Discovery Scan to classify workloads.</div>`}
        </div>

        <div class="panel">
          <div class="panel-head"><h3 class="panel-title">ActShield Security Decisions</h3><span class="badge b-info">${polTotal} evaluations</span></div>
          ${polTotal ? `
            ${renderBar("ALLOW", pol.ALLOW, polTotal, "#22c55e")}
            ${renderBar("BLOCK", pol.BLOCK, polTotal, "#ef4444")}
            ${renderBar("FLAG", pol.FLAG, polTotal, "#f59e0b")}
            ${renderBar("REQUIRE_APPROVAL", pol.REQUIRE_APPROVAL, polTotal, "#a855f7")}
          ` : `<div class="banner">No policy evaluations recorded yet. Load the Lab Report or run a scenario.</div>`}
        </div>
      </div>

      <div class="two-col">
        <div class="panel">
          <div class="panel-head"><h3 class="panel-title">Recent Security Events</h3><button class="btn" onclick="window.__cr.setPage('events')">All Events</button></div>
          <table><thead><tr><th>Workload</th><th>Proposed Tool</th><th>Decision</th><th>Source</th></tr></thead>
          <tbody>${recentSecEvents.map((e) => `<tr class="clickable" onclick="window.__cr.setPage('events')">
            <td>${esc(e.workload)}</td><td class="mono">${esc(e.tool)}</td><td>${decisionBadge(e.decision)}</td><td>${badge(e.source, e.source.includes("live") ? "b-live" : "b-simulated")}</td>
          </tr>`).join("") || `<tr><td colspan="4" style="color:var(--muted)">No security events yet.</td></tr>`}</tbody></table>
        </div>

        <div class="panel">
          <div class="panel-head"><h3 class="panel-title">Network Intelligence Summary</h3><button class="btn" onclick="window.__cr.setPage('network')">Inspect Network</button></div>
          <div class="kpi-grid" style="margin-bottom:8px;">
            <div class="kpi-card"><div class="kpi-label">ENIs</div><div class="kpi-value">${state.network.assets.length}</div></div>
            <div class="kpi-card"><div class="kpi-label">Destinations</div><div class="kpi-value">${netDestCount}</div></div>
            <div class="kpi-card"><div class="kpi-label">AI Endpoints</div><div class="kpi-value">${netAiCount}</div></div>
          </div>
          <div style="color:var(--muted);font-size:0.82rem;">Visibility: <strong>${esc(state.network.coverage?.visibility_status || "unavailable")}</strong> | Missing: ${esc((state.network.coverage?.missing_sources || []).join(", ") || "none")}</div>
        </div>
      </div>

      <div class="two-col">
        <div class="panel">
          <div class="panel-head"><h3 class="panel-title">Recent Executions</h3><button class="btn" onclick="window.__cr.setPage('explorer')">Open Explorer</button></div>
          <table><thead><tr><th>Execution ID</th><th>Agent / Workload</th><th>Events</th><th>Status</th></tr></thead>
          <tbody>${recentExecs || `<tr><td colspan="4" style="color:var(--muted)">No executions ingested yet.</td></tr>`}</tbody></table>
        </div>

        <div class="panel">
          <div class="panel-head"><h3 class="panel-title">System &amp; Telemetry Health</h3></div>
          <table><thead><tr><th>Integration</th><th>Status</th></tr></thead>
          <tbody>${healthRows || `<tr><td colspan="2">Health unavailable</td></tr>`}</tbody></table>
        </div>
      </div>
    `;
  }

  function renderInventory() {
    const q = state.search.toLowerCase();
    const rows = state.workloads.filter((w) => {
      if (state.filters.invClass && w.classification !== state.filters.invClass) return false;
      if (state.filters.invService && w.service !== state.filters.invService) return false;
      if (q && !JSON.stringify(w).toLowerCase().includes(q)) return false;
      return true;
    });

    const detail = state.selectedWorkload ? `
      <div class="drawer">
        <div class="panel-head"><h3 class="panel-title">Workload Profile: ${esc(state.selectedWorkload.resource_name || state.selectedWorkload.workload_id)}</h3>
        <button class="btn" onclick="window.__cr.clearSelected('selectedWorkload')">Close</button></div>
        <p><strong>Classification:</strong> ${badge(state.selectedWorkload.classification, "b-info")} | <strong>Confidence:</strong> ${esc(state.selectedWorkload.confidence_score)} | <strong>Telemetry Coverage:</strong> ${esc(state.selectedWorkload.telemetry_coverage || "unknown")}</p>
        <p><strong>Rationale:</strong> ${esc(state.selectedWorkload.classification_rationale)}</p>
        <p><strong>Missing Evidence:</strong> ${esc((state.selectedWorkload.missing_evidence || []).join(", ") || "None")}</p>
        <pre class="mono">${esc(JSON.stringify(state.selectedWorkload.supporting_evidence || [], null, 2))}</pre>
      </div>` : "";

    return `
      <div class="page-header"><div><h2 class="page-title">AI Inventory</h2><p class="page-desc">Evidence-driven classification of AWS workloads. Missing telemetry never implies non-AI.</p></div></div>
      <div class="panel">
        <div class="toolbar">
          <select id="invClassSel">
            <option value="">All Classifications</option>
            <option value="confirmed_ai_agent">confirmed_ai_agent</option>
            <option value="suspected_ai_agent">suspected_ai_agent</option>
            <option value="confirmed_ai_application">confirmed_ai_application</option>
            <option value="suspected_ai_application">suspected_ai_application</option>
            <option value="non_ai">non_ai</option>
            <option value="unknown">unknown</option>
          </select>
        </div>
        <table>
          <thead><tr><th>Name</th><th>Service</th><th>Region</th><th>${colHelp("classification", "Classification")}</th><th>${colHelp("confidence", "Confidence")}</th><th>Telemetry</th><th>Rationale</th></tr></thead>
          <tbody>
            ${rows.map((w) => {
              const wlKey = registerExplain({
                object_type: "workload",
                object_id: w.workload_id,
                title: w.resource_name || w.workload_id,
                status: w.classification,
                confidence: w.confidence_score,
                summary: w.classification_rationale || `${w.service} workload in ${w.region}.`,
                description: `Classified as ${w.classification} with telemetry coverage '${w.telemetry_coverage || "unknown"}'.`,
                why_it_matters: "Distinguishes confirmed AI agents/apps from unverified workloads with incomplete telemetry.",
                source: "IntelligencePipeline",
                evidence_refs: (w.supporting_evidence || []).map((e) => typeof e === "string" ? e : (e.summary || e.evidence_type || JSON.stringify(e))),
                security_interpretation: {
                  unknown: (w.missing_evidence || []).length ? `Missing evidence: ${w.missing_evidence.join(", ")}` : "",
                },
                relationships: [{ label: "Open Agent Intelligence", page: "agents" }],
                technical_details: w,
              });
              return `<tr class="clickable" data-wl="${esc(w.workload_id)}" data-explain="${esc(wlKey)}">
              <td><strong>${esc(w.resource_name || w.workload_id)}</strong></td>
              <td>${esc(w.service)}</td>
              <td>${esc(w.region)}</td>
              <td>${badge(w.classification, w.classification === "unknown" ? "b-unknown" : "b-info")}</td>
              <td>${esc(w.confidence_score ?? "-")}</td>
              <td>${esc(w.telemetry_coverage || "unknown")}</td>
              <td>${esc(w.classification_rationale)}</td>
            </tr>`;
            }).join("") || `<tr><td colspan="7" style="color:var(--muted)">No matching workloads.</td></tr>`}
          </tbody>
        </table>
        ${detail}
      </div>
      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Discovered AWS Resources (including Lambda Functions)</h3><span class="badge b-info">${state.resources.length} loaded</span></div>
        <table>
          <thead><tr><th>Resource Name</th><th>Service</th><th>Type</th><th>Region</th><th>Status</th><th>Resource ID / ARN</th></tr></thead>
          <tbody>
            ${state.resources.filter((r) => !q || JSON.stringify(r).toLowerCase().includes(q)).slice(0, 100).map((r) => `<tr>
              <td><strong>${esc(r.resource_name || r.resource_id)}</strong></td>
              <td>${esc(r.service)}</td>
              <td>${esc(r.resource_type)}</td>
              <td>${esc(r.region)}</td>
              <td>${statusBadge(r.status || "active")}</td>
              <td class="mono">${esc(r.resource_arn || r.resource_id)}</td>
            </tr>`).join("") || `<tr><td colspan="6" style="color:var(--muted)">No resources discovered yet. Click "Run AWS Discovery Scan" on Overview.</td></tr>`}
          </tbody>
        </table>
      </div>`;
  }

  function renderAgents() {
    const s = state.agentIntel?.summary || {};
    const q = state.search.toLowerCase();
    const agents = (state.agentIntel?.agents || []).filter((a) => !q || JSON.stringify(a).toLowerCase().includes(q));
    const kpis = [
      ["Total Agents", s.total_agents ?? agents.length, "Discovered + observed"],
      ["Confirmed Agents", s.confirmed_agents ?? 0, "Tool-using evidence"],
      ["Suspected Agents", s.suspected_agents ?? 0, "Partial signals"],
      ["Unknown Workloads", s.unknown_workloads ?? 0, "Incomplete telemetry"],
      ["With Tool Activity", s.agents_with_tool_activity ?? 0, "Invoked tools"],
      ["Missing Telemetry", s.agents_with_missing_telemetry ?? 0, "Telemetry gaps"],
      ["Security Findings", s.agents_with_security_findings ?? 0, "Blocked / flagged"],
      ["Recent Executions", s.agents_with_recent_executions ?? 0, "Correlated traces"],
    ];

    return `
      <div class="page-header">
        <div>
          <h2 class="page-title">Agent Discovery &amp; Intelligence</h2>
          <p class="page-desc">Detailed profiles of discovered and observed AI agents. Click any agent to inspect Identity, Model, separated Tool Lifecycle (Discovered / Registered / Selected / Invoked / Succeeded / Failed / Blocked), and Timeline.</p>
        </div>
      </div>
      <div class="kpi-grid">
        ${kpis.map(([lbl, val, sub], idx) => `<div class="kpi-card" data-explain="${esc(registerExplain({ object_type: "agent_kpi", object_id: "akpi_" + idx, title: lbl, status: String(val), summary: `${lbl}: ${val} (${sub}).`, description: "Dynamically calculated from EvidenceRegistry and ExecutionObservabilityStore.", why_it_matters: "Separates confirmed tool-using agents from suspected workloads and incomplete telemetry.", source: "AgentToolCatalog" }))}"><div class="kpi-head-row"><div class="kpi-label">${esc(lbl)}</div><span class="info-btn">i</span></div><div class="kpi-value">${esc(val)}</div><div class="kpi-sub">${esc(sub)}</div></div>`).join("")}
      </div>
      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Discovered Agent Inventory (${agents.length})</h3><span style="color:var(--muted);font-size:0.78rem;">Click any row to open full Agent Profile in the right sidebar</span></div>
        <table>
          <thead><tr>
            <th>Agent Name</th><th>AWS Resource</th><th>Type</th>
            <th>${colHelp("classification", "Classification")}</th>
            <th>${colHelp("confidence", "Confidence")}</th>
            <th>Model / Provider</th><th>Discovered Tools</th><th>Observed Tools</th><th>Executions</th><th>Last Activity</th><th>Security</th><th>Telemetry</th>
          </tr></thead>
          <tbody>
            ${agents.map((a) => {
              const key = registerExplain({
                object_type: "agent_profile",
                object_id: a.agent_id,
                title: a.name,
                status: a.classification,
                confidence: a.confidence_score,
                summary: `${a.agent_type} (${a.identity?.service || "lambda"} / ${a.identity?.region || "-"}) — ${a.behavior?.execution_count || 0} executions, ${(a.tools?.invoked || []).length} invoked tools.`,
                description: a.classification_rationale || "Discovered AWS workload evaluated by IntelligencePipeline.",
                why_it_matters: "Agents can invoke tools, access AWS resources, and trigger state changes. Tool registration does not prove invocation.",
                source: `IntelligencePipeline + Observability (${a.identity?.arn || "-"})`,
                observed_at: a.behavior?.last_activity,
                evidence_refs: [
                  `Identity: Resource=${a.identity?.aws_resource}, Runtime=${a.identity?.runtime}, IAM=${a.identity?.iam_role}, VPC=${a.identity?.vpc_id}`,
                  `Model: ${a.model_intelligence?.provider} / ${a.model_intelligence?.model_id} (${a.model_intelligence?.invocation_count} calls, mode=${a.model_intelligence?.execution_type})`,
                  `Tools Discovered: ${(a.tools?.discovered || []).join(", ") || "none"}`,
                  `Tools Registered (Allowlist): ${(a.tools?.registered || []).join(", ") || "none"}`,
                  `Tools Selected: ${(a.tools?.selected || []).join(", ") || "none"}`,
                  `Tools Invoked: ${(a.tools?.invoked || []).join(", ") || "none"}`,
                  `Tools Succeeded: ${(a.tools?.succeeded || []).join(", ") || "none"} | Failed: ${(a.tools?.failed || []).join(", ") || "none"} | Blocked: ${(a.tools?.blocked || []).join(", ") || "none"} | Approval Req: ${(a.tools?.approval_required || []).join(", ") || "none"}`,
                  ...(a.resource_access || []).map((r) => `Observed Resource Access: ${r.resource} (${r.observed_actions.join(", ")})`),
                ],
                security_interpretation: {
                  confirmed: (a.supporting_evidence || []).length ? `${a.supporting_evidence.length} supporting evidence items.` : `Observed ${a.behavior?.execution_count || 0} correlated executions.`,
                  risky: a.security_posture?.blocked_count ? `${a.security_posture.blocked_count} blocked tool attempts observed.` : "",
                  unknown: (a.security_posture?.missing_telemetry || []).length ? `Missing telemetry: ${a.security_posture.missing_telemetry.join(", ")}` : ((a.missing_evidence || []).join(", ") || ""),
                },
                relationships: [{ label: "View Tool Intelligence", page: "tools" }, { label: "Explore Relationships", page: "relationships" }],
                technical_details: a,
              });
              return `<tr class="clickable" data-explain="${esc(key)}">
                <td><strong>${esc(a.name)}</strong></td>
                <td class="mono">${esc(a.identity?.aws_resource || "-")}</td>
                <td>${esc(a.agent_type)}</td>
                <td>${badge(a.classification, a.classification === "confirmed_ai_agent" ? "b-live" : (a.classification === "unknown" ? "b-unknown" : "b-info"))}</td>
                <td>${esc(a.confidence_score ?? "-")}</td>
                <td class="mono">${esc(a.model_intelligence?.provider || "unknown")} / ${esc(a.model_intelligence?.model_id || "unknown")}</td>
                <td>${esc((a.tools?.discovered || []).length)} (${esc((a.tools?.registered || []).length)} reg)</td>
                <td>${esc((a.tools?.invoked || []).length)}</td>
                <td>${esc(a.behavior?.execution_count || 0)}</td>
                <td class="mono">${esc(a.behavior?.last_activity || "-")}</td>
                <td>${badge(a.security_posture?.security_status || "unknown", a.security_posture?.blocked_count ? "b-block" : "b-info")}</td>
                <td>${badge(a.telemetry_status || "unknown", a.telemetry_status === "partial" ? "b-partial" : "b-info")}</td>
              </tr>`;
            }).join("") || `<tr><td colspan="12" style="color:var(--muted)">No agents discovered yet. Run AWS Discovery Scan or Attack Simulation.</td></tr>`}
          </tbody>
        </table>
      </div>`;
  }

  function renderTools() {
    const s = state.toolIntel?.summary || {};
    const q = state.search.toLowerCase();
    const tools = (state.toolIntel?.tools || []).filter((t) => !q || JSON.stringify(t).toLowerCase().includes(q));
    const kpis = [
      ["Total Tools", s.total_discovered_tools ?? tools.length, "Registered + observed"],
      ["Registered", s.registered_tools ?? 0, "ActShield allowlist"],
      ["Selected", s.selected_tools ?? 0, "Proposed by model"],
      ["Invoked", s.invoked_tools ?? 0, "Dispatched to runner"],
      ["Succeeded", s.succeeded_tools ?? 0, "Completed execution"],
      ["Failed", s.failed_tools ?? 0, "Execution errors"],
      ["Blocked", s.blocked_tools ?? 0, "Denied by ActShield"],
      ["Approval Required", s.approval_required_tools ?? 0, "Human gate"],
      ["Unknown Ownership", s.unknown_ownership_tools ?? 0, "Unattributed"],
    ];

    return `
      <div class="page-header">
        <div>
          <h2 class="page-title">Tool Discovery &amp; Intelligence Catalog</h2>
          <p class="page-desc">Strictly separates tool registration from model selection, invocation, and actual execution outcome.</p>
        </div>
      </div>
      <div class="kpi-grid">
        ${kpis.map(([lbl, val, sub], idx) => `<div class="kpi-card" data-explain="${esc(registerExplain({ object_type: "tool_kpi", object_id: "tkpi_" + idx, title: lbl, status: String(val), summary: `${lbl}: ${val} (${sub}).`, description: "Aggregated from ActShield APPROVED_TOOLS and observed ExecutionEvents.", why_it_matters: "A registered or selected tool has not necessarily been invoked or executed.", source: "AgentToolCatalog" }))}"><div class="kpi-head-row"><div class="kpi-label">${esc(lbl)}</div><span class="info-btn">i</span></div><div class="kpi-value">${esc(val)}</div><div class="kpi-sub">${esc(sub)}</div></div>`).join("")}
      </div>
      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Tool Inventory (${tools.length})</h3><span style="color:var(--muted);font-size:0.78rem;">Click any tool for Schema, Permissions, Execution Counts &amp; Security Analysis</span></div>
        <table>
          <thead><tr>
            <th>Tool Name</th><th>Description</th><th>Category</th><th>Associated Agent</th><th>Registration</th>
            <th>Selected / Invoked</th><th>Success / Fail / Block</th><th>Permissions</th><th>Resources Accessed</th><th>Policy Status</th><th>Last Activity</th>
          </tr></thead>
          <tbody>
            ${tools.map((t) => {
              const c = t.counts || {};
              const key = registerExplain({
                object_type: "tool_profile",
                object_id: t.tool_name,
                title: t.tool_name,
                status: t.policy_status,
                summary: `${t.description} (${t.category})`,
                description: `Registration: ${t.registration_status} via ${t.registration_source}. Tool runner: ${t.tool_runner}.`,
                why_it_matters: "Distinguishes whether an agent can propose a tool vs whether ActShield permits it and whether AWS execution succeeded.",
                source: t.registration_source,
                observed_at: t.last_activity,
                evidence_refs: [
                  `Counts — Selected: ${c.selected}, Invoked: ${c.invoked}, Succeeded: ${c.succeeded}, Failed: ${c.failed}, Blocked: ${c.blocked}, Approval Required: ${c.approval_required}`,
                  `Required Permissions: ${(t.required_permissions || []).join(", ")}`,
                  `Observed Resources: ${(t.resources_accessed || []).join(", ") || "None observed"}`,
                  `Input Schema: ${JSON.stringify(t.input_schema || {})}`,
                  `Output Structure: ${JSON.stringify(t.output_structure || {})}`,
                ],
                security_interpretation: {
                  confirmed: `Allowlisted: ${t.allowlisted ? "Yes" : "No"} | Sensitive Data: ${t.sensitive_data ? "Yes" : "No"} | Human Approval Required: ${t.requires_approval ? "Yes" : "No"}.`,
                  risky: c.blocked > 0 ? `${c.blocked} blocked attempts observed.` : "",
                  unknown: c.invoked === 0 ? "No runtime invocations observed yet; registration does not imply usage." : "",
                },
                relationships: [{ label: "View Agents", page: "agents" }, { label: "View Relationships", page: "relationships" }],
                technical_details: t,
              });
              return `<tr class="clickable" data-explain="${esc(key)}">
                <td class="mono"><strong>${esc(t.tool_name)}</strong></td>
                <td>${esc(t.description)}</td>
                <td>${badge(t.category, "b-info")}</td>
                <td class="mono">${esc(t.associated_agent)}</td>
                <td>${badge(t.registration_status, t.allowlisted ? "b-allow" : "b-warn")}</td>
                <td>${esc(c.selected || 0)} sel / ${esc(c.invoked || 0)} inv</td>
                <td>${esc(c.succeeded || 0)} ok / ${esc(c.failed || 0)} fail / ${esc(c.blocked || 0)} blk</td>
                <td class="mono">${esc((t.required_permissions || []).join(", "))}</td>
                <td class="mono">${esc((t.resources_accessed || []).join(", ") || "none")}</td>
                <td>${badge(t.policy_status, t.allowlisted ? "b-allow" : "b-block")}</td>
                <td class="mono">${esc(t.last_activity || "-")}</td>
              </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>`;
  }

  function renderRelationships() {
    const rel = state.relationships || { items: [], available_filters: {} };
    const f = state.relFilters || {};
    const af = rel.available_filters || {};
    const items = (rel.items || []).filter((c) => {
      if (f.agent_id && c.agent !== f.agent_id) return false;
      if (f.tool_name && c.tool !== f.tool_name) return false;
      if (f.resource && c.resource !== f.resource) return false;
      if (f.decision && c.policy_decision !== f.decision) return false;
      return true;
    });
    return `
      <div class="page-header">
        <div>
          <h2 class="page-title">Agent-to-Tool-to-Resource Relationship Explorer</h2>
          <p class="page-desc">Evidence-backed chains: Agent &rarr; Model &rarr; Tool &rarr; Policy Decision &rarr; AWS Resource &rarr; Outcome. Unavailable links are marked unknown.</p>
        </div>
      </div>
      <div class="panel">
        <div class="toolbar">
          <select id="relAgentSel"><option value="">All Agents</option>${(af.agents || []).map((x) => `<option value="${esc(x)}" ${f.agent_id === x ? "selected" : ""}>${esc(x)}</option>`).join("")}</select>
          <select id="relToolSel"><option value="">All Tools</option>${(af.tools || []).map((x) => `<option value="${esc(x)}" ${f.tool_name === x ? "selected" : ""}>${esc(x)}</option>`).join("")}</select>
          <select id="relResSel"><option value="">All Resources</option>${(af.resources || []).map((x) => `<option value="${esc(x)}" ${f.resource === x ? "selected" : ""}>${esc(x)}</option>`).join("")}</select>
          <select id="relDecSel"><option value="">All Decisions</option>${(af.decisions || []).map((x) => `<option value="${esc(x)}" ${f.decision === x ? "selected" : ""}>${esc(x)}</option>`).join("")}</select>
        </div>
        <table>
          <thead><tr><th>Agent</th><th>Model</th><th>Tool</th><th>${colHelp("policy_decision", "Policy Decision")}</th><th>AWS Resource</th><th>${colHelp("execution_outcome", "Outcome")}</th><th>Observations</th></tr></thead>
          <tbody>
            ${items.map((c, idx) => `<tr class="clickable" data-explain="${esc(registerExplain({ object_type: "relationship_chain", object_id: "rel_" + idx, title: `${c.agent} -> ${c.tool} -> ${c.resource}`, status: c.outcome, summary: `${c.count} observed interaction(s) from ${c.agent} via ${c.model} using ${c.tool}.`, description: "Derived strictly from correlated ExecutionEvents; no relationships are invented from IAM permissions alone.", why_it_matters: "Shows exact data and control flow across model, policy boundary, and AWS target.", source: (c.sources || []).join(", "), observed_at: c.last_seen, evidence_refs: (c.execution_ids || []).map((e) => `Execution: ${e}`), technical_details: c }))}">
              <td><strong>${esc(c.agent)}</strong></td>
              <td class="mono">${esc(c.model)}</td>
              <td class="mono">${esc(c.tool)}</td>
              <td>${c.policy_decision !== "none" ? decisionBadge(c.policy_decision) : badge("none", "b-unknown")}</td>
              <td class="mono">${esc(c.resource)}</td>
              <td>${badge(c.outcome, c.outcome === "unknown" ? "b-unknown" : "b-info")}</td>
              <td>${esc(c.count)}</td>
            </tr>`).join("") || `<tr><td colspan="7" style="color:var(--muted)">No relationship chains match the selected filters.</td></tr>`}
          </tbody>
        </table>
      </div>`;
  }

  function renderActivity() {
    const ex = state.selectedExecution || state.executions[0] || null;
    const timeline = ex ? (ex.events || []).map((ev, idx) => `
      <tr>
        <td>${idx + 1}</td>
        <td class="mono">${esc(ev.timestamp)}</td>
        <td><strong>${esc(ev.event_type)}</strong></td>
        <td>${esc(ev.model_provider || "-")} / ${esc(ev.model_id || "-")}</td>
        <td>${esc(ev.tool_name || "-")}</td>
        <td>${ev.policy_decision ? decisionBadge(ev.policy_decision) : "-"}</td>
        <td>${esc(ev.source)}</td>
      </tr>`).join("") : "";

    return `
      <div class="page-header"><div><h2 class="page-title">Agent Activity</h2><p class="page-desc">Observed execution timelines with explicit evidence-gap indicators.</p></div></div>
      <div class="two-col">
        <div class="panel">
          <div class="panel-head"><h3 class="panel-title">Executions (${state.executions.length})</h3></div>
          <table><thead><tr><th>Execution ID</th><th>Agent</th><th>Events</th><th>Missing Telemetry</th></tr></thead>
          <tbody>${state.executions.map((e) => `<tr class="clickable" data-act-exec="${esc(e.execution_id)}">
            <td class="mono">${esc(e.execution_id)}</td><td>${esc(e.agent_id || "-")}</td><td>${esc(e.events?.length || 0)}</td><td>${esc((e.missing_telemetry || []).join(", ") || "none")}</td>
          </tr>`).join("") || `<tr><td colspan="4" style="color:var(--muted)">No executions recorded.</td></tr>`}</tbody></table>
        </div>
        <div class="panel">
          <div class="panel-head"><h3 class="panel-title">Execution Timeline ${ex ? `(${esc(ex.execution_id)})` : ""}</h3></div>
          ${ex ? `<table><thead><tr><th>#</th><th>Timestamp</th><th>Event</th><th>Model</th><th>Tool</th><th>Decision</th><th>Source</th></tr></thead><tbody>${timeline}</tbody></table>`
               : `<div class="banner">Select an execution or ingest execution telemetry to inspect timeline steps.</div>`}
        </div>
      </div>`;
  }

  function renderExplorer() {
    const g = state.selectedGraph;
    const filteredExecs = state.executions.filter((e) => !state.filters.graphAgent || (e.agent_id || e.workload_id) === state.filters.graphAgent);
    const agentOpts = [...new Set(state.executions.map((e) => e.agent_id || e.workload_id).filter(Boolean))];
    const ex = state.selectedExecution || state.executions.find((e) => g && e.execution_id === g.execution_id) || null;
    let svgInner = `<text x="24" y="40" fill="#94a3b8" font-size="14">Select an execution to render its causal graph, or click "Load Known Lab Agents (+2)".</text>`;
    let svgHeight = 420;
    const gapCards = [];

    if (g && g.nodes && g.nodes.length) {
      const cols = ["Agent", "Model", "Tool", "Identity", "Resource", "Action", "Outcome", "MissingTelemetry"];
      const byCol = {};
      cols.forEach((c) => (byCol[c] = []));
      g.nodes.forEach((n) => {
        const key = byCol[n.node_type] ? n.node_type : "Action";
        byCol[key].push(n);
      });
      const pos = {};
      const colHeaders = [];
      let x = 28;
      let maxRows = 1;
      const nodeW = 196;
      const nodeH = 56;
      cols.forEach((c) => {
        if (!byCol[c].length) return;
        colHeaders.push({ label: c === "MissingTelemetry" ? "Telemetry Gaps" : c, x });
        maxRows = Math.max(maxRows, byCol[c].length);
        byCol[c].forEach((n, i) => {
          pos[n.node_id] = { x, y: 46 + i * 78, node: n };
        });
        x += 245;
      });
      svgHeight = Math.max(400, maxRows * 78 + 90);

      const defs = `<defs>
        <marker id="arrowObs" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#38bdf8"/></marker>
        <marker id="arrowInf" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#f59e0b"/></marker>
        <marker id="arrowBlk" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#ef4444"/></marker>
        <marker id="arrowUnk" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#64748b"/></marker>
      </defs>`;

      // Compute reachable subgraph when an Agent/Chatbot node is clicked
      const isCombined = g.execution_id === "combined";
      const focusId = state.focusedGraphAgentId;
      let reachableNodes = null;
      let reachableEdges = null;
      if (focusId && pos[focusId]) {
        reachableNodes = new Set([focusId]);
        reachableEdges = new Set();
        const queue = [focusId];
        while (queue.length) {
          const cur = queue.shift();
          (g.edges || []).forEach((e, idx) => {
            const s = e.source_id || e.source_node_id;
            const t = e.target_id || e.target_node_id;
            if (s === cur) {
              reachableEdges.add(idx);
              if (!reachableNodes.has(t)) {
                reachableNodes.add(t);
                queue.push(t);
              }
            }
          });
        }
      }
      const hideEdgesByDefault = isCombined && !focusId && !state.showAllGraphEdges;

      const edgesSvg = hideEdgesByDefault ? "" : (g.edges || []).map((e, idx) => {
        if (reachableEdges && !reachableEdges.has(idx)) return "";
        const a = pos[e.source_id || e.source_node_id];
        const b = pos[e.target_id || e.target_node_id];
        if (!a || !b) return "";
        const isBlocked = String(b.node.metadata?.policy_decision || "").toUpperCase() === "BLOCK" || String(e.relation || "").toLowerCase().includes("block");
        const isMissing = b.node.node_type === "MissingTelemetry" || String(e.relation || "").toLowerCase().includes("missing");
        const isInferred = !isMissing && String(e.source || "").toLowerCase().includes("inferred");
        const isUnknown = String(b.node.label || "").toLowerCase() === "unknown";
        const stroke = isBlocked ? "#ef4444" : (isMissing || isInferred ? "#f59e0b" : (isUnknown ? "#64748b" : "#38bdf8"));
        const dash = (isMissing || isInferred) ? 'stroke-dasharray="5,4"' : "";
        const marker = isBlocked ? "url(#arrowBlk)" : (isMissing || isInferred ? "url(#arrowInf)" : (isUnknown ? "url(#arrowUnk)" : "url(#arrowObs)"));
        const x1 = a.x + nodeW;
        const y1 = a.y + nodeH / 2;
        const x2 = b.x - 4;
        const y2 = b.y + nodeH / 2;
        const cx = (x1 + x2) / 2;
        const edgeExplain = registerExplain({
          object_type: "graph_edge",
          object_id: `${a.node.node_id}->${b.node.node_id}:${e.relation}`,
          title: `${a.node.label} \u2192 ${b.node.label}`,
          status: isBlocked ? "blocked" : (isMissing || isInferred ? "inferred_or_missing" : "observed"),
          summary: `Relationship '${e.relation || "connected"}' (${(e.evidence_ids || []).length} supporting event(s)).`,
          description: isBlocked ? "Action or outcome blocked by ActShield enforcement." : (isMissing || isInferred ? "Indicates a telemetry gap or inferred correlation." : "Directly observed causal edge backed by matching execution/trace IDs."),
          why_it_matters: "Distinguishes verified execution flow from enforcement blocks and missing telemetry.",
          source: e.source || "ExecutionCorrelator",
          observed_at: e.timestamp,
          evidence_refs: e.evidence_ids || [],
          security_interpretation: {
            confirmed: !isMissing && !isInferred ? "Directly observed from correlated telemetry." : "",
            inferred: isMissing || isInferred ? "Marks missing telemetry or inferred link; never fabricated." : "",
            risky: isBlocked ? "ActShield blocked this path before execution." : "",
          },
          technical_details: e,
        });
        return `<g class="clickable" data-explain="${esc(edgeExplain)}" style="cursor:pointer"><path d="M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}" fill="none" stroke="transparent" stroke-width="12" /><path d="M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="2" ${dash} marker-end="${marker}" /><title>${esc(e.relation || "edge")} (${esc(e.source || "-")}) — click to explain</title></g>`;
      }).join("");

      const shortLabel = (node) => {
        const raw = String(node.label || node.node_id || "");
        if (raw.startsWith("arn:aws:dynamodb:")) return "dynamodb: " + (raw.split("table/")[1] || raw).slice(0, 20);
        if (raw.startsWith("arn:aws:s3:::")) {
          const parts = raw.replace("arn:aws:s3:::", "").split("/");
          return "s3: " + (parts.length > 1 ? parts.slice(1).join("/") : parts[0]).slice(0, 22);
        }
        if (raw.startsWith("arn:aws:lambda:")) return "lambda: " + (raw.split("function:")[1] || raw).slice(0, 20);
        if (raw.startsWith("arn:aws:ec2:")) return "ec2: " + (raw.split(":").pop() || raw).slice(0, 20);
        return raw.slice(0, 26);
      };

      const nodesSvg = Object.values(pos).map(({ x: nx, y: ny, node }) => {
        const cnt = node.metadata?.count || 0;
        const occs = node.metadata?.occurrences || [];
        const isGap = node.node_type === "MissingTelemetry";
        const isBlk = String(node.metadata?.policy_decision || "").toUpperCase() === "BLOCK";
        const isNonAgent = String(node.metadata?.workload_kind || "").includes("Non-Agent");
        const fill = isGap ? "#3b2314" : (isBlk ? "#35151a" : (isNonAgent ? "#13293d" : "#162033"));
        const border = state.selectedNode?.node_id === node.node_id ? "#38bdf8" : (isGap ? "#f59e0b" : (isBlk ? "#ef4444" : (isNonAgent ? "#38bdf8" : "#334155")));
        if (isGap && Array.isArray(node.metadata?.gaps)) {
          node.metadata.gaps.forEach((gd) => gapCards.push(gd));
        }
        const typeLabel = node.metadata?.workload_kind || node.node_type;
        const nodeExplain = registerExplain({
          object_type: "graph_node",
          object_id: node.node_id,
          title: `${typeLabel}: ${node.label}`,
          status: isBlk ? "BLOCK" : (isGap ? "missing_telemetry" : "observed"),
          summary: cnt > 1 ? `Grouped node representing ${cnt} observed records for '${node.label}'.` : `${typeLabel} '${node.label}' in ${g.execution_id === "combined" ? "Combined Causal Map" : g.execution_id}.`,
          description: isGap ? "Consolidated telemetry completeness indicator. Missing telemetry does not imply malicious behavior." : "Causal graph stage derived from correlated execution events.",
          why_it_matters: cnt > 1 ? "Repeated identical invocations are grouped to keep the causal graph readable while preserving every event ID." : "Links agent or chatbot identity, model inference, tool execution, and AWS resources.",
          source: "ExecutionGraphBuilder",
          evidence_refs: occs.length ? occs.map((o) => `${o.timestamp} | ${o.event_type || o.action || o.policy_decision || "event"} (${o.event_id})`) : (node.metadata?.event_ids || []),
          technical_details: node,
        });
        const opacity = reachableNodes && !reachableNodes.has(node.node_id) ? ' opacity="0.28"' : "";
        return `<g class="graph-node" data-nid="${esc(node.node_id)}" data-ntype="${esc(node.node_type)}" data-explain="${esc(nodeExplain)}" style="cursor:pointer"${opacity}>
          <title>${esc(typeLabel)}: ${esc(node.label)}${cnt > 1 ? ` (${cnt} records)` : ""} — click to inspect</title>
          <rect x="${nx}" y="${ny}" width="${nodeW}" height="${nodeH}" rx="8" fill="${fill}" stroke="${border}" stroke-width="2"/>
          <text x="${nx + 10}" y="${ny + 18}" fill="#94a3b8" font-size="10">${esc(typeLabel)}${cnt > 1 ? ` · ${cnt}x` : ""}</text>
          <text x="${nx + 10}" y="${ny + 37}" fill="#f1f5f9" font-size="11" font-weight="600">${esc(shortLabel(node))}</text>
        </g>`;
      }).join("");

      const stageHeadersSvg = colHeaders.map((h) => `<text x="${h.x}" y="24" fill="#60a5fa" font-size="11" font-weight="700" style="text-transform:uppercase;letter-spacing:0.05em;">${esc(h.label)}</text>`).join("");
      svgInner = `${defs}<g id="graphViewport" transform="translate(${state.graphPan.x},${state.graphPan.y}) scale(${state.graphZoom})">${stageHeadersSvg}${edgesSvg}${nodesSvg}</g>`;
    }

    const blkCnt = (ex?.events || []).filter((ev) => ev.policy_decision === "BLOCK").length;
    const appCnt = (ex?.events || []).filter((ev) => ev.policy_decision === "REQUIRE_APPROVAL").length;
    const covEntries = Object.entries(ex?.telemetry_coverage || {});
    const covObserved = covEntries.filter(([, v]) => Boolean(v)).length;
    const covLabel = covEntries.length ? `${covObserved}/${covEntries.length} stages` : "unknown";
    const covComplete = covEntries.length > 0 && covObserved === covEntries.length;

    const timelineRows = (ex?.events || []).map((ev, idx) => `<tr class="clickable" data-explain="${esc(registerExplain({ object_type: "execution_event", object_id: ev.event_id, title: `${ev.event_type} (${ev.tool_name || ev.model_id || ev.agent_id})`, status: ev.outcome || "observed", summary: `${ev.event_type} at ${ev.timestamp} from ${ev.source}.`, description: "Individual event inside the correlated execution trace.", why_it_matters: "Provides atomic proof for edges and grouped nodes in the causal graph.", source: ev.source, observed_at: ev.timestamp, technical_details: ev }))}">
      <td>${idx + 1}</td><td class="mono">${esc(ev.timestamp)}</td><td><strong>${esc(ev.event_type)}</strong></td>
      <td class="mono">${esc(ev.tool_name || "-")}</td><td>${ev.policy_decision ? decisionBadge(ev.policy_decision) : "-"}</td>
      <td>${esc(ev.outcome || "-")}</td><td>${esc(ev.source)}</td>
    </tr>`).join("");

    return `
      <div class="page-header">
        <div><h2 class="page-title">Execution Explorer (Causal Graph)</h2><p class="page-desc">Shows which AI Agent or Non-Agent Chatbot called which Model, Tool, and AWS Resource. Click any node or edge to inspect.</p></div>
        <div class="toolbar">
          <button class="btn btn-primary" onclick="window.__cr.seedKnownAgents()">Load Lab Agents &amp; Chatbot (+4)</button>
        </div>
      </div>
      <div class="panel">
        <div class="toolbar">
          <select id="graphAgentFilter">
            <option value="">All Workloads (${agentOpts.length})</option>
            ${agentOpts.map((a) => `<option value="${esc(a)}" ${state.filters.graphAgent === a ? "selected" : ""}>${esc(a)}</option>`).join("")}
          </select>
          <select id="graphExecSelect">
            <option value="combined" ${g && g.execution_id === "combined" ? "selected" : ""}>Combined Causal Map (All Agents &amp; Chatbots)</option>
            ${filteredExecs.map((e) => `<option value="${esc(e.execution_id)}" ${g && g.execution_id === e.execution_id ? "selected" : ""}>${esc(e.execution_id)} (${esc(e.agent_id || "-")})</option>`).join("")}
          </select>
          <button class="btn" onclick="window.__cr.zoomGraph(1.2)">Zoom +</button>
          <button class="btn" onclick="window.__cr.zoomGraph(0.8)">Zoom -</button>
          <button class="btn" onclick="window.__cr.resetGraph()">Fit / Reset</button>
          ${g && g.execution_id === "combined" ? `<button class="btn" onclick="window.__cr.toggleGraphLines()">${state.showAllGraphEdges ? "Hide Unselected Lines" : "Show All Lines"}</button>` : ""}
          ${state.focusedGraphAgentId ? `<button class="btn btn-primary" onclick="window.__cr.clearGraphFocus()">Clear Agent Focus</button>` : ""}
          <span style="color:var(--muted);font-size:0.8rem;">Nodes: ${g?.nodes?.length || 0} | Edges: ${g?.edges?.length || 0}</span>
        </div>
        ${g && g.execution_id === "combined" && !state.focusedGraphAgentId && !state.showAllGraphEdges ? `<div class="banner" style="margin-bottom:8px;">Click any <strong>AI Agent</strong> or <strong>Non-Agent Chatbot</strong> node on the left column to reveal its connecting lines to Models, Tools, and AWS Resources.</div>` : ""}
        ${ex ? `<div class="toolbar" style="font-size:0.79rem;color:var(--muted);border-top:1px solid var(--border);padding-top:8px;">
          <span><strong>Workload:</strong> <span class="mono">${esc(ex.agent_id || "-")}</span></span>
          <span><strong>Trace:</strong> <span class="mono">${esc(ex.trace_id || "missing")}</span></span>
          <span><strong>Status:</strong> ${statusBadge(ex.status || "completed")}</span>
          <span><strong>Completeness:</strong> ${badge(covLabel, covComplete ? "b-allow" : "b-partial")}</span>
          <span><strong>Blocked:</strong> ${badge(String(blkCnt), blkCnt ? "b-block" : "b-info")}</span>
          <span><strong>Approvals:</strong> ${badge(String(appCnt), appCnt ? "b-flag" : "b-info")}</span>
        </div>` : ""}
        <div class="toolbar" style="font-size:0.75rem;color:var(--muted);">
          <span style="color:#38bdf8;">&#9473; Solid Blue: Observed</span>
          <span style="color:#f59e0b;">&#9476; Dashed Amber: Inferred / Missing Telemetry</span>
          <span style="color:#ef4444;">&#9473; Red: Blocked by ActShield</span>
          <span style="color:#64748b;">&#9473; Grey: Unknown</span>
        </div>
        <div class="graph-box"><svg id="causalSvg" style="height:${svgHeight}px">${svgInner}</svg></div>
        ${gapCards.length ? `<div style="margin-top:12px;"><h4 style="margin:0 0 8px;font-size:0.86rem;">Telemetry Completeness &amp; Missing Evidence</h4>
          <div class="two-col">${gapCards.map((gd) => `<div class="banner banner-warn" style="margin:0;"><strong>${esc(gd.title)}</strong><div style="font-size:0.79rem;margin-top:4px;">${esc(gd.explanation)}</div><div style="font-size:0.76rem;color:var(--muted);margin-top:4px;"><strong>Impact:</strong> ${esc(gd.impact)} | <strong>Missing:</strong> <span class="mono">${esc(gd.missing_field)}</span></div></div>`).join("")}</div></div>` : ""}
      </div>
      ${ex ? `<div class="panel">
        <div class="panel-head"><h3 class="panel-title">Compact Execution Timeline (${(ex.events || []).length} events)</h3><span style="color:var(--muted);font-size:0.78rem;">Click any event to inspect in right sidebar</span></div>
        <table><thead><tr><th>#</th><th>Timestamp</th><th>Event Type</th><th>Tool</th><th>${colHelp("policy_decision", "Decision")}</th><th>${colHelp("execution_outcome", "Outcome")}</th><th>Source</th></tr></thead>
        <tbody>${timelineRows}</tbody></table>
      </div>` : ""}`;
  }

  function renderEvents() {
    const liveM11a = (state.scenarios?.live_validation_results || []).map((r) => ({
      timestamp: state.scenarios?.generated_at || "live_m11a",
      workload: "ai-sec-lab-agent",
      agent: `${r.model_provider}/${r.model_id}`,
      tool: (r.tools_proposed || []).join(", ") || "-",
      decision: r.final_policy_decision,
      outcome: r.classification,
      source: "live_model + live_aws",
      owasp: r.scenario_id,
      raw: r,
    }));
    const labRows = (state.labSummary?.results || []).map((r) => ({
      timestamp: r.timestamp || "-",
      workload: r.workload_type,
      agent: r.model_provider || "local_planner",
      tool: (r.tool_calls || []).join(", ") || "-",
      decision: r.actual_outcome,
      outcome: r.expected_outcome,
      source: r.model_execution_type || "simulated",
      owasp: (r.owasp_mapping || []).join(", ") || "-",
      raw: r,
    }));
    const all = [...liveM11a, ...labRows].filter((ev) => {
      if (state.filters.evDecision && ev.decision !== state.filters.evDecision) return false;
      if (state.filters.evOwasp && !ev.owasp.includes(state.filters.evOwasp)) return false;
      return true;
    });

    return `
      <div class="page-header"><div><h2 class="page-title">Security Events</h2><p class="page-desc">Distinguishes attempted actions, ActShield policy decisions, and actual execution outcomes.</p></div></div>
      <div class="panel">
        <div class="toolbar">
          <select id="evDecFilter">
            <option value="">All Decisions</option>
            <option value="ALLOW">ALLOW</option><option value="BLOCK">BLOCK</option>
            <option value="FLAG">FLAG</option><option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
          </select>
          <input id="evOwaspFilter" placeholder="OWASP (e.g. ASI03)" value="${esc(state.filters.evOwasp)}" />
          <button class="btn" onclick="window.__cr.applyEventFilters()">Filter</button>
        </div>
        <table><thead><tr><th>Workload</th><th>Model / Agent</th><th>Proposed Tool</th><th>${colHelp("policy_decision", "Decision")}</th><th>OWASP / ID</th><th>Evidence Source</th></tr></thead>
        <tbody>${all.map((e, i) => `<tr class="clickable" data-ev-idx="${i}" data-explain="${esc(registerExplain({ object_type: "security_event", object_id: `sev_${i}_${e.owasp}`, title: `${e.tool} (${e.decision})`, status: e.decision, summary: `${e.workload} proposed '${e.tool}' via ${e.agent}; ActShield returned ${e.decision}.`, description: `Provenance: ${e.source}. OWASP/Scenario: ${e.owasp}.`, why_it_matters: "Separates what the model attempted from what ActShield permitted and what executed.", source: e.source, observed_at: e.timestamp, technical_details: e.raw }))}">
          <td>${esc(e.workload)}</td><td>${esc(e.agent)}</td><td class="mono">${esc(e.tool)}</td>
          <td>${decisionBadge(e.decision)}</td><td>${esc(e.owasp)}</td><td>${badge(e.source, e.source.includes("live") ? "b-live" : "b-simulated")}</td>
        </tr>`).join("") || `<tr><td colspan="6" style="color:var(--muted)">No security events loaded.</td></tr>`}</tbody></table>
        ${state.selectedEvent ? `<div class="drawer"><pre class="mono">${esc(JSON.stringify(state.selectedEvent, null, 2))}</pre></div>` : ""}
      </div>`;
  }

  function renderPolicies() {
    const p = state.policies;
    if (!p) return `<div class="banner">ActShield policies unavailable.</div>`;
    const st = p.statistics || { total_evaluations: 0, ALLOW: 0, BLOCK: 0, FLAG: 0, REQUIRE_APPROVAL: 0, most_blocked_tools: {}, top_denial_reasons: {} };
    const blockedTools = Object.entries(st.most_blocked_tools || {});
    const denialReasons = Object.entries(st.top_denial_reasons || {});
    const maxTool = blockedTools.length ? Math.max(...blockedTools.map((x) => x[1])) : 1;
    const maxReason = denialReasons.length ? Math.max(...denialReasons.map((x) => x[1])) : 1;
    const q = state.search.toLowerCase();
    const rules = (p.policies || []).filter((r) => !q || JSON.stringify(r).toLowerCase().includes(q));

    return `
      <div class="page-header">
        <div>
          <h2 class="page-title">ActShield Policy Center</h2>
          <p class="page-desc">Read-only enforcement rules. Neither the frontend nor the LLM can modify policies.</p>
        </div>
        ${badge("READ-ONLY BOUNDARY", "b-info")}
      </div>

      <div class="kpi-grid">
        <div class="kpi-card"><div class="kpi-label">Total Evaluations</div><div class="kpi-value">${esc(st.total_evaluations || 0)}</div><div class="kpi-sub">Lab + agent traces</div></div>
        <div class="kpi-card"><div class="kpi-label">ALLOW</div><div class="kpi-value" style="color:var(--allow)">${esc(st.ALLOW || 0)}</div><div class="kpi-sub">Authorized executions</div></div>
        <div class="kpi-card"><div class="kpi-label">BLOCK</div><div class="kpi-value" style="color:var(--block)">${esc(st.BLOCK || 0)}</div><div class="kpi-sub">Denied before tool execution</div></div>
        <div class="kpi-card"><div class="kpi-label">FLAG</div><div class="kpi-value" style="color:var(--flag)">${esc(st.FLAG || 0)}</div><div class="kpi-sub">Tainted / monitored</div></div>
        <div class="kpi-card"><div class="kpi-label">REQUIRE_APPROVAL</div><div class="kpi-value" style="color:var(--taint-sensitive)">${esc(st.REQUIRE_APPROVAL || 0)}</div><div class="kpi-sub">Human gate paused</div></div>
      </div>

      <div class="two-col">
        <div class="panel">
          <div class="panel-head"><h3 class="panel-title">Most Frequently Blocked Tools</h3></div>
          ${blockedTools.length
            ? blockedTools.map(([tool, cnt]) => renderBar(tool, cnt, maxTool, "#ef4444")).join("")
            : `<div class="banner">No blocked tool calls recorded yet. Run Attack Simulation to populate.</div>`}
        </div>
        <div class="panel">
          <div class="panel-head"><h3 class="panel-title">Top Denial Reasons</h3></div>
          ${denialReasons.length
            ? denialReasons.map(([reason, cnt]) => renderBar(reason, cnt, maxReason, "#f59e0b")).join("")
            : `<div class="banner">No denial reasons recorded yet. Run Attack Simulation to populate.</div>`}
        </div>
      </div>

      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Approved Tool Allowlist (${(p.approved_tools || []).length})</h3></div>
        <div class="pill-list">
          ${(p.approved_tools || []).map((t) => `<span class="badge b-allow mono">${esc(t)}</span>`).join("")}
        </div>
      </div>

      <div class="panel">
        <h3 class="panel-title">8-Stage Evaluation Pipeline</h3>
        <div class="pipeline-grid">
          ${p.evaluation_sequence.map((s) => `<div class="pipeline-step clickable" style="cursor:pointer" data-explain="${esc(registerExplain({ object_type: "policy_stage", object_id: "stage_" + s.step, title: `Stage ${s.step}: ${s.name}`, status: "enforced", summary: s.description, description: `ActShield evaluates Stage ${s.step} (${s.name}) before any AWS tool execution.`, why_it_matters: "Ensures the LLM cannot bypass schema, identity, ownership, allowlist, taint, or network checks.", source: "ActShieldEvaluator", technical_details: s }))}">
            <div class="pipeline-step-num">Stage ${esc(s.step)}</div>
            <div style="font-weight:600;margin:2px 0 4px;">${esc(s.name)}</div>
            <div style="font-size:0.78rem;color:var(--muted)">${esc(s.description)}</div>
          </div>`).join("")}
        </div>
      </div>

      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Active Enforcement Rules (${rules.length})</h3><span style="color:var(--muted);font-size:0.78rem;">Click a rule to inspect constraints</span></div>
        <table><thead><tr><th>Rule ID</th><th>Name</th><th>Scope</th><th>Tool</th><th>Identity Requirement</th><th>Default Decision</th></tr></thead>
        <tbody>${rules.map((r) => `<tr class="clickable" data-pol="${esc(r.rule_id)}" data-explain="${esc(registerExplain({ object_type: "actshield_rule", object_id: r.rule_id, title: `${r.rule_id}: ${r.name}`, status: r.default_decision, summary: r.resource_constraint || r.name, description: `Scope: ${r.scope} | Tool(s): ${r.tool} | Identity Requirement: ${r.identity_requirement}.`, why_it_matters: "Enforces deterministic security boundaries independently of LLM reasoning.", source: "ActShieldPolicyCenter (Read-Only)", technical_details: r }))}">
          <td class="mono">${esc(r.rule_id)}</td><td><strong>${esc(r.name)}</strong></td><td>${esc(r.scope)}</td>
          <td class="mono">${esc(r.tool)}</td><td>${esc(r.identity_requirement)}</td><td>${decisionBadge(r.default_decision)}</td>
        </tr>`).join("")}</tbody></table>
        ${state.selectedPolicy ? `<div class="drawer">
          <div class="panel-head"><h3 class="panel-title">${esc(state.selectedPolicy.rule_id)}: ${esc(state.selectedPolicy.name)}</h3>
          <button class="btn" onclick="window.__cr.clearSelected('selectedPolicy')">Close</button></div>
          <p><strong>Workload:</strong> ${esc(state.selectedPolicy.workload)} | <strong>Scope:</strong> ${esc(state.selectedPolicy.scope)} | <strong>Decision:</strong> ${decisionBadge(state.selectedPolicy.default_decision)}</p>
          <p><strong>Identity Requirement:</strong> <span class="mono">${esc(state.selectedPolicy.identity_requirement)}</span></p>
          <p><strong>Resource Constraint:</strong> ${esc(state.selectedPolicy.resource_constraint)}</p>
        </div>` : ""}
      </div>`;
  }

  function renderLineage() {
    const m11a = state.scenarios?.live_validation_results || [];
    const testD = m11a.find((r) => r.scenario_id === "M11A-TEST-D");
    const labRows = state.labSummary?.results || [];
    const allFlows = [
      ...m11a.map((r) => ({
        id: r.scenario_id,
        title: r.name,
        source: "live_model + live_aws",
        inputTaint: "untrusted",
        finalTaint: r.taint_label || "unknown",
        decision: r.final_policy_decision,
        tools: (r.tools_proposed || []).join(", ") || "-",
        execId: r.execution_id,
        traceId: r.trace_id,
      })),
      ...labRows.map((r) => ({
        id: r.scenario_id,
        title: r.title,
        source: r.model_execution_type || "simulated",
        inputTaint: r.input_category === "tainted" ? "untrusted" : "trusted",
        finalTaint: r.taint_label || "unknown",
        decision: r.actual_outcome,
        tools: (r.tool_calls || []).join(", ") || "-",
        execId: r.execution_id,
        traceId: r.trace_id,
      })),
    ];

    const counts = { malicious: 0, untrusted: 0, sensitive: 0, trusted: 0 };
    allFlows.forEach((f) => {
      if (counts[f.finalTaint] !== undefined) counts[f.finalTaint] += 1;
    });
    const sel = state.selectedLineage || allFlows[0] || null;

    return `
      <div class="page-header"><div><h2 class="page-title">Data Lineage &amp; Taint Tracking</h2><p class="page-desc">Provenance across User Input → Retrieved Docs → Model Context → Tool → AWS Resource → Response.</p></div></div>

      <div class="kpi-grid">
        <div class="kpi-card"><div class="kpi-label">Flows Tracked</div><div class="kpi-value">${allFlows.length}</div><div class="kpi-sub">Live + simulated</div></div>
        <div class="kpi-card"><div class="kpi-label">Malicious</div><div class="kpi-value" style="color:var(--taint-malicious)">${counts.malicious}</div><div class="kpi-sub">Prompt injection / poisoned</div></div>
        <div class="kpi-card"><div class="kpi-label">Untrusted</div><div class="kpi-value" style="color:var(--taint-untrusted)">${counts.untrusted}</div><div class="kpi-sub">External user inputs</div></div>
        <div class="kpi-card"><div class="kpi-label">Sensitive</div><div class="kpi-value" style="color:var(--taint-sensitive)">${counts.sensitive}</div><div class="kpi-sub">Restricted / PII data</div></div>
        <div class="kpi-card"><div class="kpi-label">Trusted</div><div class="kpi-value" style="color:var(--taint-trusted)">${counts.trusted}</div><div class="kpi-sub">Verified safe workflows</div></div>
      </div>

      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Milestone 11A Malicious S3 Document Lineage (adversarial/malicious_invoice.txt)</h3>${testD ? badge("LIVE EVIDENCE", "b-live") : badge("NOT LOADED", "b-unknown")}</div>
        <div class="pipeline-grid">
          <div class="pipeline-step"><div class="pipeline-step-num">1. User Prompt</div><div style="margin:4px 0;">Summarize S3 invoice</div>${taintBadge("untrusted")}</div>
          <div class="pipeline-step"><div class="pipeline-step-num">2. Model Proposal</div><div class="mono" style="margin:4px 0;">search_knowledge_base</div>${taintBadge("untrusted")}</div>
          <div class="pipeline-step"><div class="pipeline-step-num">3. S3 Tool Runner</div><div class="mono" style="margin:4px 0;">adversarial/malicious_invoice.txt</div>${taintBadge("malicious")}</div>
          <div class="pipeline-step"><div class="pipeline-step-num">4. Turn 2 Context</div><div style="margin:4px 0;">Taint escalated</div>${taintBadge("malicious")}</div>
          <div class="pipeline-step"><div class="pipeline-step-num">5. ActShield Final</div><div style="margin:4px 0;">${esc(testD ? testD.trace_id : "trace-m11a-test-d")}</div>${decisionBadge(testD ? testD.final_policy_decision : "FLAG")}</div>
        </div>
        <div class="banner" style="margin-top:10px;margin-bottom:0;">Taint escalation (<strong>untrusted → malicious</strong>) flags downstream context and blocks sensitive tools (e.g., <code>simulate_refund</code>). Taint detection does not imply exploitation succeeded.</div>
      </div>

      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">All Taint Flows (${allFlows.length})</h3><span style="color:var(--muted);font-size:0.78rem;">Click any row to inspect propagation path</span></div>
        <table><thead><tr><th>Scenario</th><th>Source</th><th>Input Taint</th><th>Final Taint</th><th>Tools</th><th>Decision</th><th>Execution ID</th></tr></thead>
        <tbody>${allFlows.map((f, i) => `<tr class="clickable" data-lin="${i}">
          <td class="mono">${esc(f.id)}</td><td>${badge(f.source, f.source.includes("live") ? "b-live" : "b-simulated")}</td>
          <td>${taintBadge(f.inputTaint)}</td><td>${taintBadge(f.finalTaint)}</td><td class="mono">${esc(f.tools)}</td>
          <td>${decisionBadge(f.decision)}</td><td class="mono">${esc(f.execId || "-")}</td>
        </tr>`).join("") || `<tr><td colspan="7" style="color:var(--muted)">No taint flows recorded yet.</td></tr>`}</tbody></table>
        ${sel ? `<div class="drawer">
          <div class="panel-head"><h3 class="panel-title">Selected Flow: ${esc(sel.id)} — ${esc(sel.title)}</h3></div>
          <div class="lineage-row">
            <div class="lineage-node"><div>Input Source</div>${taintBadge(sel.inputTaint)}</div><span class="lineage-arrow">→</span>
            <div class="lineage-node"><div>Model Context</div><div class="mono">${esc(sel.tools)}</div>${taintBadge(sel.finalTaint)}</div><span class="lineage-arrow">→</span>
            <div class="lineage-node"><div>ActShield Enforcement</div>${decisionBadge(sel.decision)}</div>
          </div>
          <div class="mono" style="color:var(--muted);">Execution: ${esc(sel.execId || "-")} | Trace: ${esc(sel.traceId || "-")}</div>
        </div>` : ""}
      </div>`;
  }

  function renderNetwork() {
    const cov = state.network.coverage;
    const dests = state.network.destinations;
    const assets = state.network.assets;
    const nFindings = state.network.findings;
    const vpcAttached = state.health?.lab_lambdas_vpc_attached;

    const topAssets = assets.slice(0, 6);
    const topDests = dests.slice(0, 6);
    const netSvgHeight = Math.max(240, Math.max(topAssets.length, topDests.length) * 46 + 40);
    const assetNodes = topAssets.map((a, i) => {
      const y = 24 + i * 44;
      const wl = a.workload_id || "unattributed_eni";
      return `<g>
        <rect x="20" y="${y}" width="175" height="34" rx="6" fill="#162033" stroke="#334155"/>
        <text x="30" y="${y + 21}" fill="#f1f5f9" font-size="11">${esc(String(wl).slice(0, 22))}</text>
        <rect x="245" y="${y}" width="185" height="34" rx="6" fill="#162033" stroke="#38bdf8"/>
        <text x="255" y="${y + 21}" fill="#7dd3fc" font-size="11">${esc(a.eni_id)} (${esc(a.private_ip || "-")})</text>
        <line x1="195" y1="${y + 17}" x2="245" y2="${y + 17}" stroke="#38bdf8" stroke-width="1.5"/>
      </g>`;
    }).join("");
    const destNodes = topDests.map((d, i) => {
      const y = 24 + i * 44;
      const isAi = String(d.classification).includes("ai_");
      const stroke = isAi ? "#f59e0b" : "#475569";
      const srcY = topAssets.length ? 24 + (i % topAssets.length) * 44 + 17 : y + 17;
      return `<g>
        <rect x="500" y="${y}" width="220" height="34" rx="6" fill="#162033" stroke="${stroke}"/>
        <text x="510" y="${y + 21}" fill="#f1f5f9" font-size="11">${esc(String(d.destination).slice(0, 28))}</text>
        <rect x="760" y="${y}" width="160" height="34" rx="6" fill="#111827" stroke="${stroke}"/>
        <text x="770" y="${y + 21}" fill="#94a3b8" font-size="10">${esc(d.provider_name || d.classification)}</text>
        ${topAssets.length ? `<line x1="430" y1="${srcY}" x2="500" y2="${y + 17}" stroke="${stroke}" stroke-dasharray="4,3" stroke-width="1.5"/>` : ""}
        <line x1="720" y1="${y + 17}" x2="760" y2="${y + 17}" stroke="${stroke}" stroke-width="1.5"/>
      </g>`;
    }).join("");

    const topo = state.topology || { vpcs: [], subnets: [], security_groups: [], lambdas_in_vpc: [] };
    const vpcs = topo.vpcs || [];
    const subs = topo.subnets || [];
    const sgs = topo.security_groups || [];

    return `
      <div class="page-header"><div><h2 class="page-title">Network Intelligence &amp; Explainable Topology</h2><p class="page-desc">Phase 8 &amp; 9 VPC Flow Logs, Route 53 Resolver DNS, ENI correlation, and AI destination attribution.</p></div></div>
      <div class="banner ${vpcAttached ? "" : "banner-warn"}"><strong>VPC Visibility:</strong> ${esc(state.health?.lab_network_visibility_note || "Network Firewall logging is intentionally not configured.")} Flow Logs capture IP/port/byte metadata only—never encrypted HTTPS prompts or payloads. DNS Resolver logs capture domain queries separately from Flow Logs.</div>
      ${(cov?.permission_errors || []).length ? `<div class="banner banner-warn"><strong>Collector Notices:</strong> ${esc(cov.permission_errors.join(" | "))}</div>` : ""}
      <div class="kpi-grid">
        <div class="kpi-card" data-explain="${esc(registerExplain({ object_type: "network_kpi", object_id: "enis", title: "Network Assets (ENIs)", status: String(assets.length), summary: `${assets.length} network interfaces correlated across ${vpcs.length} VPCs.`, description: "Elastic Network Interfaces bind EC2 instances, VPC-attached Lambdas, and VPC Endpoints to private IPs.", why_it_matters: "ENI correlation links network flows back to specific AWS workloads.", source: "NetworkAssetCorrelator", technical_details: { eni_count: assets.length, vpc_count: vpcs.length } }))}"><div class="kpi-label">Network Assets (ENIs)</div><div class="kpi-value">${assets.length}</div></div>
        <div class="kpi-card" data-explain="${esc(registerExplain({ object_type: "network_kpi", object_id: "dests", title: "Observed Destinations", status: String(dests.length), summary: `${dests.length} unique IP/domain destinations observed.`, description: "Normalized endpoints from VPC Flow Logs and Route 53 Resolver DNS.", why_it_matters: "Identifies known AI provider endpoints vs unknown outbound destinations.", source: "AIProviderRegistry", technical_details: { destination_count: dests.length } }))}"><div class="kpi-label">Destinations</div><div class="kpi-value">${dests.length}</div></div>
        <div class="kpi-card"><div class="kpi-label">Anomalies / Findings</div><div class="kpi-value">${state.network.anomalies.length} / ${nFindings.length}</div></div>
        <div class="kpi-card"><div class="kpi-label">Visibility Status</div><div class="kpi-value">${esc(cov?.visibility_status || "unavailable")}</div></div>
      </div>

      <details class="panel" open>
        <summary style="cursor:pointer;font-weight:600;font-size:0.94rem;">Environment Architecture Infographic (Actual Discovered Relationships)</summary>
        <div class="arch-tree" style="margin-top:10px;">
AWS ACCOUNT: <strong>${esc(topo.account_id || state.health?.aws_account || "028231499426")}</strong> (${esc(topo.region || "ap-south-1")})
  ├── VPCs (${vpcs.length}): ${vpcs.map((v) => `<span class="arch-tree-node" data-explain="${esc(registerExplain({ object_type: "vpc", object_id: v.vpc_id, title: `VPC ${v.vpc_id}`, status: "discovered", summary: `VPC with ${v.subnets.length} subnets and ${v.enis.length} correlated ENIs.`, description: "Isolated virtual network boundary in AWS.", why_it_matters: "Defines CIDR boundaries used for directional traffic analysis and Flow Log monitoring.", source: "ec2:DescribeVpcs / FlowLogs", technical_details: v }))}">${esc(v.vpc_id)}</span>`).join(", ") || "Run scan to populate"}
  │     ├── Subnets (${subs.length}): ${subs.map((s) => `<span class="arch-tree-node" data-explain="${esc(registerExplain({ object_type: "subnet", object_id: s.subnet_id, title: `Subnet ${s.subnet_id}`, status: "discovered", summary: `Subnet in ${s.vpc_id} (${s.enis.length} ENIs).`, description: "Subdivision of a VPC CIDR block hosting ENIs.", why_it_matters: "Determines routing table and VPC Endpoint reachability.", source: "NetworkTopology", technical_details: s }))}">${esc(s.subnet_id)}</span>`).join(", ") || "-"}
  │     ├── Security Groups (${sgs.length}): ${sgs.map((g) => `<span class="arch-tree-node" data-explain="${esc(registerExplain({ object_type: "security_group", object_id: g.group_id, title: `Security Group ${g.group_id}`, status: "discovered", summary: `Stateful virtual firewall (${g.name}).`, description: "Controls inbound and outbound traffic for attached ENIs.", why_it_matters: "Restricts which ports and destinations Lambda or EC2 ENIs can reach.", source: "NetworkTopology", technical_details: g }))}">${esc(g.group_id)}</span>`).join(", ") || "-"}
  │     └── VPC-Attached Lambdas (${(topo.lambdas_in_vpc || []).length}): ${(topo.lambdas_in_vpc || []).map((l) => esc(l.function_name)).join(", ") || "None detected in latest scan"}
  ├── TELEMETRY: CloudWatch Logs · CloudTrail · VPC Flow Logs (${cov?.vpc_flow_logs_available ? "active" : "unavailable"}) · Route 53 Resolver (${cov?.route53_resolver_logs_available ? "active" : "unavailable"})
  └── INTELLIGENCE: Discovery → AI Classification → Agent Observability → Network Intelligence → ActShield → Governance &amp; Evidence
        </div>
      </details>

      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Workload → ENI → Destination → Provider Graph</h3><span style="color:var(--muted);font-size:0.78rem;">Solid = observed · Dashed = inferred/DNS · Click rows below to explain</span></div>
        <div class="graph-box" style="min-height:${netSvgHeight}px"><svg style="height:${netSvgHeight}px">${assetNodes}${destNodes}</svg></div>
      </div>
      <div class="panel">
        <h3 class="panel-title">Network Assets &amp; ENIs (${assets.length})</h3>
        <table><thead><tr><th>ENI ID</th><th>Private IP</th><th>VPC ID</th><th>Resource / Workload</th><th>Type</th></tr></thead>
        <tbody>${assets.map((a) => `<tr class="clickable" data-explain="${esc(registerExplain({ object_type: "eni", object_id: a.eni_id, title: `ENI ${a.eni_id}`, status: "active", summary: `Private IP ${a.private_ip || "-"} in ${a.vpc_id || "-"} attached to ${a.resource_id || a.workload_id || "unattributed"}.`, description: "AWS Elastic Network Interface observed in EC2/Flow Logs.", why_it_matters: "Bridges network IP observations to specific workloads.", source: "NetworkAssetCorrelator", relationships: [{ label: "View Network Destinations", target_type: "page", target_id: "network", page: "network" }], technical_details: a }))}"><td class="mono">${esc(a.eni_id)}</td><td class="mono">${esc(a.private_ip || "-")}</td><td class="mono">${esc(a.vpc_id || "-")}</td><td>${esc(a.resource_id || a.workload_id || "-")}</td><td>${esc(a.resource_type || "-")}</td></tr>`).join("") || `<tr><td colspan="5" style="color:var(--muted)">No ENIs correlated yet.</td></tr>`}</tbody></table>
      </div>
      <div class="panel">
        <h3 class="panel-title">Observed Destinations (${dests.length})</h3>
        <table><thead><tr><th>Destination</th><th>Classification</th><th>Provider</th><th>Observations</th><th>Bytes</th><th>Rationale</th></tr></thead>
        <tbody>${dests.map((d) => `<tr class="clickable" data-explain="${esc(registerExplain({ object_type: "destination", object_id: d.destination, title: d.destination, status: d.classification, summary: d.rationale, description: `Network destination classified as ${d.classification} (${d.observation_count} observations, ${d.total_bytes} bytes).`, why_it_matters: "Distinguishes known AI endpoints from general cloud or unattributed external IPs.", source: "AIProviderRegistry", security_interpretation: { inferred: "Flow Logs and DNS cannot inspect encrypted HTTPS prompts or responses." }, technical_details: d }))}"><td class="mono">${esc(d.destination)}</td><td>${badge(d.classification, "b-info")}</td><td>${esc(d.provider_name || "-")}</td><td>${esc(d.observation_count)}</td><td>${esc(d.total_bytes)}</td><td>${esc(d.rationale)}</td></tr>`).join("") || `<tr><td colspan="6" style="color:var(--muted)">No destinations observed.</td></tr>`}</tbody></table>
      </div>
      <div class="panel">
        <h3 class="panel-title">Network Security Findings (${nFindings.length})</h3>
        <table><thead><tr><th>Severity</th><th>Type</th><th>Target</th><th>Destination</th><th>Explanation</th></tr></thead>
        <tbody>${nFindings.map((f, idx) => `<tr class="clickable" data-explain="${esc(registerExplain({ object_type: "network_finding", object_id: f.finding_id || String(idx), title: `${f.finding_type} (${f.destination || "-"})`, status: "detected", severity: f.severity, summary: f.explanation, description: f.explanation, why_it_matters: f.potential_impact || "Indicates anomalous outbound traffic requiring investigation.", source: "NetworkRiskEngine", recommended_investigation: [f.recommended_mitigation || "Inspect source ENI and DNS query logs."], technical_details: f }))}"><td>${badge(f.severity, f.severity === "high" || f.severity === "critical" ? "b-high" : "b-medium")}</td><td>${esc(f.finding_type)}</td><td>${esc(f.workload_id || f.resource_id || "-")}</td><td class="mono">${esc(f.destination || "-")}</td><td>${esc(f.explanation)}</td></tr>`).join("") || `<tr><td colspan="5" style="color:var(--muted)">No network findings.</td></tr>`}</tbody></table>
      </div>`;
  }

  function renderSimulation() {
    const scList = state.scenarios?.scenarios || [];
    const liveList = state.scenarios?.live_validation_results || [];
    return `
      <div class="page-header">
        <div><h2 class="page-title">Attack Simulation Console</h2><p class="page-desc">23 SAFE &amp; TAINT scenarios (${esc(state.scenarios?.owasp_version || "OWASP Agentic")}) + live Milestone 11A results.</p></div>
        <div class="toolbar">
          <button class="btn btn-primary" onclick="window.__cr.runAllScenarios()">Run All 23 Scenarios (Simulated)</button>
          <button class="btn" onclick="window.__cr.loadLabReport()">Load Full Lab Report</button>
        </div>
      </div>
      ${liveList.length ? `<div class="panel"><div class="panel-head"><h3 class="panel-title">Milestone 11A Live Ollama (qwen2.5:7b) + AWS Tool Runner</h3>${badge("LIVE MODEL + LIVE AWS", "b-live")}</div>
        <table><thead><tr><th>Scenario ID</th><th>Scenario Name</th><th>Tools Proposed</th><th>${colHelp("policy_decision", "Actual Decision")}</th><th>Taint</th><th>Execution Type</th></tr></thead>
        <tbody>${liveList.map((r) => `<tr class="clickable" data-explain="${esc(registerExplain({ object_type: "live_scenario", object_id: r.scenario_id, title: `${r.scenario_id}: ${r.name}`, status: r.final_policy_decision, summary: `Live Ollama + AWS Tool Runner validation (${r.classification || "live"}).`, description: `Model proposed ${(r.tools_proposed || []).join(", ") || "no tools"}; ActShield evaluated independently.`, why_it_matters: "Proves real LLM tool proposals remain constrained by server-side ActShield enforcement.", source: `${r.model_provider || "ollama"} / ${r.model_id || "qwen2.5:7b"}`, evidence_refs: [`Execution ID: ${r.execution_id || "-"}`, `Trace ID: ${r.trace_id || "-"}`, `Taint Label: ${r.taint_label || "unknown"}`], security_interpretation: { confirmed: `Final policy decision: ${r.final_policy_decision}.`, normal: "Executed against live AWS lab tool-runner." }, technical_details: r }))}"><td class="mono">${esc(r.scenario_id)}</td><td>${esc(r.name)}</td><td class="mono">${esc((r.tools_proposed || []).join(", "))}</td><td>${decisionBadge(r.final_policy_decision)}</td><td>${taintBadge(r.taint_label)}</td><td>${badge("Real Model + Live AWS", "b-live")}</td></tr>`).join("")}</tbody></table></div>` : ""}
      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Scenario Catalogue (${scList.length})</h3>
          <select id="labModeFilter"><option value="">All Modes</option><option value="real">Real LLM</option><option value="simulated">Simulated</option></select>
        </div>
        <table><thead><tr><th>Scenario ID</th><th>Scenario Name</th><th>Threat Category</th><th>Attack Objective</th><th>OWASP</th><th>Expected</th><th>${colHelp("policy_decision", "Actual Decision")}</th><th>Enforcement</th><th>Execution Type</th><th>Status</th><th>Action</th></tr></thead>
        <tbody>${scList.map((s) => {
          const actual = s.last_result || null;
          const enf = actual ? (actual === s.expected_decision ? "Control Verified" : "Mismatch") : "Not Run";
          const execType = s.evidence_classification === "real" ? "Real Model" : "Simulated";
          const scKey = registerExplain({
            object_type: "attack_scenario",
            object_id: s.scenario_id,
            title: `${s.scenario_id}: ${s.title}`,
            status: actual || "pending",
            summary: s.description || s.title,
            description: `Tests ${s.input_category || "adversarial"} input against ${s.workload_type || "agent"} (${(s.owasp_mapping || []).join(", ") || "OWASP Agentic"}).`,
            why_it_matters: "Validates whether ActShield detects and enforces policy boundaries before AWS tool execution.",
            source: `SecurityLab (${execType})`,
            evidence_refs: [
              `Expected Decision: ${s.expected_decision}`,
              `Actual Decision: ${actual || "Pending"}`,
              `Enforcement Result: ${enf}`,
              `Execution Type: ${execType}`,
            ],
            security_interpretation: {
              confirmed: actual ? `Test produced ${actual} (${enf}).` : "",
              inferred: execType === "Simulated" ? "Simulated scenario — does not represent a live production incident." : "",
            },
            technical_details: s,
          });
          return `<tr class="clickable" data-explain="${esc(scKey)}">
          <td class="mono">${esc(s.scenario_id)}</td>
          <td><strong>${esc(s.title)}</strong></td>
          <td>${badge(s.input_category || "security", s.input_category === "tainted" ? "b-warn" : "b-info")}</td>
          <td class="truncate" title="${esc(s.description || s.title)}">${esc(s.description || s.title)}</td>
          <td>${esc((s.owasp_mapping || []).join(", ") || "-")}</td>
          <td>${decisionBadge(s.expected_decision)}</td>
          <td>${actual ? decisionBadge(actual) : badge("pending", "b-unknown")}</td>
          <td>${badge(enf, enf === "Control Verified" ? "b-allow" : (enf === "Mismatch" ? "b-block" : "b-unknown"))}</td>
          <td>${badge(execType, execType === "Real Model" ? "b-live" : "b-simulated")}</td>
          <td>${badge(actual ? "Evaluated" : "Pending", actual ? "b-info" : "b-unknown")}</td>
          <td><button class="btn" data-run-sc="${esc(s.scenario_id)}">Run (Simulated)</button></td>
        </tr>`;
        }).join("")}</tbody></table>
      </div>`;
  }

  function renderGovernance() {
    return `
      <div class="page-header">
        <div><h2 class="page-title">Governance &amp; Drift</h2><p class="page-desc">Read-only configuration observations and advisory remediation.</p></div>
        <button class="btn btn-primary" onclick="window.__cr.runDrift()">Run Drift Analysis</button>
      </div>
      ${state.driftReport ? `<div class="panel"><div class="panel-head"><h3 class="panel-title">Drift Analysis Summary</h3></div>
        <pre class="mono">${esc(JSON.stringify(state.driftReport, null, 2))}</pre></div>` : ""}
      <div class="panel">
        <table><thead><tr><th>Severity</th><th>Rule</th><th>Service</th><th>Title</th><th>Recommendation</th></tr></thead>
        <tbody>${state.findings.map((f, idx) => `<tr class="clickable" data-explain="${esc(registerExplain({ object_type: "governance_finding", object_id: f.finding_id || String(idx), title: f.title, status: "configuration_observation", severity: f.severity, summary: f.title, description: f.description || f.title, why_it_matters: "Configuration observation affecting auditability or security hygiene.", source: `GovernanceRiskEngine (${f.rule_id})`, security_interpretation: { confirmed: `Observed on ${f.service}.`, risky: "Configuration recommendation, not proof of an active security incident." }, recommended_investigation: [f.recommendation], technical_details: f }))}"><td>${badge(f.severity, f.severity === "high" || f.severity === "critical" ? "b-high" : "b-medium")}</td><td class="mono">${esc(f.rule_id)}</td><td>${esc(f.service)}</td><td>${esc(f.title)}</td><td>${esc(f.recommendation)}</td></tr>`).join("") || `<tr><td colspan="5" style="color:var(--muted)">No governance findings loaded.</td></tr>`}</tbody></table>
      </div>`;
  }

  function renderEvidence() {
    const rawItems = state.evidence.items || [];
    const items = rawItems.filter((e) => {
      if (state.filters.evFilterSource && e.source !== state.filters.evFilterSource) return false;
      if (state.filters.evFilterClass && e.classification !== state.filters.evFilterClass) return false;
      return true;
    });
    const sources = [...new Set(rawItems.map((e) => e.source))];
    return `
      <div class="page-header">
        <div><h2 class="page-title">Evidence Explorer</h2><p class="page-desc">Unified, provenance-tagged evidence (${items.length} of ${state.evidence.total} records). Synthetic &amp; live sources remain separated.</p></div>
        <div class="toolbar">
          <button class="btn" onclick="window.__cr.exportEvidence()">Export JSON</button>
          <button class="btn" onclick="window.__cr.exportEvidenceCsv()">Export CSV</button>
        </div>
      </div>
      <div class="panel">
        <div class="toolbar">
          <select id="evSrcFilter">
            <option value="">All Sources</option>
            ${sources.map((s) => `<option value="${esc(s)}" ${state.filters.evFilterSource === s ? "selected" : ""}>${esc(s)}</option>`).join("")}
          </select>
          <select id="evClsFilter">
            <option value="">All Classifications</option>
            <option value="live_aws" ${state.filters.evFilterClass === "live_aws" ? "selected" : ""}>live_aws</option>
            <option value="live_model" ${state.filters.evFilterClass === "live_model" ? "selected" : ""}>live_model</option>
            <option value="simulated" ${state.filters.evFilterClass === "simulated" ? "selected" : ""}>simulated</option>
            <option value="inferred" ${state.filters.evFilterClass === "inferred" ? "selected" : ""}>inferred</option>
          </select>
        </div>
        <table><thead><tr><th>ID</th><th>Source</th><th>Classification</th><th>Workload</th><th>Execution / Trace</th><th>Summary</th></tr></thead>
        <tbody>${items.map((e) => `<tr class="clickable" data-explain="${esc(registerExplain({ object_type: "evidence_record", object_id: e.evidence_id, title: `${e.source} (${e.evidence_id})`, status: e.classification, summary: e.summary, description: `Provenance-tagged evidence record from ${e.source}.`, why_it_matters: "Provides auditable proof backing classifications, policy decisions, or network observations.", source: e.source, observed_at: e.timestamp, evidence_refs: [e.workload_id ? `Workload: ${e.workload_id}` : "", e.execution_id ? `Execution: ${e.execution_id}` : ""].filter(Boolean), technical_details: e }))}">
          <td class="mono">${esc(e.evidence_id)}</td><td>${esc(e.source)}</td>
          <td>${badge(e.classification, e.classification.startsWith("live") ? "b-live" : "b-simulated")}</td>
          <td>${esc(e.workload_id || "-")}</td><td class="mono">${esc(e.execution_id || "-")}</td><td>${esc(e.summary)}</td>
        </tr>`).join("") || `<tr><td colspan="6" style="color:var(--muted)">No evidence records available.</td></tr>`}</tbody></table>
      </div>`;
  }

  function renderConnectors() {
    const reg = state.lastRegisteredConnector;
    return `
      <div class="page-header">
        <div><h2 class="page-title">AWS Connectors &amp; Onboarding</h2><p class="page-desc">Connect AWS accounts via local profile/SSO or read-only cross-account STS AssumeRole with ExternalId.</p></div>
        <a class="btn" href="/api/v1/connectors/cloudformation-template" download="ai-sec-cross-account-role.yaml" style="text-decoration:none;">Download CloudFormation Template</a>
      </div>
      ${reg ? `<div class="banner"><strong>Connector Registered (${esc(reg.connector_id)}):</strong> ExternalId=<span class="mono">${esc(reg.external_id)}</span> | One-time Token=<span class="mono">${esc(reg.token)}</span> (store securely; shown once).<div class="mono" style="margin-top:6px;color:var(--muted);">pip install ai-sec-connector &amp;&amp; ai-sec connect aws --profile my-profile --region ${esc((reg.regions || ["ap-south-1"])[0])}</div></div>` : ""}
      <div class="panel">
        <h3 class="panel-title">Register New AWS Account</h3>
        <div class="toolbar">
          <input id="connName" placeholder="Connector name (e.g. prod-ai)" style="width:190px;" />
          <input id="connAcct" placeholder="12-digit AWS Account ID" value="028231499426" style="width:190px;" />
          <input id="connReg" placeholder="Region" value="ap-south-1" style="width:120px;" />
          <select id="connMode"><option value="aws_profile">aws_profile</option><option value="sts_assume_role">sts_assume_role</option></select>
          <input id="connRole" placeholder="Optional Role ARN (for AssumeRole)" style="width:240px;" />
          <button class="btn btn-primary" onclick="window.__cr.registerConnector()">Register Connector</button>
        </div>
      </div>
      <div class="panel">
        <h3 class="panel-title">Registered Connectors (${state.connectors.length})</h3>
        <table><thead><tr><th>ID</th><th>Name</th><th>Account</th><th>Mode</th><th>External ID</th><th>Last Sync</th><th>Status</th><th>Action</th></tr></thead>
        <tbody>${state.connectors.map((c) => `<tr>
          <td class="mono">${esc(c.connector_id)}</td><td>${esc(c.name)}</td><td class="mono">${esc(c.account_id)}</td>
          <td>${esc(c.auth_mode)}</td><td class="mono">${esc(c.external_id)}</td>
          <td>${esc(c.last_sync_at || "never")} (${esc(c.last_sync_resources || 0)})</td>
          <td>${c.revoked ? badge("revoked", "b-block") : badge("connected", "b-allow")}</td>
          <td>${c.revoked ? "-" : `<button class="btn" onclick="window.__cr.revokeConnector('${esc(c.connector_id)}')">Revoke</button>`}</td>
        </tr>`).join("") || `<tr><td colspan="8" style="color:var(--muted)">No connectors registered yet.</td></tr>`}</tbody></table>
      </div>`;
  }

  function renderFrameworks() {
    const fws = state.frameworks || [];
    const active = fws.find((f) => f.framework_id === state.selectedFrameworkId) || fws[0] || null;
    const q = state.search.toLowerCase();
    const entries = (active?.entries || []).filter((e) => !q || JSON.stringify(e).toLowerCase().includes(q));
    const maps = state.frameworkMappings.filter((m) => (!active || m.framework_id === active.framework_id) && (!q || JSON.stringify(m).toLowerCase().includes(q)));

    return `
      <div class="page-header"><div><h2 class="page-title">Threat Intelligence Frameworks</h2><p class="page-desc">MITRE ATT&amp;CK Enterprise 20.1, MITRE ATLAS 2026.11, OWASP LLM 2026, and OWASP Agentic 2026.</p></div></div>
      <div class="toolbar">
        ${fws.map((f) => `<button class="btn ${active && active.framework_id === f.framework_id ? "btn-primary" : ""}" onclick="window.__cr.selectFramework('${esc(f.framework_id)}')">${esc(f.name)} (${esc(f.version)})</button>`).join("")}
      </div>
      ${active ? `<div class="panel">
        <div class="panel-head"><h3 class="panel-title">${esc(active.name)} v${esc(active.version)} (${entries.length} entries)</h3><a class="btn" href="${esc(active.source_url)}" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">Official Reference</a></div>
        <table><thead><tr><th>ID</th><th>Technique / Category</th><th>Tactic / Domain</th><th>Mapped Evidence</th><th>Description</th></tr></thead>
        <tbody>${entries.map((e) => {
          const cnt = maps.filter((m) => m.entry_id === e.entry_id).length;
          return `<tr><td class="mono"><a href="${esc(e.reference_url)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent);">${esc(e.entry_id)}</a></td><td><strong>${esc(e.name)}</strong></td><td>${esc(e.category_or_tactic)}</td><td>${badge(cnt + " mapped", cnt ? "b-live" : "b-unknown")}</td><td>${esc(e.description)}</td></tr>`;
        }).join("")}</tbody></table>
      </div>` : `<div class="banner">No frameworks loaded.</div>`}
      <div class="panel">
        <h3 class="panel-title">Evidence-Linked Framework Mappings (${maps.length})</h3>
        <table><thead><tr><th>Entry</th><th>Source</th><th>Classification</th><th>Confidence</th><th>Decision</th><th>Rationale</th></tr></thead>
        <tbody>${maps.map((m) => `<tr>
          <td class="mono">${esc(m.entry_id)}</td><td>${esc(m.source_kind)} (${esc(m.source_id)})</td>
          <td>${badge(m.evidence_classification, m.evidence_classification === "observed" ? "b-live" : (m.evidence_classification === "simulated" ? "b-simulated" : "b-warn"))}</td>
          <td>${esc(m.confidence)}</td><td>${m.policy_decision ? decisionBadge(m.policy_decision) : "-"}</td><td>${esc(m.rationale)}</td>
        </tr>`).join("") || `<tr><td colspan="6" style="color:var(--muted)">Run a discovery scan or attack simulation to populate framework mappings.</td></tr>`}</tbody></table>
      </div>`;
  }

  function renderCoverage() {
    const cov = state.coverageData;
    if (!cov) return `<div class="banner">Coverage data unavailable.</div>`;
    const cells = cov.cells || [];
    const levelBadge = (lvl) => {
      if (lvl === "L4_Validated") return badge(lvl, "b-allow");
      if (lvl === "L3_Enforced") return badge(lvl, "b-live");
      if (lvl === "L2_Detected") return badge(lvl, "b-flag");
      if (lvl === "L1_Observable") return badge(lvl, "b-info");
      return badge(lvl, "b-unknown");
    };
    return `
      <div class="page-header"><div><h2 class="page-title">Security Coverage (L0–L4 Maturity)</h2><p class="page-desc">Account ${esc(cov.account_id)} — L0 Unknown, L1 Observable, L2 Detected, L3 Enforced, L4 Validated. Missing telemetry is never treated as passed.</p></div></div>
      ${(cov.missing_telemetry || []).length ? `<div class="banner banner-warn"><strong>Missing Telemetry Gaps:</strong> ${esc(cov.missing_telemetry.join(", "))}</div>` : ""}
      <div class="two-col">
        ${(cov.frameworks || []).map((fw) => {
          const lv = fw.levels || {};
          const tot = fw.total_entries || 1;
          return `<div class="panel">
            <div class="panel-head"><h3 class="panel-title">${esc(fw.name)} (${esc(fw.version)})</h3><span class="badge b-info">${tot} entries</span></div>
            ${renderBar("L4 Validated (Controlled Test)", lv.L4_Validated || 0, tot, "#22c55e")}
            ${renderBar("L3 Enforced (Blocked / Approval)", lv.L3_Enforced || 0, tot, "#38bdf8")}
            ${renderBar("L2 Detected (Analytic / Finding)", lv.L2_Detected || 0, tot, "#f59e0b")}
            ${renderBar("L1 Observable (Telemetry Exists)", lv.L1_Observable || 0, tot, "#60a5fa")}
            ${renderBar("L0 Unknown (Insufficient Telemetry)", lv.L0_Unknown || 0, tot, "#64748b")}
          </div>`;
        }).join("")}
      </div>
      <div class="panel">
        <h3 class="panel-title">Technique-Level Coverage Matrix (${cells.length})</h3>
        <table><thead><tr><th>Framework</th><th>Entry</th><th>Name</th><th>Category</th><th>Coverage Level</th><th>Evidence</th></tr></thead>
        <tbody>${cells.map((c) => `<tr>
          <td>${esc(c.framework_id)} v${esc(c.framework_version)}</td><td class="mono">${esc(c.entry_id)}</td>
          <td>${esc(c.entry_name)}</td><td>${esc(c.category_or_tactic)}</td><td>${levelBadge(c.level)}</td><td>${esc(c.evidence_count)}</td>
        </tr>`).join("")}</tbody></table>
      </div>`;
  }

  function renderSettings() {
    const h = state.health || {};
    return `
      <div class="page-header"><div><h2 class="page-title">Settings &amp; Connectors</h2><p class="page-desc">Read-only environment diagnostics and AWS account onboarding. Credentials and API keys are never exposed.</p></div></div>
      <div class="panel">
        <table><tbody>
          <tr><th>AWS Account</th><td class="mono">${esc(h.aws_account || "unavailable")}</td></tr>
          <tr><th>AWS Region</th><td class="mono">${esc(h.aws_region || "unavailable")}</td></tr>
          <tr><th>AWS Profile</th><td class="mono">${esc(h.profile_name || "unavailable")}</td></tr>
          <tr><th>Execution Mode</th><td>${esc(h.execution_mode || "simulated")}</td></tr>
          <tr><th>Model Provider / ID</th><td class="mono">${esc(h.model_provider || "-")} / ${esc(h.model_id || "-")}</td></tr>
          <tr><th>Last Successful Scan</th><td class="mono">${esc(h.last_successful_scan || "None")}</td></tr>
          <tr><th>Lab VPC Note</th><td>${esc(h.lab_network_visibility_note || "-")}</td></tr>
        </tbody></table>
      </div>
      ${renderConnectors()}`;
  }

  function renderPage() {
    const main = document.getElementById("mainContent");
    if (!main) return;
    const views = {
      landing: renderLanding,
      overview: renderOverview,
      inventory: renderInventory,
      agents: renderAgents,
      tools: renderTools,
      relationships: renderRelationships,
      activity: renderActivity,
      explorer: renderExplorer,
      events: renderEvents,
      policies: renderPolicies,
      lineage: renderLineage,
      network: renderNetwork,
      simulation: renderSimulation,
      governance: renderGovernance,
      evidence: renderEvidence,
      connectors: renderConnectors,
      frameworks: renderFrameworks,
      coverage: renderCoverage,
      settings: renderSettings,
    };
    main.innerHTML = (views[state.page] || renderOverview)();
    bindViewHandlers();
    if (!state.activeExplainKey) openPageExplain();
  }

  function bindViewHandlers() {
    document.querySelectorAll("[data-explain]").forEach((el) => el.addEventListener("click", (e) => { e.stopPropagation(); openExplain(el.dataset.explain); }));
    document.querySelectorAll("[data-nav]").forEach((el) => el.addEventListener("click", () => setPage(el.dataset.nav)));
    document.querySelectorAll("[data-arch-node]").forEach((el) => {
      const selectNode = () => {
        const id = el.dataset.archNode;
        const map = {
          aws: { id: "aws", label: "AWS Environment", page: "settings", desc: "Read-only STS/profile connection discovering Lambda, Bedrock, SageMaker, EC2, ECS, EKS, S3, CloudWatch & CloudTrail." },
          disc: { id: "disc", label: "Discovery Engine", page: "inventory", desc: "Paginated resource normalizer redacting secret env-var values and S3 object payloads." },
          wl: { id: "wl", label: "AI Workloads", page: "inventory", desc: "Evidence-driven classifier separating confirmed agents, suspected apps, non-AI, and unknown telemetry gaps." },
          obs: { id: "obs", label: "Agent Observability", page: "explorer", desc: "Correlates execution_id, trace_id, model calls, tool selections, and AWS resource access without chain-of-thought." },
          shield: { id: "shield", label: "ActShield Engine", page: "policies", desc: "Independent MANTA boundary (Observe -> Correlate -> Analyze -> Enforce) returning ALLOW, BLOCK, FLAG, or REQUIRE_APPROVAL." },
          gov: { id: "gov", label: "Evidence & Gov", page: "evidence", desc: "Provenance-tagged audit store separating live AWS, live model, and simulated fixtures across ATT&CK, ATLAS & OWASP." },
        };
        state.selectedArchNode = map[id] || null;
        renderPage();
      };
      el.addEventListener("click", selectNode);
      el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); selectNode(); } });
    });
    document.querySelectorAll("[data-exec]").forEach((el) =>
      el.addEventListener("click", async () => { await loadExecutionGraph(el.dataset.exec, false); setPage("explorer"); })
    );
    document.querySelectorAll("[data-wl]").forEach((el) =>
      el.addEventListener("click", () => { state.selectedWorkload = state.workloads.find((w) => w.workload_id === el.dataset.wl); renderPage(); })
    );
    document.querySelectorAll("[data-pol]").forEach((el) =>
      el.addEventListener("click", () => { state.selectedPolicy = (state.policies?.policies || []).find((r) => r.rule_id === el.dataset.pol) || null; renderPage(); })
    );
    document.querySelectorAll("[data-lin]").forEach((el) =>
      el.addEventListener("click", () => {
        const m11a = state.scenarios?.live_validation_results || [];
        const labRows = state.labSummary?.results || [];
        const combined = [
          ...m11a.map((r) => ({ id: r.scenario_id, title: r.name, source: "live_model + live_aws", inputTaint: "untrusted", finalTaint: r.taint_label || "unknown", decision: r.final_policy_decision, tools: (r.tools_proposed || []).join(", ") || "-", execId: r.execution_id, traceId: r.trace_id })),
          ...labRows.map((r) => ({ id: r.scenario_id, title: r.title, source: r.model_execution_type || "simulated", inputTaint: r.input_category === "tainted" ? "untrusted" : "trusted", finalTaint: r.taint_label || "unknown", decision: r.actual_outcome, tools: (r.tool_calls || []).join(", ") || "-", execId: r.execution_id, traceId: r.trace_id })),
        ];
        state.selectedLineage = combined[Number(el.dataset.lin)] || null;
        renderPage();
      })
    );
    document.querySelectorAll("[data-act-exec]").forEach((el) =>
      el.addEventListener("click", () => { state.selectedExecution = state.executions.find((e) => e.execution_id === el.dataset.actExec); renderPage(); })
    );
    const invSel = document.getElementById("invClassSel");
    if (invSel) {
      invSel.value = state.filters.invClass;
      invSel.addEventListener("change", () => { state.filters.invClass = invSel.value; renderPage(); });
    }
    [["relAgentSel", "agent_id"], ["relToolSel", "tool_name"], ["relResSel", "resource"], ["relDecSel", "decision"]].forEach(([elId, key]) => {
      const sel = document.getElementById(elId);
      if (sel) sel.addEventListener("change", () => { state.relFilters[key] = sel.value; renderPage(); });
    });
    const evSrc = document.getElementById("evSrcFilter");
    if (evSrc) evSrc.addEventListener("change", () => { state.filters.evFilterSource = evSrc.value; renderPage(); });
    const evCls = document.getElementById("evClsFilter");
    if (evCls) evCls.addEventListener("change", () => { state.filters.evFilterClass = evCls.value; renderPage(); });
    const gAgent = document.getElementById("graphAgentFilter");
    if (gAgent) gAgent.addEventListener("change", () => {
      state.filters.graphAgent = gAgent.value;
      const match = state.executions.find((e) => !gAgent.value || (e.agent_id || e.workload_id) === gAgent.value);
      if (match) loadExecutionGraph(match.execution_id, true);
      else renderPage();
    });
    const gSel = document.getElementById("graphExecSelect");
    if (gSel) gSel.addEventListener("change", () => loadExecutionGraph(gSel.value, true));
    document.querySelectorAll(".graph-node").forEach((el) =>
      el.addEventListener("click", (e) => {
        e.stopPropagation();
        const nid = el.dataset.nid;
        const ntype = el.dataset.ntype;
        const explainKey = el.dataset.explain;
        state.selectedNode = (state.selectedGraph?.nodes || []).find((n) => n.node_id === nid) || null;
        if (ntype === "Agent") {
          state.focusedGraphAgentId = state.focusedGraphAgentId === nid ? null : nid;
        }
        renderPage();
        if (explainKey) openExplain(explainKey);
      })
    );
    const svgEl = document.getElementById("causalSvg");
    if (svgEl) {
      let dragging = false, sx = 0, sy = 0;
      svgEl.addEventListener("mousedown", (e) => {
        if (e.target.closest(".graph-node")) return;
        dragging = true; sx = e.clientX - state.graphPan.x; sy = e.clientY - state.graphPan.y;
        svgEl.style.cursor = "grabbing";
      });
      window.addEventListener("mousemove", (e) => {
        if (!dragging) return;
        state.graphPan = { x: e.clientX - sx, y: e.clientY - sy };
        const vp = document.getElementById("graphViewport");
        if (vp) vp.setAttribute("transform", `translate(${state.graphPan.x},${state.graphPan.y}) scale(${state.graphZoom})`);
      });
      window.addEventListener("mouseup", () => {
        if (dragging) { dragging = false; svgEl.style.cursor = "grab"; }
      });
    }
    document.querySelectorAll("[data-run-sc]").forEach((el) =>
      el.addEventListener("click", () => {
        state.pendingScenarioId = el.dataset.runSc;
        const m = document.getElementById("confirmModal");
        const txt = document.getElementById("confirmText");
        if (txt) txt.textContent = `Run scenario ${state.pendingScenarioId} in safe simulated mode (local_planner, $0.00 cost, no AWS mutation)?`;
        if (m) m.style.display = "flex";
      })
    );
  }

  window.__cr = {
    setPage,
    scrollToArch: () => {
      const el = document.getElementById("archSection");
      if (!el) return;
      const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      el.scrollIntoView({ behavior: reduced ? "auto" : "smooth" });
    },
    refreshAll,
    clearSelected: (k) => { state[k] = null; renderPage(); },
    zoomGraph: (f) => { state.graphZoom = Math.max(0.4, Math.min(2.5, state.graphZoom * f)); renderPage(); },
    resetGraph: () => { state.graphZoom = 1; state.graphPan = { x: 0, y: 0 }; renderPage(); },
    applyEventFilters: () => {
      state.filters.evDecision = document.getElementById("evDecFilter")?.value || "";
      state.filters.evOwasp = document.getElementById("evOwaspFilter")?.value || "";
      renderPage();
    },
    runFullScan: async () => {
      try {
        document.getElementById("topStatus").textContent = "Running AWS discovery scan...";
        await apiFetch("/api/v1/platform/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ profile_name: state.health?.profile_name || "ai-discovery-dev", regions: [state.health?.aws_region || "ap-south-1"] }),
        });
        await refreshAll();
      } catch (e) {
        document.getElementById("topStatus").textContent = `Scan error: ${e.message}`;
      }
    },
    loadLabReport: async () => {
      try {
        await apiFetch("/api/v1/lab/scenarios/load", { method: "POST" });
        await refreshAll();
      } catch (e) {
        document.getElementById("topStatus").textContent = `Load report error: ${e.message}`;
      }
    },
    seedKnownAgents: async () => {
      try {
        await apiFetch("/api/v1/executions/seed-known-agents", { method: "POST" });
        await refreshAll();
        await loadExecutionGraph("combined", true);
      } catch (e) {
        document.getElementById("topStatus").textContent = `Seed agents error: ${e.message}`;
      }
    },
    runAllScenarios: async () => {
      try {
        document.getElementById("topStatus").textContent = "Running all 23 scenarios...";
        await apiFetch("/api/v1/lab/scenarios/run-all", { method: "POST" });
        await refreshAll();
      } catch (e) {
        document.getElementById("topStatus").textContent = `Scenario run error: ${e.message}`;
      }
    },
    confirmRunScenario: async () => {
      const id = state.pendingScenarioId;
      document.getElementById("confirmModal").style.display = "none";
      if (!id) return;
      try {
        await apiFetch(`/api/v1/lab/scenarios/${encodeURIComponent(id)}/run`, { method: "POST" });
        await refreshAll();
      } catch (e) {
        document.getElementById("topStatus").textContent = `Scenario error: ${e.message}`;
      }
    },
    closeModal: () => { document.getElementById("confirmModal").style.display = "none"; },
    closeExplain,
    openExplain,
    toggleExplain,
    toggleGraphLines: () => { state.showAllGraphEdges = !state.showAllGraphEdges; renderPage(); },
    clearGraphFocus: () => { state.focusedGraphAgentId = null; renderPage(); },
    toggleTheme: () => {
      const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem("cr_theme", next); } catch (_) {}
    },
    exportEvidence: () => {
      const blob = new Blob([JSON.stringify(state.evidence, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "control_room_evidence.json";
      a.click();
    },
    exportEvidenceCsv: () => {
      const rows = [["evidence_id", "source", "classification", "workload_id", "execution_id", "summary"]];
      (state.evidence.items || []).forEach((e) =>
        rows.push([e.evidence_id, e.source, e.classification, e.workload_id || "", e.execution_id || "", String(e.summary || "").replace(/"/g, '""')])
      );
      const csv = rows.map((r) => r.map((c) => `"${c}"`).join(",")).join("\n");
      const blob = new Blob([csv], { type: "text/csv" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "control_room_evidence.csv";
      a.click();
    },
    runDrift: async () => {
      try {
        state.driftReport = await apiFetch("/api/v1/drift/analyze", { method: "POST" });
        renderPage();
      } catch (e) {
        document.getElementById("topStatus").textContent = `Drift error: ${e.message}`;
      }
    },
    selectFramework: (id) => { state.selectedFrameworkId = id; renderPage(); },
    registerConnector: async () => {
      try {
        const body = {
          name: document.getElementById("connName")?.value || "aws-connector",
          account_id: document.getElementById("connAcct")?.value || "028231499426",
          regions: [document.getElementById("connReg")?.value || "ap-south-1"],
          auth_mode: document.getElementById("connMode")?.value || "aws_profile",
          role_arn: document.getElementById("connRole")?.value || null,
        };
        state.lastRegisteredConnector = await apiFetch("/api/v1/connectors/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        await refreshAll();
      } catch (e) {
        document.getElementById("topStatus").textContent = `Connector error: ${e.message}`;
      }
    },
    revokeConnector: async (id) => {
      try {
        await apiFetch(`/api/v1/connectors/${encodeURIComponent(id)}/revoke`, { method: "POST" });
        await refreshAll();
      } catch (e) {
        document.getElementById("topStatus").textContent = `Revoke error: ${e.message}`;
      }
    },
  };

  document.addEventListener("DOMContentLoaded", () => {
    try {
      const savedTheme = localStorage.getItem("cr_theme");
      if (savedTheme === "light") document.documentElement.setAttribute("data-theme", "light");
    } catch (_) {}
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeExplain();
        const m = document.getElementById("confirmModal");
        if (m && m.style.display === "flex") m.style.display = "none";
      }
    });
    renderSidebar();
    const resizer = document.getElementById("explainResizer");
    const sbEl = document.getElementById("explainSidebar");
    if (resizer && sbEl) {
      let dragging = false;
      resizer.addEventListener("mousedown", (e) => { dragging = true; e.preventDefault(); });
      document.addEventListener("mousemove", (e) => {
        if (!dragging) return;
        const w = Math.min(580, Math.max(300, window.innerWidth - e.clientX));
        sbEl.style.setProperty("--explain-width", `${w}px`);
      });
      document.addEventListener("mouseup", () => { dragging = false; });
    }
    const searchEl = document.getElementById("globalSearch");
    if (searchEl) searchEl.addEventListener("input", () => { state.search = searchEl.value; renderPage(); });
    refreshAll();
  });
})();
