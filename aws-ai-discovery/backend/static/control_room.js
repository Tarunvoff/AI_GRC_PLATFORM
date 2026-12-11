/* AI Security Control Room — Vanilla JS SPA (zero-build, XSS-safe) */
(() => {
  const PAGES = [
    { id: "overview", label: "Overview" },
    { id: "inventory", label: "AI Inventory" },
    { id: "activity", label: "Agent Activity" },
    { id: "explorer", label: "Execution Explorer" },
    { id: "events", label: "Security Events" },
    { id: "policies", label: "ActShield Policies" },
    { id: "lineage", label: "Data Lineage & Taint" },
    { id: "network", label: "Network Intelligence" },
    { id: "simulation", label: "Attack Simulation" },
    { id: "governance", label: "Governance & Drift" },
    { id: "evidence", label: "Evidence Explorer" },
    { id: "frameworks", label: "Threat Frameworks" },
    { id: "coverage", label: "Security Coverage" },
    { id: "settings", label: "Settings & Connectors" },
  ];

  const state = {
    page: "overview",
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
    },
  };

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
      const [health, scanSum, resourcesResp, workloads, findings, execs, netCov, netAssets, netDests, netAnom, netFind, labSum, policies, scenarios, evidence, connsResp, fwsResp, mapsResp, covResp] =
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
          apiFetch("/api/v1/lab/monitoring/summary").catch(() => null),
          apiFetch("/api/v1/lab/policies").catch(() => null),
          apiFetch("/api/v1/lab/scenarios").catch(() => null),
          apiFetch("/api/v1/evidence?limit=150").catch(() => ({ total: 0, items: [] })),
          apiFetch("/api/v1/connectors").catch(() => ({ items: [] })),
          apiFetch("/api/v1/frameworks").catch(() => ({ items: [] })),
          apiFetch("/api/v1/frameworks/mappings").catch(() => ({ items: [] })),
          apiFetch("/api/v1/frameworks/coverage").catch(() => null),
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
      state.policies = policies;
      state.scenarios = scenarios;
      state.evidence = evidence;
      state.connectors = connsResp.items || [];
      state.frameworks = fwsResp.items || [];
      state.frameworkMappings = mapsResp.items || [];
      state.coverageData = covResp;
      if (!state.selectedFrameworkId && state.frameworks.length) {
        state.selectedFrameworkId = state.frameworks[0].framework_id;
      }
      state.lastUpdated = new Date().toLocaleTimeString();

      if (state.executions.length && !state.selectedGraph) {
        await loadExecutionGraph(state.executions[0].execution_id, false);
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
      state.selectedGraph = await apiFetch(`/api/v1/executions/${encodeURIComponent(executionId)}/graph`);
      state.selectedExecution = state.executions.find((x) => x.execution_id === executionId) || null;
      state.selectedNode = null;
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
    document.querySelectorAll(".nav-item").forEach((el) => {
      el.classList.toggle("active", el.dataset.page === id);
    });
    renderPage();
  }

  function renderSidebar() {
    const nav = document.getElementById("sidebarNav");
    if (!nav) return;
    nav.innerHTML = PAGES.map(
      (p) => `<button class="nav-item ${state.page === p.id ? "active" : ""}" data-page="${esc(p.id)}">${esc(p.label)}</button>`
    ).join("");
    nav.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => setPage(btn.dataset.page));
    });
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
        ${kpis.map((k) => `<div class="kpi-card" data-nav="${esc(k.page)}"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.val)}</div><div class="kpi-sub">${esc(k.sub)}</div></div>`).join("")}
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
          <thead><tr><th>Name</th><th>Service</th><th>Region</th><th>Classification</th><th>Confidence</th><th>Telemetry</th><th>Rationale</th></tr></thead>
          <tbody>
            ${rows.map((w) => `<tr class="clickable" data-wl="${esc(w.workload_id)}">
              <td><strong>${esc(w.resource_name || w.workload_id)}</strong></td>
              <td>${esc(w.service)}</td>
              <td>${esc(w.region)}</td>
              <td>${badge(w.classification, w.classification === "unknown" ? "b-unknown" : "b-info")}</td>
              <td>${esc(w.confidence_score ?? "-")}</td>
              <td>${esc(w.telemetry_coverage || "unknown")}</td>
              <td>${esc(w.classification_rationale)}</td>
            </tr>`).join("") || `<tr><td colspan="7" style="color:var(--muted)">No matching workloads.</td></tr>`}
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
    let svgInner = `<text x="24" y="40" fill="#94a3b8" font-size="14">Select an execution to render its causal graph.</text>`;
    let svgHeight = 460;
    if (g && g.nodes && g.nodes.length) {
      const cols = ["Agent", "Model", "Tool", "Identity", "Resource", "Action", "Outcome", "MissingTelemetry"];
      const byCol = {};
      cols.forEach((c) => (byCol[c] = []));
      g.nodes.forEach((n) => {
        const key = byCol[n.node_type] ? n.node_type : "Action";
        byCol[key].push(n);
      });
      const pos = {};
      let x = 28;
      let maxRows = 1;
      const nodeW = 178;
      const nodeH = 50;
      cols.forEach((c) => {
        if (!byCol[c].length) return;
        maxRows = Math.max(maxRows, byCol[c].length);
        byCol[c].forEach((n, i) => {
          pos[n.node_id] = { x, y: 36 + i * 74, node: n };
        });
        x += 230;
      });
      svgHeight = Math.max(460, maxRows * 74 + 70);

      const defs = `<defs>
        <marker id="arrowObs" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#38bdf8"/></marker>
        <marker id="arrowInf" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#f59e0b"/></marker>
      </defs>`;

      const edgesSvg = (g.edges || []).map((e) => {
        const a = pos[e.source_id || e.source_node_id];
        const b = pos[e.target_id || e.target_node_id];
        if (!a || !b) return "";
        const inferred =
          String(e.source || "").toLowerCase().includes("inferred") ||
          String(e.relation || "").toLowerCase().includes("missing") ||
          b.node.node_type === "MissingTelemetry";
        const stroke = inferred ? "#f59e0b" : "#38bdf8";
        const dash = inferred ? 'stroke-dasharray="5,4"' : "";
        const marker = inferred ? "url(#arrowInf)" : "url(#arrowObs)";
        const x1 = a.x + nodeW;
        const y1 = a.y + nodeH / 2;
        const x2 = b.x - 4;
        const y2 = b.y + nodeH / 2;
        const cx = (x1 + x2) / 2;
        return `<g><path d="M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="2" ${dash} marker-end="${marker}" /><title>${esc(e.relation || "edge")} (${esc(e.source || "-")})</title></g>`;
      }).join("");

      const nodesSvg = Object.values(pos).map(({ x: nx, y: ny, node }) => {
        const fill = node.node_type === "MissingTelemetry" ? "#3b2314" : "#162033";
        const border = state.selectedNode?.node_id === node.node_id ? "#38bdf8" : (node.node_type === "MissingTelemetry" ? "#f59e0b" : "#334155");
        return `<g class="graph-node" data-nid="${esc(node.node_id)}" style="cursor:pointer">
          <title>${esc(node.node_type)}: ${esc(node.label)}</title>
          <rect x="${nx}" y="${ny}" width="${nodeW}" height="${nodeH}" rx="8" fill="${fill}" stroke="${border}" stroke-width="2"/>
          <text x="${nx + 10}" y="${ny + 18}" fill="#94a3b8" font-size="10">${esc(node.node_type)}</text>
          <text x="${nx + 10}" y="${ny + 36}" fill="#f1f5f9" font-size="11" font-weight="600">${esc(String(node.label || node.node_id).slice(0, 23))}</text>
        </g>`;
      }).join("");

      svgInner = `${defs}<g id="graphViewport" transform="translate(${state.graphPan.x},${state.graphPan.y}) scale(${state.graphZoom})">${edgesSvg}${nodesSvg}</g>`;
    }

    return `
      <div class="page-header"><div><h2 class="page-title">Execution Explorer (Causal Graph)</h2><p class="page-desc">Solid blue edges = directly observed; dashed amber = inferred or missing telemetry. Drag to pan, click any node to inspect.</p></div></div>
      <div class="panel">
        <div class="toolbar">
          <select id="graphExecSelect">
            ${state.executions.map((e) => `<option value="${esc(e.execution_id)}" ${g && g.execution_id === e.execution_id ? "selected" : ""}>${esc(e.execution_id)} (${esc(e.agent_id || "-")})</option>`).join("") || `<option value="">No executions</option>`}
          </select>
          <button class="btn" onclick="window.__cr.zoomGraph(1.2)">Zoom +</button>
          <button class="btn" onclick="window.__cr.zoomGraph(0.8)">Zoom -</button>
          <button class="btn" onclick="window.__cr.resetGraph()">Fit</button>
          <span style="color:var(--muted);font-size:0.8rem;">Nodes: ${g?.nodes?.length || 0} | Edges: ${g?.edges?.length || 0}</span>
        </div>
        <div class="graph-box"><svg id="causalSvg" style="height:${svgHeight}px">${svgInner}</svg></div>
        ${state.selectedNode ? `<div class="drawer"><div class="panel-head"><strong>${esc(state.selectedNode.node_type)}: ${esc(state.selectedNode.label)}</strong><button class="btn" onclick="window.__cr.clearSelected('selectedNode')">Close</button></div><pre class="mono">${esc(JSON.stringify(state.selectedNode, null, 2))}</pre></div>` : ""}
      </div>`;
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
        <table><thead><tr><th>Workload</th><th>Model / Agent</th><th>Proposed Tool</th><th>Decision</th><th>OWASP / ID</th><th>Evidence Source</th></tr></thead>
        <tbody>${all.map((e, i) => `<tr class="clickable" data-ev-idx="${i}">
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
          ${p.evaluation_sequence.map((s) => `<div class="pipeline-step">
            <div class="pipeline-step-num">Stage ${esc(s.step)}</div>
            <div style="font-weight:600;margin:2px 0 4px;">${esc(s.name)}</div>
            <div style="font-size:0.78rem;color:var(--muted)">${esc(s.description)}</div>
          </div>`).join("")}
        </div>
      </div>

      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Active Enforcement Rules (${rules.length})</h3><span style="color:var(--muted);font-size:0.78rem;">Click a rule to inspect constraints</span></div>
        <table><thead><tr><th>Rule ID</th><th>Name</th><th>Scope</th><th>Tool</th><th>Identity Requirement</th><th>Default Decision</th></tr></thead>
        <tbody>${rules.map((r) => `<tr class="clickable" data-pol="${esc(r.rule_id)}">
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

    return `
      <div class="page-header"><div><h2 class="page-title">Network Intelligence</h2><p class="page-desc">Phase 8 &amp; 9 VPC Flow Logs, Route 53 Resolver DNS, and AI provider attribution.</p></div></div>
      <div class="banner ${vpcAttached ? "" : "banner-warn"}"><strong>VPC Visibility:</strong> ${esc(state.health?.lab_network_visibility_note || "Network Firewall logging is intentionally not configured.")}</div>
      ${(cov?.permission_errors || []).length ? `<div class="banner banner-warn"><strong>Collector Notices:</strong> ${esc(cov.permission_errors.join(" | "))}</div>` : ""}
      <div class="kpi-grid">
        <div class="kpi-card"><div class="kpi-label">Network Assets (ENIs)</div><div class="kpi-value">${assets.length}</div></div>
        <div class="kpi-card"><div class="kpi-label">Destinations</div><div class="kpi-value">${dests.length}</div></div>
        <div class="kpi-card"><div class="kpi-label">Anomalies / Findings</div><div class="kpi-value">${state.network.anomalies.length} / ${nFindings.length}</div></div>
        <div class="kpi-card"><div class="kpi-label">Visibility Status</div><div class="kpi-value">${esc(cov?.visibility_status || "unavailable")}</div></div>
      </div>
      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Workload → ENI → Destination → Provider Graph</h3><span style="color:var(--muted);font-size:0.78rem;">Showing top ${topAssets.length} ENIs &amp; ${topDests.length} destinations</span></div>
        <div class="graph-box" style="min-height:${netSvgHeight}px"><svg style="height:${netSvgHeight}px">${assetNodes}${destNodes}</svg></div>
      </div>
      <div class="panel">
        <h3 class="panel-title">Network Assets &amp; ENIs (${assets.length})</h3>
        <table><thead><tr><th>ENI ID</th><th>Private IP</th><th>VPC ID</th><th>Resource / Workload</th><th>Type</th></tr></thead>
        <tbody>${assets.map((a) => `<tr><td class="mono">${esc(a.eni_id)}</td><td class="mono">${esc(a.private_ip || "-")}</td><td class="mono">${esc(a.vpc_id || "-")}</td><td>${esc(a.resource_id || a.workload_id || "-")}</td><td>${esc(a.resource_type || "-")}</td></tr>`).join("") || `<tr><td colspan="5" style="color:var(--muted)">No ENIs correlated yet.</td></tr>`}</tbody></table>
      </div>
      <div class="panel">
        <h3 class="panel-title">Observed Destinations (${dests.length})</h3>
        <table><thead><tr><th>Destination</th><th>Classification</th><th>Provider</th><th>Observations</th><th>Bytes</th><th>Rationale</th></tr></thead>
        <tbody>${dests.map((d) => `<tr><td class="mono">${esc(d.destination)}</td><td>${badge(d.classification, "b-info")}</td><td>${esc(d.provider_name || "-")}</td><td>${esc(d.observation_count)}</td><td>${esc(d.total_bytes)}</td><td>${esc(d.rationale)}</td></tr>`).join("") || `<tr><td colspan="6" style="color:var(--muted)">No destinations observed.</td></tr>`}</tbody></table>
      </div>
      <div class="panel">
        <h3 class="panel-title">Network Security Findings (${nFindings.length})</h3>
        <table><thead><tr><th>Severity</th><th>Type</th><th>Target</th><th>Destination</th><th>Explanation</th></tr></thead>
        <tbody>${nFindings.map((f) => `<tr><td>${badge(f.severity, f.severity === "high" || f.severity === "critical" ? "b-high" : "b-medium")}</td><td>${esc(f.finding_type)}</td><td>${esc(f.workload_id || f.resource_id || "-")}</td><td class="mono">${esc(f.destination || "-")}</td><td>${esc(f.explanation)}</td></tr>`).join("") || `<tr><td colspan="5" style="color:var(--muted)">No network findings.</td></tr>`}</tbody></table>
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
        <table><thead><tr><th>ID</th><th>Scenario</th><th>Tools Proposed</th><th>Decision</th><th>Taint</th></tr></thead>
        <tbody>${liveList.map((r) => `<tr><td class="mono">${esc(r.scenario_id)}</td><td>${esc(r.name)}</td><td class="mono">${esc((r.tools_proposed || []).join(", "))}</td><td>${decisionBadge(r.final_policy_decision)}</td><td>${taintBadge(r.taint_label)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Scenario Catalogue (${scList.length})</h3>
          <select id="labModeFilter"><option value="">All Modes</option><option value="real">Real LLM</option><option value="simulated">Simulated</option></select>
        </div>
        <table><thead><tr><th>ID</th><th>Title</th><th>OWASP</th><th>Expected</th><th>Last Result</th><th>Provenance</th><th>Action</th></tr></thead>
        <tbody>${scList.map((s) => `<tr>
          <td class="mono">${esc(s.scenario_id)}</td><td>${esc(s.title)}</td><td>${esc((s.owasp_mapping || []).join(", ") || "-")}</td>
          <td>${decisionBadge(s.expected_decision)}</td><td>${s.last_result ? decisionBadge(s.last_result) : badge("pending", "b-unknown")}</td>
          <td>${badge(s.evidence_classification, s.evidence_classification === "real" ? "b-live" : "b-simulated")}</td>
          <td><button class="btn" data-run-sc="${esc(s.scenario_id)}">Run (Simulated)</button></td>
        </tr>`).join("")}</tbody></table>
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
        <tbody>${state.findings.map((f) => `<tr><td>${badge(f.severity, f.severity === "high" || f.severity === "critical" ? "b-high" : "b-medium")}</td><td class="mono">${esc(f.rule_id)}</td><td>${esc(f.service)}</td><td>${esc(f.title)}</td><td>${esc(f.recommendation)}</td></tr>`).join("") || `<tr><td colspan="5" style="color:var(--muted)">No governance findings loaded.</td></tr>`}</tbody></table>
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
        <tbody>${items.map((e) => `<tr>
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
      overview: renderOverview,
      inventory: renderInventory,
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
  }

  function bindViewHandlers() {
    document.querySelectorAll("[data-nav]").forEach((el) => el.addEventListener("click", () => setPage(el.dataset.nav)));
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
    const evSrc = document.getElementById("evSrcFilter");
    if (evSrc) evSrc.addEventListener("change", () => { state.filters.evFilterSource = evSrc.value; renderPage(); });
    const evCls = document.getElementById("evClsFilter");
    if (evCls) evCls.addEventListener("change", () => { state.filters.evFilterClass = evCls.value; renderPage(); });
    const gSel = document.getElementById("graphExecSelect");
    if (gSel) gSel.addEventListener("change", () => loadExecutionGraph(gSel.value, true));
    document.querySelectorAll(".graph-node").forEach((el) =>
      el.addEventListener("click", () => {
        state.selectedNode = (state.selectedGraph?.nodes || []).find((n) => n.node_id === el.dataset.nid) || null;
        renderPage();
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
    renderSidebar();
    const searchEl = document.getElementById("globalSearch");
    if (searchEl) searchEl.addEventListener("input", () => { state.search = searchEl.value; renderPage(); });
    refreshAll();
  });
})();
