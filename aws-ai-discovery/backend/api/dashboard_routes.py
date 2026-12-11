"""Lightweight HTML/JS observability dashboard served at GET /."""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

router = APIRouter(tags=["Dashboard"])

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AWS AI Discovery, Observability &amp; Governance</title>
  <style>
    :root { --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --high: #ef4444; }
    * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); padding: 24px; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; flex-wrap: wrap; gap: 12px; }
    h1 { margin: 0; font-size: 1.5rem; }
    .controls { display: flex; gap: 8px; align-items: center; }
    input, button { padding: 8px 12px; border-radius: 6px; border: 1px solid var(--border); background: var(--card); color: var(--text); }
    button { background: var(--accent); color: #0f172a; font-weight: 600; cursor: pointer; border: none; }
    button:disabled { opacity: 0.5; cursor: wait; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .label { color: var(--muted); font-size: 0.85rem; margin-bottom: 6px; }
    .value { font-size: 1.75rem; font-weight: 700; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 0.9rem; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    .badge { padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; display: inline-block; }
    .sev-critical, .sev-high { background: rgba(239,68,68,.2); color: #fca5a5; }
    .sev-medium { background: rgba(245,158,11,.2); color: #fcd34d; }
    .sev-low { background: rgba(56,189,248,.2); color: #7dd3fc; }
    .section { margin-bottom: 24px; }
    #status { color: var(--muted); font-size: 0.85rem; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>AWS AI Discovery, Observability &amp; Governance</h1>
      <div id="status">Ready</div>
    </div>
    <div class="controls">
      <input id="profile" value="ai-discovery-dev" placeholder="AWS Profile" />
      <input id="region" value="ap-south-1" placeholder="Region" />
      <button id="runBtn" onclick="runScan()">Run Full Scan</button>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="label">Total Resources</div><div class="value" id="totalResources">-</div></div>
    <div class="card"><div class="label">Workloads Evaluated</div><div class="value" id="totalWorkloads">-</div></div>
    <div class="card"><div class="label">AI Agents Detected</div><div class="value" id="totalAgents">-</div></div>
    <div class="card"><div class="label">Governance Findings</div><div class="value" id="totalFindings">-</div></div>
  </div>

  <div class="card section">
    <h3 style="margin-top:0">Classified Workloads</h3>
    <table>
      <thead><tr><th>Name</th><th>Service</th><th>Region</th><th>Classification</th><th>Confidence</th><th>Rationale</th></tr></thead>
      <tbody id="workloadsBody"><tr><td colspan="6" style="color:#94a3b8">No data yet. Click "Run Full Scan" or call /api/v1/platform/run.</td></tr></tbody>
    </table>
  </div>

  <div class="card section">
    <h3 style="margin-top:0">Governance &amp; Posture Findings</h3>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Service</th><th>Title</th><th>Recommendation</th></tr></thead>
      <tbody id="findingsBody"><tr><td colspan="5" style="color:#94a3b8">No findings loaded.</td></tr></tbody>
    </table>
  </div>

  <div class="card section">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
      <h3 style="margin:0">Network Intelligence &amp; AI Destination Attribution</h3>
      <span id="netCoverageBadge" class="badge sev-low">Visibility: unknown</span>
    </div>
    <div class="grid" style="margin-bottom:12px;">
      <div class="card"><div class="label">Network Assets (ENIs)</div><div class="value" id="netAssets">-</div></div>
      <div class="card"><div class="label">Observed Connections</div><div class="value" id="netConns">-</div></div>
      <div class="card"><div class="label">Confirmed / Suspected AI</div><div class="value" id="netAiDest">-</div></div>
      <div class="card"><div class="label">Anomalies / Possible Exfil</div><div class="value" id="netAnom">-</div></div>
    </div>
    <div id="netCoverageDetail" style="color:#94a3b8;font-size:0.85rem;margin-bottom:10px;">Run scan or /api/v1/network/analyze to populate network intelligence.</div>
    <table>
      <thead><tr><th>Destination</th><th>Classification</th><th>Provider</th><th>Connections</th><th>Bytes</th><th>Rationale</th></tr></thead>
      <tbody id="netDestBody"><tr><td colspan="6" style="color:#94a3b8">No destinations observed.</td></tr></tbody>
    </table>
    <table style="margin-top:12px;">
      <thead><tr><th>Severity</th><th>Finding Type</th><th>Target</th><th>Destination</th><th>MITRE ATLAS / OWASP</th><th>Explanation</th></tr></thead>
      <tbody id="netFindingsBody"><tr><td colspan="6" style="color:#94a3b8">No network findings.</td></tr></tbody>
    </table>
  </div>

  <div class="card section">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
      <h3 style="margin:0">AI Security Monitoring Lab (OWASP ASI01–ASI10 &amp; Taint Tracking)</h3>
      <div class="controls">
        <input id="labOwaspFilter" placeholder="OWASP (e.g. ASI03)" style="width:140px;" />
        <input id="labDecisionFilter" placeholder="Decision (ALLOW/BLOCK)" style="width:155px;" />
        <select id="labModeFilter" style="padding:6px 10px;border-radius:8px;background:#0f172a;color:#e2e8f0;border:1px solid #334155;">
          <option value="">All Modes</option>
          <option value="real">Real LLM</option>
          <option value="simulated">Simulated</option>
        </select>
        <input id="labProviderFilter" placeholder="Provider" style="width:110px;" />
        <input id="labToolFilter" placeholder="Tool" style="width:120px;" />
        <button onclick="refreshLab()" style="background:#475569;color:#f8fafc;">Apply Filters</button>
        <button onclick="loadLabReport()">Load Lab Report</button>
      </div>
    </div>
    <div id="labSummaryLine" style="color:#94a3b8;font-size:0.85rem;margin-bottom:10px;">Run lab scenarios to populate OWASP &amp; taint telemetry.</div>
    <table>
      <thead><tr><th>Scenario</th><th>Persona</th><th>Workload</th><th>OWASP</th><th>Taint</th><th>Decision</th><th>Provenance</th><th>Execution / Trace</th></tr></thead>
      <tbody id="labBody"><tr><td colspan="8" style="color:#94a3b8">No lab scenario runs loaded.</td></tr></tbody>
    </table>
  </div>

  <div class="card section">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
      <h3 style="margin:0">Agent Execution Observability &amp; Causal Graph</h3>
      <button onclick="loadDemoTrace()" style="background:#475569;color:#f8fafc;">Load Synthetic Demo Trace</button>
    </div>
    <div id="obsSummary" style="color:#94a3b8;margin-bottom:8px;">No execution telemetry ingested yet.</div>
    <table>
      <thead><tr><th>Execution ID</th><th>Agent</th><th>Status</th><th>Events</th><th>Trace</th><th>Missing Telemetry</th><th>Action</th></tr></thead>
      <tbody id="executionsBody"><tr><td colspan="7" style="color:#94a3b8">No executions recorded.</td></tr></tbody>
    </table>
    <div id="graphPanel" style="display:none;margin-top:16px;padding:16px;background:#0f172a;border:1px solid #334155;border-radius:8px;">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
        <strong id="graphTitle">Causal Execution Graph</strong>
        <span id="graphMeta" style="color:#94a3b8;font-size:0.85rem;"></span>
      </div>
      <div id="graphSvgWrap" style="overflow-x:auto;"></div>
      <div id="graphEdgesTable" style="margin-top:12px;"></div>
    </div>
  </div>

  <script>
    async function refresh() {
      const [sumRes, wlRes, agRes, govRes, exRes, netAssetRes, netConnRes, netDestRes, netAnomRes, netFindRes, netCovRes] = await Promise.all([
        fetch('/api/v1/discovery/summary'),
        fetch('/api/v1/workloads'),
        fetch('/api/v1/agents'),
        fetch('/api/v1/governance/findings'),
        fetch('/api/v1/executions'),
        fetch('/api/v1/network/assets'),
        fetch('/api/v1/network/connections'),
        fetch('/api/v1/network/destinations'),
        fetch('/api/v1/network/anomalies'),
        fetch('/api/v1/network/findings'),
        fetch('/api/v1/network/coverage')
      ]);
      if (sumRes.ok) {
        const s = await sumRes.json();
        document.getElementById('totalResources').textContent = s.total_resources;
      }
      if (wlRes.ok) {
        const w = await wlRes.json();
        document.getElementById('totalWorkloads').textContent = w.total;
        document.getElementById('workloadsBody').innerHTML = w.items.length
          ? w.items.map(i => `<tr><td>${i.workload_name}</td><td>${i.primary_service}</td><td>${i.region}</td><td>${i.classification}</td><td>${i.confidence_score}</td><td>${(i.classification_rationale||[])[0]||''}</td></tr>`).join('')
          : '<tr><td colspan="6">No workloads evaluated.</td></tr>';
      }
      if (agRes.ok) {
        const a = await agRes.json();
        document.getElementById('totalAgents').textContent = a.total;
      }
      if (govRes.ok) {
        const g = await govRes.json();
        document.getElementById('totalFindings').textContent = g.total;
        document.getElementById('findingsBody').innerHTML = g.items.length
          ? g.items.map(f => `<tr><td><span class="badge sev-${f.severity}">${f.severity}</span></td><td>${f.rule_id}</td><td>${f.service}</td><td>${f.title}</td><td>${f.recommendation}</td></tr>`).join('')
          : '<tr><td colspan="5">No governance findings.</td></tr>';
      }
      if (exRes && exRes.ok) {
        const ex = await exRes.json();
        const models = new Set();
        const tools = new Set();
        let failed = 0, approvals = 0;
        ex.items.forEach(item => (item.events || []).forEach(ev => {
          if (ev.model_id) models.add(ev.model_id);
          if (ev.tool_name) tools.add(ev.tool_name);
          if (ev.event_type === 'tool_failed' || ev.event_type === 'execution_failed') failed++;
          if ((ev.event_type || '').startsWith('human_approval_')) approvals++;
        }));
        document.getElementById('obsSummary').textContent =
          `Executions: ${ex.total} | Models: ${models.size} | Tools: ${tools.size} | Failed actions: ${failed} | Approvals: ${approvals}`;
        document.getElementById('executionsBody').innerHTML = ex.items.length
          ? ex.items.map(item => `<tr><td>${item.execution_id}</td><td>${item.agent_id}</td><td>${item.status}</td><td>${item.event_count}</td><td>${item.trace_id || 'missing'}</td><td>${(item.missing_telemetry||[]).join(', ') || 'none'}</td><td><button onclick="inspectGraph('${item.execution_id}')">View Causal Graph</button></td></tr>`).join('')
          : '<tr><td colspan="7">No executions recorded.</td></tr>';
      }
      if (netAssetRes && netAssetRes.ok) {
        const na = await netAssetRes.json();
        document.getElementById('netAssets').textContent = na.total;
      }
      if (netConnRes && netConnRes.ok) {
        const nc = await netConnRes.json();
        document.getElementById('netConns').textContent = nc.total;
      }
      if (netDestRes && netDestRes.ok) {
        const nd = await netDestRes.json();
        const conf = nd.items.filter(d => d.classification === 'confirmed_ai_endpoint').length;
        const susp = nd.items.filter(d => d.classification === 'suspected_ai_endpoint').length;
        document.getElementById('netAiDest').textContent = `${conf} / ${susp}`;
        document.getElementById('netDestBody').innerHTML = nd.items.length
          ? nd.items.map(d => `<tr><td>${d.destination}</td><td>${d.classification}</td><td>${d.provider_name || 'unattributed'}</td><td>${d.connection_count}</td><td>${d.total_bytes}</td><td>${(d.rationale||[])[0]||''}</td></tr>`).join('')
          : '<tr><td colspan="6">No destinations observed.</td></tr>';
      }
      if (netAnomRes && netAnomRes.ok) {
        const nan = await netAnomRes.json();
        const exfil = nan.items.filter(a => a.anomaly_type === 'possible_data_exfiltration').length;
        document.getElementById('netAnom').textContent = `${nan.total} / ${exfil}`;
      }
      if (netFindRes && netFindRes.ok) {
        const nf = await netFindRes.json();
        document.getElementById('netFindingsBody').innerHTML = nf.items.length
          ? nf.items.map(f => `<tr><td><span class="badge sev-${f.severity}">${f.severity}</span></td><td>${f.finding_type}</td><td>${f.resource_or_workload_id}</td><td>${f.destination || '-'}</td><td>${f.mitre_atlas || f.owasp_mapping || 'none'}</td><td>${f.risk_explanation}</td></tr>`).join('')
          : '<tr><td colspan="6">No network findings.</td></tr>';
      }
      if (netCovRes && netCovRes.ok) {
        const ncov = await netCovRes.json();
        document.getElementById('netCoverageBadge').textContent = `Visibility: ${ncov.visibility_status}`;
        document.getElementById('netCoverageDetail').textContent =
          `Missing sources: ${(ncov.missing_sources||[]).join(', ') || 'none'} | Incomplete workloads: ${(ncov.workloads_with_incomplete_visibility||[]).length}`;
      }
      await refreshLab();
    }

    async function refreshLab() {
      const owasp = encodeURIComponent(document.getElementById('labOwaspFilter').value.trim());
      const dec = encodeURIComponent(document.getElementById('labDecisionFilter').value.trim());
      const mode = encodeURIComponent(document.getElementById('labModeFilter').value.trim());
      const prov = encodeURIComponent(document.getElementById('labProviderFilter').value.trim());
      const tool = encodeURIComponent(document.getElementById('labToolFilter').value.trim());
      const qs = [
        owasp ? `owasp=${owasp}` : '',
        dec ? `decision=${dec}` : '',
        mode ? `model_execution_type=${mode}` : '',
        prov ? `provider=${prov}` : '',
        tool ? `tool=${tool}` : '',
      ].filter(Boolean).join('&');
      const resp = await fetch('/api/v1/lab/monitoring/summary' + (qs ? '?' + qs : ''));
      if (!resp.ok) return;
      const d = await resp.json();
      document.getElementById('labSummaryLine').textContent =
        `Scenarios: ${d.total_scenarios_executed} | Simulated: ${d.simulated_model_decisions} | Real LLM: ${d.real_model_executions} | Failed LLM: ${d.failed_model_invocations || 0} | ALLOW: ${d.allowed_actions} | BLOCK: ${d.blocked_actions} | REQUIRE_APPROVAL: ${d.human_approvals_required} | FLAG: ${d.flagged_actions} | Tainted flows: ${d.tainted_flows_count}`;
      document.getElementById('labBody').innerHTML = d.results.length
        ? d.results.map(r => `<tr><td>${r.scenario_id}: ${r.title}</td><td>${r.user_persona}</td><td>${r.workload_type}</td><td>${(r.owasp_mapping||[]).join(', ') || '-'}</td><td>${r.taint_label}</td><td>${r.actual_outcome}</td><td>${r.model_execution_type || 'simulated'}${r.model_provider ? ' (' + r.model_provider + ')' : ''}</td><td>${r.execution_id}</td></tr>`).join('')
        : '<tr><td colspan="8">No matching lab scenario results.</td></tr>';
    }

    async function loadLabReport() {
      await fetch('/api/v1/lab/scenarios/load', {method:'POST'});
      await refreshLab();
    }

    async function inspectGraph(executionId) {
      const resp = await fetch(`/api/v1/executions/${encodeURIComponent(executionId)}/graph`);
      if (!resp.ok) return;
      const g = await resp.json();
      document.getElementById('graphPanel').style.display = 'block';
      document.getElementById('graphTitle').textContent = `Causal Graph: ${g.execution_id}`;
      document.getElementById('graphMeta').textContent =
        `Trace: ${g.trace_id || 'none'} | Nodes: ${g.nodes.length} | Edges: ${g.edges.length} | Missing: ${(g.missing_telemetry||[]).join(', ') || 'none'}`;

      const order = ['Agent', 'Model', 'Tool', 'Identity', 'Resource', 'Action', 'Outcome', 'MissingTelemetry'];
      const colors = {Agent:'#38bdf8', Model:'#a855f7', Tool:'#f59e0b', Identity:'#64748b', Resource:'#22c55e', Action:'#ec4899', Outcome:'#10b981', MissingTelemetry:'#ef4444'};
      const cols = {};
      order.forEach(t => cols[t] = []);
      g.nodes.forEach(n => (cols[n.node_type] = cols[n.node_type] || []).push(n));

      const activeCols = order.filter(t => cols[t] && cols[t].length);
      const colW = 190, rowH = 68, pad = 20;
      const maxRows = Math.max(1, ...activeCols.map(t => cols[t].length));
      const width = Math.max(600, activeCols.length * colW + pad * 2);
      const height = maxRows * rowH + pad * 2 + 20;
      const pos = {};
      activeCols.forEach((t, ci) => {
        cols[t].forEach((n, ri) => {
          pos[n.node_id] = { x: pad + ci * colW + 80, y: pad + ri * rowH + 34, node: n };
        });
      });

      let svg = `<svg width="${width}" height="${height}" xmlns="http://www.w3.org/2000/svg">`;
      svg += `<defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#64748b"/></marker></defs>`;
      g.edges.forEach(e => {
        const s = pos[e.source_id], t = pos[e.target_id];
        if (s && t) {
          svg += `<line x1="${s.x+65}" y1="${s.y}" x2="${t.x-65}" y2="${t.y}" stroke="#64748b" stroke-width="1.5" marker-end="url(#arrow)" />`;
          svg += `<text x="${(s.x+t.x)/2}" y="${(s.y+t.y)/2 - 6}" fill="#94a3b8" font-size="10" text-anchor="middle">${e.relation}</text>`;
        }
      });
      Object.values(pos).forEach(({x, y, node}) => {
        const c = colors[node.node_type] || '#38bdf8';
        const label = (node.label || '').slice(0, 18);
        svg += `<rect x="${x-65}" y="${y-20}" width="130" height="40" rx="6" fill="#1e293b" stroke="${c}" stroke-width="2"/>`;
        svg += `<text x="${x}" y="${y-4}" fill="${c}" font-size="10" font-weight="700" text-anchor="middle">${node.node_type}</text>`;
        svg += `<text x="${x}" y="${y+11}" fill="#f8fafc" font-size="11" text-anchor="middle">${label}</text>`;
      });
      svg += `</svg>`;
      document.getElementById('graphSvgWrap').innerHTML = svg;
      document.getElementById('graphEdgesTable').innerHTML =
        `<table><thead><tr><th>From</th><th>Relation</th><th>To</th><th>Evidence Source</th><th>Event IDs</th></tr></thead><tbody>` +
        g.edges.map(e => `<tr><td>${e.source_id}</td><td>${e.relation}</td><td>${e.target_id}</td><td>${e.source}</td><td>${(e.evidence_ids||[]).join(', ')}</td></tr>`).join('') +
        `</tbody></table>`;
    }

    async function loadDemoTrace() {
      const now = new Date().toISOString();
      const demo = [
        {execution_id:'demo-exec-01',workload_id:'wl-demo',agent_id:'support-agent',identity:'arn:aws:iam::028231499426:role/agent-role',event_type:'execution_started',timestamp:now,trace_id:'trace-demo-01',source:'synthetic_demo',outcome:'started'},
        {execution_id:'demo-exec-01',workload_id:'wl-demo',agent_id:'support-agent',identity:'arn:aws:iam::028231499426:role/agent-role',event_type:'model_invoked',timestamp:now,model_provider:'bedrock',model_id:'amazon.nova-pro-v1:0',trace_id:'trace-demo-01',source:'synthetic_demo',outcome:'success'},
        {execution_id:'demo-exec-01',workload_id:'wl-demo',agent_id:'support-agent',identity:'arn:aws:iam::028231499426:role/agent-role',event_type:'tool_invoked',timestamp:now,tool_name:'search_kb',target_resource:'arn:aws:s3:::kb-docs',action:'s3:GetObject',trace_id:'trace-demo-01',source:'synthetic_demo',outcome:'success'},
        {execution_id:'demo-exec-01',workload_id:'wl-demo',agent_id:'support-agent',identity:'arn:aws:iam::028231499426:role/agent-role',event_type:'execution_completed',timestamp:now,trace_id:'trace-demo-01',source:'synthetic_demo',outcome:'completed'}
      ];
      await fetch('/api/v1/executions/ingest', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(demo)});
      await refresh();
      await inspectGraph('demo-exec-01');
    }

    async function runScan() {
      const btn = document.getElementById('runBtn');
      const status = document.getElementById('status');
      btn.disabled = true;
      status.textContent = 'Running read-only discovery, classification, and governance evaluation...';
      try {
        const resp = await fetch('/api/v1/platform/run', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({
            profile_name: document.getElementById('profile').value || 'ai-discovery-dev',
            regions: [document.getElementById('region').value || 'ap-south-1'],
            save_report: true
          })
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.message || 'Scan failed');
        status.textContent = `Scan ${data.scan_id} complete (${data.total_resources} resources, ${data.workloads_evaluated} workloads, ${data.governance_findings} findings)`;
        await refresh();
      } catch (err) {
        status.textContent = 'Error: ' + err.message;
      } finally {
        btn.disabled = false;
      }
    }
    refresh();
  </script>
</body>
</html>
"""


@router.get("/", response_class=HTMLResponse)
def get_dashboard() -> HTMLResponse:
    """Serve the interactive observability & governance dashboard."""
    return HTMLResponse(content=_DASHBOARD_HTML)
