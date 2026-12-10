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
    <h3 style="margin-top:0">Agent Execution Observability</h3>
    <div id="obsSummary" style="color:#94a3b8;margin-bottom:8px;">No execution telemetry ingested yet.</div>
    <table>
      <thead><tr><th>Execution ID</th><th>Agent</th><th>Status</th><th>Events</th><th>Trace</th><th>Missing Telemetry</th></tr></thead>
      <tbody id="executionsBody"><tr><td colspan="6" style="color:#94a3b8">No executions recorded.</td></tr></tbody>
    </table>
  </div>

  <script>
    async function refresh() {
      const [sumRes, wlRes, agRes, govRes, exRes] = await Promise.all([
        fetch('/api/v1/discovery/summary'),
        fetch('/api/v1/workloads'),
        fetch('/api/v1/agents'),
        fetch('/api/v1/governance/findings'),
        fetch('/api/v1/executions')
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
          ? ex.items.map(item => `<tr><td>${item.execution_id}</td><td>${item.agent_id}</td><td>${item.status}</td><td>${item.event_count}</td><td>${item.trace_id || 'missing'}</td><td>${(item.missing_telemetry||[]).join(', ') || 'none'}</td></tr>`).join('')
          : '<tr><td colspan="6">No executions recorded.</td></tr>';
      }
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
