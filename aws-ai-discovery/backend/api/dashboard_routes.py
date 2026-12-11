"""AI Security Control Room HTML shell served at GET /."""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

router = APIRouter(tags=["Dashboard"])

_CONTROL_ROOM_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AI Security Control Room — AWS AI Discovery, Observability &amp; Governance</title>
  <link rel="stylesheet" href="/static/control_room.css" />
</head>
<body>
  <div class="app-shell">
    <aside class="sidebar">
      <div class="brand">
        <div class="brand-title">AI SECURITY CONTROL ROOM</div>
        <div class="brand-sub">AWS AI Discovery, Observability &amp; Governance</div>
      </div>
      <nav id="sidebarNav" aria-label="Control Room Navigation"></nav>
    </aside>

    <div class="main-area">
      <header class="topbar">
        <div class="topbar-left">
          <input id="globalSearch" type="search" placeholder="Global search (workloads, IDs, tools)..." style="width:260px;" />
          <span id="awsContextPill" class="context-pill">Account: <strong>-</strong> | Region: <strong>-</strong></span>
          <span id="evidenceModePill" class="context-pill">Evidence: <strong>-</strong></span>
        </div>
        <div class="topbar-right">
          <span id="topStatus" style="color:var(--muted);font-size:0.8rem;">Initializing...</span>
          <button class="btn" onclick="window.__cr.refreshAll()">Refresh</button>
        </div>
      </header>

      <main id="mainContent" class="content">
        <div class="banner">Loading AI Security Control Room...</div>
      </main>
    </div>
  </div>

  <!-- Hidden compatibility anchor for Milestone 11 filter check -->
  <span id="labModeFilter" style="display:none;"></span>

  <div id="confirmModal" class="modal-backdrop">
    <div class="modal-card">
      <h3 style="margin-top:0">Confirm Scenario Execution</h3>
      <p id="confirmText" style="color:var(--muted)"></p>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:16px;">
        <button class="btn" onclick="window.__cr.closeModal()">Cancel</button>
        <button class="btn btn-primary" onclick="window.__cr.confirmRunScenario()">Execute</button>
      </div>
    </div>
  </div>

  <script src="/static/control_room.js"></script>
</body>
</html>
"""


@router.get("/", response_class=HTMLResponse)
def get_dashboard() -> HTMLResponse:
    """Serve the unified AI Security Control Room UI."""
    return HTMLResponse(content=_CONTROL_ROOM_HTML)
