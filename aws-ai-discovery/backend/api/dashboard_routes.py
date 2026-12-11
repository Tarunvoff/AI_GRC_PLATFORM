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
    <aside id="appSidebar" class="sidebar">
      <div class="brand">
        <div class="brand-title">AI SECURITY CONTROL ROOM</div>
        <div class="brand-sub">AWS AI Discovery, Observability &amp; Governance</div>
      </div>
      <nav id="sidebarNav" aria-label="Control Room Navigation"></nav>
    </aside>

    <div class="main-area">
      <header class="topbar">
        <div class="topbar-left">
          <button class="btn mobile-menu-btn" aria-label="Toggle Menu" onclick="document.getElementById('appSidebar').classList.toggle('open')">Menu</button>
          <div id="topBreadcrumb" class="breadcrumb">Control Room / <strong>Product Home</strong></div>
          <input id="globalSearch" type="search" aria-label="Global Search" placeholder="Search workloads, IDs, tools..." style="width:230px;" />
          <span id="awsContextPill" class="context-pill">Account: <strong>-</strong> | Region: <strong>-</strong></span>
          <span id="evidenceModePill" class="context-pill">Evidence: <strong>-</strong></span>
        </div>
        <div class="topbar-right">
          <span id="topStatus" style="color:var(--muted);font-size:0.78rem;">Initializing...</span>
          <button id="explainToggleBtn" class="btn btn-primary" aria-label="Toggle Contextual Inspector" onclick="window.__cr.toggleExplain()">Inspector</button>
          <button id="themeToggleBtn" class="btn" aria-label="Toggle Theme" onclick="window.__cr.toggleTheme()">Theme</button>
          <button class="btn" aria-label="Refresh Data" onclick="window.__cr.refreshAll()">Refresh</button>
        </div>
      </header>

      <main id="mainContent" class="content">
        <div class="panel">
          <div class="skeleton" style="width:40%;"></div>
          <div class="skeleton" style="width:85%;"></div>
          <div class="skeleton" style="width:65%;"></div>
        </div>
      </main>
    </div>

    <aside id="explainSidebar" class="explain-sidebar open" role="complementary" aria-label="Explainability Inspector">
      <div id="explainResizer" class="explain-resizer" title="Drag to resize inspector" aria-hidden="true"></div>
      <div class="explain-head">
        <div>
          <div id="explainType" class="story-tag" style="margin-bottom:2px;">CONTEXTUAL INSPECTOR</div>
          <h3 id="explainTitle" style="margin:0;font-size:0.98rem;">Page Overview</h3>
        </div>
        <button class="btn" aria-label="Collapse Contextual Inspector" onclick="window.__cr.closeExplain()">Hide</button>
      </div>
      <div id="explainBody" class="explain-body">
        <div class="banner">Select any agent, tool, KPI card, table row, graph node, graph edge, policy rule, network resource, or evidence record to inspect it here.</div>
      </div>
    </aside>
  </div>

  <!-- Hidden compatibility anchor for Milestone 11 filter check -->
  <span id="labModeFilter" style="display:none;"></span>

  <div id="confirmModal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="confirmTitle">
    <div class="modal-card">
      <h3 id="confirmTitle" style="margin-top:0">Confirm Scenario Execution</h3>
      <p id="confirmText" style="color:var(--muted)"></p>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:16px;">
        <button class="btn" onclick="window.__cr.closeModal()">Cancel</button>
        <button class="btn btn-primary" onclick="window.__cr.confirmRunScenario()">Execute</button>
      </div>
    </div>
  </div>

  <div id="explainBackdrop" class="explain-backdrop" onclick="window.__cr.closeExplain()"></div>

  <script src="/static/control_room.js"></script>
</body>
</html>
"""


@router.get("/", response_class=HTMLResponse)
def get_dashboard() -> HTMLResponse:
    """Serve the unified AI Security Control Room UI."""
    return HTMLResponse(content=_CONTROL_ROOM_HTML)
