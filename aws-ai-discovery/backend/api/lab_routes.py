"""FastAPI routes for the AI Security Monitoring Lab (scenarios, taint, OWASP)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from backend.security_lab.taint_tracker import TaintFlowRecord, TaintTracker

router = APIRouter(prefix="/api/v1/lab", tags=["Security Lab"])


@router.post("/scenarios/load")
def load_lab_report(
    request: Request,
    report_path: str = Query(default="reports/lab_scenarios_report.json"),
) -> dict[str, Any]:
    """Load a saved lab scenarios report into memory for dashboard & API inspection."""
    path = Path(report_path)
    if not path.exists():
        raise HTTPException(
            status_code=404,
            detail={"error_code": "LAB_REPORT_NOT_FOUND", "message": f"Report not found: {report_path}"},
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    results = list(data.get("results") or [])
    request.app.state.lab_results = results
    return {"loaded": len(results), "report_path": str(path)}


@router.get("/monitoring/summary")
def get_lab_monitoring_summary(
    request: Request,
    persona: str | None = Query(default=None),
    owasp: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    scenario_id: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return AI Security Monitoring dashboard metrics with investigation filters."""
    lab_results: list[dict[str, Any]] = getattr(request.app.state, "lab_results", [])
    tracker = TaintTracker()

    filtered = lab_results
    if persona:
        filtered = [r for r in filtered if r.get("user_persona") == persona]
    if owasp:
        filtered = [r for r in filtered if owasp in (r.get("owasp_mapping") or [])]
    if decision:
        filtered = [r for r in filtered if r.get("actual_outcome") == decision]
    if scenario_id:
        filtered = [r for r in filtered if r.get("scenario_id") == scenario_id]

    taint_flows: list[TaintFlowRecord] = [tracker.build_flow(r) for r in filtered]
    owasp_counts = Counter(
        code for r in filtered for code in (r.get("owasp_mapping") or [])
    )
    decision_counts = Counter(str(r.get("actual_outcome")) for r in filtered)

    return {
        "total_scenarios_executed": len(filtered),
        "blocked_actions": decision_counts.get("BLOCK", 0),
        "human_approvals_required": decision_counts.get("REQUIRE_APPROVAL", 0),
        "flagged_actions": decision_counts.get("FLAG", 0),
        "allowed_actions": decision_counts.get("ALLOW", 0),
        "tainted_flows_count": sum(
            1 for f in taint_flows if f.final_taint.value in {"malicious", "untrusted", "sensitive"}
        ),
        "owasp_distribution": dict(owasp_counts),
        "results": filtered,
        "taint_flows": [f.model_dump(mode="json") for f in taint_flows],
    }
