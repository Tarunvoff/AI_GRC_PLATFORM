"""FastAPI routes for the AI Security Monitoring Lab (scenarios, taint, OWASP)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from backend.security_lab.taint_tracker import TaintFlowRecord, TaintTracker

router = APIRouter(prefix="/api/v1/lab", tags=["Security Lab"])

_REPORTS_ROOT = Path("reports").resolve()
_REQUIRED_RESULT_KEYS = {"scenario_id", "execution_id", "actual_outcome"}


@router.post("/scenarios/load")
def load_lab_report(
    request: Request,
    report_path: str = Query(default="reports/lab_scenarios_report.json"),
) -> dict[str, Any]:
    """Load a validated lab scenarios report from reports/ without duplication."""
    candidate = Path(report_path).resolve()
    try:
        candidate.relative_to(_REPORTS_ROOT)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "error_code": "INVALID_REPORT_PATH",
                "message": "Report path must reside within the reports/ directory.",
            },
        ) from exc

    if not candidate.exists() or not candidate.is_file():
        raise HTTPException(
            status_code=404,
            detail={"error_code": "LAB_REPORT_NOT_FOUND", "message": f"Report not found: {report_path}"},
        )

    try:
        data = json.loads(candidate.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=422,
            detail={"error_code": "INVALID_REPORT_JSON", "message": f"Invalid JSON: {exc}"},
        ) from exc

    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise HTTPException(
            status_code=422,
            detail={
                "error_code": "INVALID_REPORT_SCHEMA",
                "message": "Report JSON must contain a 'results' list.",
            },
        )

    results = data["results"]
    for idx, item in enumerate(results):
        if not isinstance(item, dict) or not _REQUIRED_RESULT_KEYS.issubset(item.keys()):
            raise HTTPException(
                status_code=422,
                detail={
                    "error_code": "INVALID_REPORT_ENTRY",
                    "message": f"Result entry at index {idx} is missing required fields.",
                },
            )

    request.app.state.lab_results = results
    return {"loaded": len(results), "report_path": str(candidate)}


@router.get("/monitoring/summary")
def get_lab_monitoring_summary(
    request: Request,
    persona: str | None = Query(default=None),
    owasp: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    scenario_id: str | None = Query(default=None),
    model_execution_type: str | None = Query(default=None),
    provider: str | None = Query(default=None),
    model_id: str | None = Query(default=None),
    workload: str | None = Query(default=None),
    tool: str | None = Query(default=None),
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
    if model_execution_type:
        filtered = [
            r for r in filtered if r.get("model_execution_type", "simulated") == model_execution_type
        ]
    if provider:
        filtered = [r for r in filtered if r.get("model_provider") == provider]
    if model_id:
        filtered = [r for r in filtered if r.get("model_id") == model_id]
    if workload:
        filtered = [r for r in filtered if r.get("workload_type") == workload]
    if tool:
        filtered = [r for r in filtered if tool in (r.get("tool_calls") or [])]

    taint_flows: list[TaintFlowRecord] = [tracker.build_flow(r) for r in filtered]
    owasp_counts = Counter(
        code for r in filtered for code in (r.get("owasp_mapping") or [])
    )
    decision_counts = Counter(str(r.get("actual_outcome")) for r in filtered)
    tool_counts = Counter(t for r in filtered for t in (r.get("tool_calls") or []))

    simulated_count = sum(
        1 for r in filtered if r.get("model_execution_type", "simulated") == "simulated"
    )
    real_count = sum(1 for r in filtered if r.get("model_execution_type") == "real")
    failed_model_count = sum(
        1 for r in filtered if r.get("model_invocation_status") == "failed"
    )

    return {
        "total_scenarios_executed": len(filtered),
        "simulated_model_decisions": simulated_count,
        "real_model_executions": real_count,
        "failed_model_invocations": failed_model_count,
        "tool_selection_counts": dict(tool_counts),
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
