"""FastAPI routes for Drift Monitoring and Remediation Advisory Agents."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from backend.agents.drift_agent import DriftMonitoringAgent
from backend.agents.remediation_agent import RemediationAdvisoryAgent
from backend.agents.schemas import DriftReport

router = APIRouter(prefix="/api/v1/agents", tags=["Agents"])


@router.post("/drift/analyze", response_model=DriftReport)
def analyze_drift(
    request: Request,
    baseline_scan_id: str = Query(..., description="Baseline scan ID."),
    current_scan_id: str | None = Query(
        default=None, description="Current scan ID (defaults to latest)."
    ),
) -> DriftReport:
    """Compare two discovery scans and return detected resource/AI drift."""
    store = request.app.state.scan_store
    baseline = store.get_scan(baseline_scan_id)
    if baseline is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "BASELINE_SCAN_NOT_FOUND",
                "message": f"Baseline scan '{baseline_scan_id}' was not found.",
            },
        )
    current = (
        store.get_scan(current_scan_id) if current_scan_id else store.get_latest_scan()
    )
    if current is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "CURRENT_SCAN_NOT_FOUND",
                "message": "Current discovery scan was not found.",
            },
        )

    return DriftMonitoringAgent().compare(
        baseline_report=baseline,
        current_report=current,
    )


@router.get("/remediation")
def get_remediation_plans(
    request: Request,
    severity: str | None = Query(default=None, description="Filter findings by severity."),
) -> dict[str, Any]:
    """Generate human-reviewable remediation plans for latest governance findings."""
    summary = getattr(request.app.state, "latest_governance_summary", None)
    if summary is None:
        return {"total": 0, "items": []}

    findings = summary.findings
    if severity:
        sev = severity.strip().lower()
        findings = [f for f in findings if f.severity.value == sev]

    plans = RemediationAdvisoryAgent().generate_plans(findings)
    return {
        "total": len(plans),
        "items": [p.model_dump(mode="json") for p in plans],
    }
