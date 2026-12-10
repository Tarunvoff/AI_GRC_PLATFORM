"""FastAPI routes for AI governance evaluation and posture findings."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from backend.governance.risk_engine import GovernanceRiskEngine
from backend.governance.schemas import GovernanceSummaryResponse

router = APIRouter(prefix="/api/v1/governance", tags=["Governance"])


@router.post("/evaluate", response_model=GovernanceSummaryResponse)
def evaluate_governance(
    request: Request,
    scan_id: str | None = Query(default=None, description="Scan ID to evaluate (defaults to latest)."),
) -> GovernanceSummaryResponse:
    """Evaluate discovered resources and classified workloads for governance risks."""
    store = request.app.state.scan_store
    report = store.get_scan(scan_id) if scan_id else store.get_latest_scan()
    if report is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "SCAN_NOT_FOUND",
                "message": "No discovery scan found to evaluate.",
            },
        )

    registry = request.app.state.evidence_registry
    workloads = registry.list_workloads()
    summary = GovernanceRiskEngine().evaluate(report.resources, workloads)
    request.app.state.latest_governance_summary = summary

    repo = getattr(request.app.state, "repository", None)
    if repo is not None:
        repo.save_scan_report(report)
        repo.save_workloads(workloads)
        repo.save_findings(summary.findings)

    return summary


@router.get("/findings")
def list_governance_findings(
    request: Request,
    severity: str | None = Query(default=None, description="Filter by severity."),
    service: str | None = Query(default=None, description="Filter by AWS service."),
    workload_id: str | None = Query(default=None, description="Filter by workload ID."),
) -> dict[str, Any]:
    """Return governance findings from the latest evaluation."""
    summary: GovernanceSummaryResponse | None = getattr(
        request.app.state, "latest_governance_summary", None
    )
    if summary is None:
        return {"total": 0, "items": []}

    items = summary.findings
    if severity:
        sev = severity.strip().lower()
        items = [f for f in items if f.severity.value == sev]
    if service:
        svc = service.strip().lower()
        items = [f for f in items if f.service.lower() == svc]
    if workload_id:
        items = [f for f in items if f.workload_id == workload_id]

    return {
        "total": len(items),
        "items": [f.model_dump(mode="json") for f in items],
    }


@router.get("/summary", response_model=GovernanceSummaryResponse)
def get_governance_summary(request: Request) -> GovernanceSummaryResponse:
    """Return the latest governance evaluation summary."""
    summary: GovernanceSummaryResponse | None = getattr(
        request.app.state, "latest_governance_summary", None
    )
    if summary is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "GOVERNANCE_NOT_EVALUATED",
                "message": "No governance evaluation has been run yet.",
            },
        )
    return summary
