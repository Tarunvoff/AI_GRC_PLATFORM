"""FastAPI routes for AI workload classification, agent detection, and evidence."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from backend.discovery.aws_session import AWSSessionManager
from backend.intelligence.evidence_registry import EvidenceRegistry
from backend.intelligence.pipeline import IntelligencePipeline
from backend.intelligence.schemas.classification import ClassifiedWorkload
from backend.intelligence.schemas.evidence import EvidenceSummaryResponse

router = APIRouter(prefix="/api/v1", tags=["Intelligence"])


def _get_registry(request: Request) -> EvidenceRegistry:
    return request.app.state.evidence_registry


@router.post("/workloads/analyze")
def analyze_latest_scan(
    request: Request,
    scan_id: str | None = Query(default=None, description="Scan ID to analyze (defaults to latest)."),
    profile_name: str | None = Query(default="ai-discovery-dev", description="AWS profile for live evidence."),
    lookback_hours: int = Query(default=24, ge=1, le=168),
) -> dict[str, Any]:
    """Run Phase 2 AI workload classification on a completed Phase 1 discovery scan."""
    store = request.app.state.scan_store
    report = store.get_scan(scan_id) if scan_id else store.get_latest_scan()
    if report is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "SCAN_NOT_FOUND",
                "message": "No discovery scan found to analyze.",
            },
        )

    registry = _get_registry(request)
    custom_factory = getattr(request.app.state, "intelligence_session_factory", None)
    session_manager = (
        custom_factory(report)
        if custom_factory is not None
        else AWSSessionManager(
            profile_name=profile_name,
            default_region=report.regions[0] if report.regions else "ap-south-1",
        )
    )
    pipeline = IntelligencePipeline(session_manager=session_manager, registry=registry)
    workloads = pipeline.run_on_report(
        report, lookback_hours=lookback_hours, save_path=None
    )
    return {
        "scan_id": report.scan_id,
        "workloads_evaluated": len(workloads),
        "items": [w.model_dump(mode="json") for w in workloads],
    }


@router.get("/workloads")
def list_workloads(
    request: Request,
    classification: str | None = Query(default=None, description="Filter by classification label."),
    service: str | None = Query(default=None, description="Filter by primary AWS service."),
    region: str | None = Query(default=None, description="Filter by AWS region."),
) -> dict[str, Any]:
    """Return classified AI and non-AI workloads with optional filters."""
    registry = _get_registry(request)
    items = registry.list_workloads(
        classification=classification,
        service=service,
        region=region,
    )
    return {
        "total": len(items),
        "items": [w.model_dump(mode="json") for w in items],
    }


@router.get("/workloads/{workload_id}", response_model=ClassifiedWorkload)
def get_workload(workload_id: str, request: Request) -> ClassifiedWorkload:
    """Return detailed classification, confidence, and rationale for a workload."""
    registry = _get_registry(request)
    workload = registry.get_workload(workload_id)
    if workload is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "WORKLOAD_NOT_FOUND",
                "message": f"Workload '{workload_id}' was not found.",
            },
        )
    return workload


@router.get("/workloads/{workload_id}/evidence")
def get_workload_evidence(workload_id: str, request: Request) -> dict[str, Any]:
    """Return all raw evidence items collected for a specific workload."""
    registry = _get_registry(request)
    workload = registry.get_workload(workload_id)
    if workload is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "WORKLOAD_NOT_FOUND",
                "message": f"Workload '{workload_id}' was not found.",
            },
        )
    evidence = registry.get_evidence_for_workload(workload_id)
    return {
        "workload_id": workload_id,
        "total": len(evidence),
        "items": [e.model_dump(mode="json") for e in evidence],
    }


@router.get("/agents")
def list_agents(request: Request) -> dict[str, Any]:
    """Return all workloads classified as confirmed or suspected AI agents."""
    registry = _get_registry(request)
    agents = registry.list_agents()
    return {
        "total": len(agents),
        "items": [a.model_dump(mode="json") for a in agents],
    }


@router.get("/discovery/evidence-summary", response_model=EvidenceSummaryResponse)
def get_evidence_summary(request: Request) -> EvidenceSummaryResponse:
    """Return aggregated evidence counts and missing-telemetry gaps."""
    registry = _get_registry(request)
    return registry.get_evidence_summary()
