"""FastAPI routes for Phase 8 Network Intelligence, Attribution, and Risk."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from backend.discovery.aws_session import AWSSessionManager
from backend.network.cloudwatch_collector import CloudWatchNetworkCollector
from backend.network.pipeline import NetworkIntelligencePipeline
from backend.network.schemas import AIProviderEntry, NetworkCoverageReport
from backend.network.store import NetworkIntelligenceStore

router = APIRouter(prefix="/api/v1/network", tags=["Network Intelligence"])


def _get_net_store(request: Request) -> NetworkIntelligenceStore:
    return request.app.state.network_store


def _paginate(items: list[Any], limit: int, offset: int) -> dict[str, Any]:
    return {
        "total": len(items),
        "limit": limit,
        "offset": offset,
        "items": [i.model_dump(mode="json") for i in items[offset : offset + limit]],
    }


@router.get("/assets")
def list_network_assets(
    request: Request,
    vpc_id: str | None = Query(default=None),
    workload_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    items = list(_get_net_store(request).assets.values())
    if vpc_id:
        items = [a for a in items if a.vpc_id == vpc_id]
    if workload_id:
        items = [a for a in items if a.workload_id == workload_id]
    return _paginate(items, limit, offset)


@router.get("/connections")
def list_network_connections(
    request: Request,
    source_type: str | None = Query(default=None),
    workload_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    items = list(_get_net_store(request).observations.values())
    if source_type:
        items = [o for o in items if o.source_type == source_type]
    if workload_id:
        items = [o for o in items if o.workload_id == workload_id]
    return _paginate(items, limit, offset)


@router.get("/destinations")
def list_network_destinations(
    request: Request,
    classification: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    items = list(_get_net_store(request).destinations.values())
    if classification:
        items = [d for d in items if d.classification.value == classification]
    return _paginate(items, limit, offset)


@router.get("/ai-providers")
def list_ai_providers(request: Request) -> dict[str, Any]:
    reg = _get_net_store(request).provider_registry
    providers = reg.list_providers()
    return {
        "version": reg.version,
        "last_refreshed": reg.last_refreshed,
        "total": len(providers),
        "items": [p.model_dump(mode="json") for p in providers],
    }


@router.get("/anomalies")
def list_network_anomalies(
    request: Request,
    anomaly_type: str | None = Query(default=None),
    workload_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    items = list(_get_net_store(request).anomalies.values())
    if anomaly_type:
        items = [a for a in items if a.anomaly_type == anomaly_type]
    if workload_id:
        items = [a for a in items if a.workload_id == workload_id]
    return _paginate(items, limit, offset)


@router.get("/findings")
def list_network_findings(
    request: Request,
    severity: str | None = Query(default=None),
    finding_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    items = list(_get_net_store(request).findings.values())
    if severity:
        sev = severity.strip().lower()
        items = [f for f in items if f.severity.lower() == sev]
    if finding_type:
        items = [f for f in items if f.finding_type == finding_type]
    return _paginate(items, limit, offset)


@router.get("/workloads/{workload_id}/activity")
def get_workload_network_activity(workload_id: str, request: Request) -> dict[str, Any]:
    store = _get_net_store(request)
    assets = [a.model_dump(mode="json") for a in store.assets.values() if a.workload_id == workload_id]
    obs = [o.model_dump(mode="json") for o in store.observations.values() if o.workload_id == workload_id]
    anomalies = [a.model_dump(mode="json") for a in store.anomalies.values() if a.workload_id == workload_id]
    findings = [f.model_dump(mode="json") for f in store.findings.values() if f.resource_or_workload_id == workload_id]
    correlations = [c.model_dump(mode="json") for c in store.correlations.values() if c.workload_id == workload_id]
    return {
        "workload_id": workload_id,
        "assets": assets,
        "connections": obs,
        "anomalies": anomalies,
        "findings": findings,
        "correlations": correlations,
    }


@router.get("/agents/{agent_id}/activity")
def get_agent_network_activity(agent_id: str, request: Request) -> dict[str, Any]:
    store = _get_net_store(request)
    correlations = [c.model_dump(mode="json") for c in store.correlations.values() if c.agent_id == agent_id]
    return {
        "agent_id": agent_id,
        "total_correlations": len(correlations),
        "correlations": correlations,
    }


@router.get("/coverage", response_model=NetworkCoverageReport)
def get_network_coverage(request: Request) -> NetworkCoverageReport:
    return _get_net_store(request).coverage


@router.post("/analyze")
def analyze_network(
    request: Request,
    scan_id: str | None = Query(default=None),
    profile_name: str | None = Query(default="ai-discovery-dev"),
) -> dict[str, Any]:
    """Run Phase 8 network asset correlation and analysis on a discovery scan."""
    scan_store = request.app.state.scan_store
    report = scan_store.get_scan(scan_id) if scan_id else scan_store.get_latest_scan()
    if report is None:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "SCAN_NOT_FOUND", "message": "No discovery scan found to analyze."},
        )

    net_store = _get_net_store(request)
    custom_factory = getattr(request.app.state, "network_session_factory", None)
    sm = (
        custom_factory(report)
        if custom_factory is not None
        else AWSSessionManager(
            profile_name=profile_name,
            default_region=report.regions[0] if report.regions else "ap-south-1",
        )
    )
    workloads = request.app.state.evidence_registry.list_workloads()
    exec_events = request.app.state.observability_store.list_events()
    repo = getattr(request.app.state, "repository", None)

    summary = NetworkIntelligencePipeline(
        store=net_store,
        cw_collector=CloudWatchNetworkCollector(repository=repo, account_id=report.account_id),
    ).run(
        session_manager=sm,
        report=report,
        workloads=workloads,
        execution_events=exec_events,
    )

    if repo is not None:
        repo.save_network_snapshot(
            assets=list(net_store.assets.values()),
            observations=list(net_store.observations.values()),
            destinations=list(net_store.destinations.values()),
            providers=net_store.provider_registry.list_providers(),
            baselines=list(net_store.baselines.values()),
            anomalies=list(net_store.anomalies.values()),
            findings=list(net_store.findings.values()),
            correlations=list(net_store.correlations.values()),
        )

    return summary


@router.post("/intelligence/refresh")
def refresh_local_intelligence(
    request: Request,
    custom_providers: list[AIProviderEntry] | None = None,
) -> dict[str, Any]:
    """Refresh local AI provider domain intelligence without mutating AWS."""
    reg = _get_net_store(request).provider_registry
    if custom_providers:
        for entry in custom_providers:
            reg.register_custom_provider(entry)
    refreshed_at = reg.refresh_local()
    return {
        "version": reg.version,
        "last_refreshed": refreshed_at,
        "total_providers": len(reg.list_providers()),
    }
