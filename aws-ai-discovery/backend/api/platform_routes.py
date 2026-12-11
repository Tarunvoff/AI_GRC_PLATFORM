"""Unified Phase 1 -> Phase 2 -> Phase 3 platform pipeline and API route."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import (
    DiscoveryError,
    ExpiredCredentialsError,
    SessionCreationError,
)
from backend.discovery.scanner import DiscoveryScanner
from backend.discovery.schemas.resource import ScanRequest
from backend.governance.risk_engine import GovernanceRiskEngine
from backend.intelligence.pipeline import IntelligencePipeline
from backend.network.cloudwatch_collector import CloudWatchNetworkCollector
from backend.network.pipeline import NetworkIntelligencePipeline
from backend.observability.ingestor import ExecutionIngestor

router = APIRouter(prefix="/api/v1/platform", tags=["Platform"])


@router.post("/run")
def run_full_platform_pipeline(
    payload: ScanRequest,
    request: Request,
    lookback_hours: int = 24,
) -> dict[str, Any]:
    """Execute Discovery (Phase 1) -> Classification (Phase 2) -> Governance (Phase 3)."""
    try:
        custom_scanner_factory = getattr(request.app.state, "scanner_factory", None)
        if custom_scanner_factory is not None:
            scanner = custom_scanner_factory(payload)
            session_manager = scanner.session_manager
        else:
            session_manager = AWSSessionManager(
                profile_name=payload.profile_name,
                default_region=payload.regions[0],
                role_arn=payload.role_arn,
                external_id=payload.external_id,
            )
            scanner = DiscoveryScanner(session_manager=session_manager)

        report = scanner.scan(
            regions=payload.regions,
            services=payload.services,
            save_report=payload.save_report,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error_code": "INVALID_REQUEST", "message": str(exc)},
        ) from exc
    except (SessionCreationError, ExpiredCredentialsError) as exc:
        raise HTTPException(
            status_code=401,
            detail={"error_code": exc.error_code or "AWS_AUTH_ERROR", "message": exc.message},
        ) from exc
    except DiscoveryError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error_code": exc.error_code or "AWS_DISCOVERY_ERROR", "message": exc.message},
        ) from exc

    request.app.state.scan_store.save(report)

    registry = request.app.state.evidence_registry
    intel_session_factory = getattr(request.app.state, "intelligence_session_factory", None)
    intel_sm = (
        intel_session_factory(report)
        if intel_session_factory is not None
        else session_manager
    )
    workloads = IntelligencePipeline(
        session_manager=intel_sm,
        registry=registry,
    ).run_on_report(report, lookback_hours=lookback_hours, save_path=None)

    gov_summary = GovernanceRiskEngine().evaluate(report.resources, workloads)
    request.app.state.latest_governance_summary = gov_summary

    obs_events = ExecutionIngestor().from_classified_workloads(workloads)
    obs_store = getattr(request.app.state, "observability_store", None)
    if obs_store is not None and obs_events:
        obs_store.add_events(obs_events)

    repo = getattr(request.app.state, "repository", None)
    net_store = getattr(request.app.state, "network_store", None)
    net_summary = None
    if net_store is not None:
        net_summary = NetworkIntelligencePipeline(
            store=net_store,
            cw_collector=CloudWatchNetworkCollector(repository=repo, account_id=report.account_id),
        ).run(
            session_manager=intel_sm,
            report=report,
            workloads=workloads,
            execution_events=obs_events,
        )

    if repo is not None:
        repo.save_scan_report(report)
        repo.save_workloads(workloads)
        repo.save_findings(gov_summary.findings)
        if obs_events:
            repo.save_execution_events(obs_events)
        if net_store is not None:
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

    conn_store = getattr(request.app.state, "connector_store", None)
    if isinstance(conn_store, dict):
        for rec in conn_store.values():
            if not rec.get("revoked") and rec.get("account_id") == report.account_id:
                rec["last_sync_at"] = datetime.now(timezone.utc).isoformat()
                rec["last_sync_resources"] = report.total_resources

    return {
        "scan_id": report.scan_id,
        "account_id": report.account_id,
        "regions": report.regions,
        "total_resources": report.total_resources,
        "counts_by_service": report.counts_by_service,
        "workloads_evaluated": len(workloads),
        "agents_detected": len(registry.list_agents()),
        "execution_events_ingested": len(obs_events),
        "governance_findings": gov_summary.total_findings,
        "governance_by_severity": gov_summary.counts_by_severity,
        "network_summary": net_summary,
    }
