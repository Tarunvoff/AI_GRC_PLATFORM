"""FastAPI routes for triggering and querying AWS resource discovery scans."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import (
    DiscoveryError,
    ExpiredCredentialsError,
    SessionCreationError,
)
from backend.discovery.scanner import DiscoveryScanner
from backend.discovery.schemas.resource import (
    DiscoveryReport,
    NormalizedResource,
    ScanRequest,
    ScanSummaryResponse,
)
from backend.discovery.store import InMemoryScanStore

router = APIRouter(prefix="/api/v1/discovery", tags=["Discovery"])


def _get_store(request: Request) -> InMemoryScanStore:
    return request.app.state.scan_store


def _build_scanner(request: Request, payload: ScanRequest) -> DiscoveryScanner:
    custom_factory = getattr(request.app.state, "scanner_factory", None)
    if custom_factory is not None:
        return custom_factory(payload)

    session_manager = AWSSessionManager(
        profile_name=payload.profile_name,
        default_region=payload.regions[0],
        role_arn=payload.role_arn,
        external_id=payload.external_id,
    )
    return DiscoveryScanner(session_manager=session_manager)


@router.post("/scan", response_model=DiscoveryReport)
def trigger_discovery_scan(payload: ScanRequest, request: Request) -> DiscoveryReport:
    """Trigger a read-only AWS resource discovery scan across requested regions/services."""
    try:
        scanner = _build_scanner(request, payload)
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
            detail={
                "error_code": exc.error_code or "AWS_AUTH_ERROR",
                "message": exc.message,
            },
        ) from exc
    except DiscoveryError as exc:
        raise HTTPException(
            status_code=502,
            detail={
                "error_code": exc.error_code or "AWS_DISCOVERY_ERROR",
                "message": exc.message,
            },
        ) from exc

    store = _get_store(request)
    store.save(report)
    return report


@router.get("/resources")
def list_discovered_resources(
    request: Request,
    scan_id: str | None = Query(default=None, description="Specific scan ID (defaults to latest)."),
    service: str | None = Query(default=None, description="Filter by AWS service name."),
    region: str | None = Query(default=None, description="Filter by AWS region."),
    resource_type: str | None = Query(default=None, description="Filter by resource type."),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Return normalized discovered resources with optional filters and pagination."""
    store = _get_store(request)
    if scan_id and store.get_scan(scan_id) is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "SCAN_NOT_FOUND",
                "message": f"Discovery scan '{scan_id}' was not found.",
            },
        )

    items, total = store.get_resources(
        scan_id=scan_id,
        service=service,
        region=region,
        resource_type=resource_type,
        limit=limit,
        offset=offset,
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [item.model_dump(mode="json") for item in items],
    }


@router.get("/summary", response_model=ScanSummaryResponse)
def get_discovery_summary(
    request: Request,
    scan_id: str | None = Query(default=None, description="Specific scan ID (defaults to latest)."),
) -> ScanSummaryResponse:
    """Return aggregated discovery summary counts for a scan (defaults to latest)."""
    store = _get_store(request)
    summary = store.get_summary(scan_id=scan_id)
    if summary is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "SCAN_NOT_FOUND",
                "message": "No discovery scan found."
                if not scan_id
                else f"Discovery scan '{scan_id}' was not found.",
            },
        )
    return summary


@router.get("/scans/{scan_id}", response_model=DiscoveryReport)
def get_discovery_scan(scan_id: str, request: Request) -> DiscoveryReport:
    """Return the full DiscoveryReport for a specific scan ID."""
    store = _get_store(request)
    report = store.get_scan(scan_id)
    if report is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "SCAN_NOT_FOUND",
                "message": f"Discovery scan '{scan_id}' was not found.",
            },
        )
    return report
