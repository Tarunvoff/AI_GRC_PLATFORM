"""FastAPI application entrypoint for the AWS AI Discovery Platform."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.api.agent_routes import router as agent_router
from backend.api.connector_routes import router as connector_router
from backend.api.control_room_routes import router as control_room_router
from backend.api.dashboard_routes import router as dashboard_router
from backend.api.framework_routes import router as framework_router
from backend.api.governance_routes import router as governance_router
from backend.api.intelligence_routes import router as intelligence_router
from backend.api.lab_routes import router as lab_router
from backend.api.network_routes import router as network_router
from backend.api.observability_routes import router as observability_router
from backend.api.platform_routes import router as platform_router
from backend.api.routes import router as discovery_router
from backend.discovery.schemas.resource import ErrorResponse
from backend.discovery.store import InMemoryScanStore
from backend.intelligence.evidence_registry import EvidenceRegistry
from backend.network.store import NetworkIntelligenceStore
from backend.observability.store import ExecutionObservabilityStore
from backend.storage.database import build_engine, build_session_factory, init_db
from backend.storage.repository import DiscoveryRepository


def create_app(*, database_url: str | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    app = FastAPI(
        title="AWS AI Discovery, Observability & Governance Platform",
        version="0.4.0",
        description="Read-only AWS resource discovery, AI workload classification, and governance engine.",
    )
    engine = build_engine(database_url)
    init_db(engine)

    app.state.scan_store = InMemoryScanStore()
    app.state.evidence_registry = EvidenceRegistry()
    app.state.observability_store = ExecutionObservabilityStore()
    app.state.network_store = NetworkIntelligenceStore()
    app.state.lab_results = []
    app.state.latest_governance_summary = None
    app.state.connector_store = {
        "conn-local-default": {
            "connector_id": "conn-local-default",
            "name": f"local-{os.getenv('AWS_PROFILE', 'ai-discovery-dev')}",
            "tenant_id": "default",
            "account_id": "028231499426",
            "regions": [os.getenv("AWS_REGION", "ap-south-1")],
            "auth_mode": "aws_profile",
            "role_arn": None,
            "external_id": "aisec-local-dev-028231499426",
            "token_hash": "",
            "revoked": False,
            "status": "connected",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "last_sync_at": None,
            "last_sync_resources": 0,
        }
    }
    app.state.repository = DiscoveryRepository(build_session_factory(engine))
    app.state.scanner_factory = None
    app.state.intelligence_session_factory = None

    @app.exception_handler(HTTPException)
    async def http_exception_handler(
        _request: Request, exc: HTTPException
    ) -> JSONResponse:
        if isinstance(exc.detail, dict):
            payload = ErrorResponse(
                error_code=str(exc.detail.get("error_code", "HTTP_ERROR")),
                message=str(exc.detail.get("message", "Request failed.")),
                details={
                    k: v
                    for k, v in exc.detail.items()
                    if k not in {"error_code", "message"}
                },
            )
        else:
            payload = ErrorResponse(
                error_code="HTTP_ERROR",
                message=str(exc.detail),
            )
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump())

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        payload = ErrorResponse(
            error_code="VALIDATION_ERROR",
            message="Request parameter validation failed.",
            details={"errors": exc.errors()},
        )
        return JSONResponse(status_code=422, content=payload.model_dump())

    @app.get("/health", tags=["Health"])
    def health_check() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(dashboard_router)
    app.include_router(discovery_router)
    app.include_router(intelligence_router)
    app.include_router(governance_router)
    app.include_router(platform_router)
    app.include_router(agent_router)
    app.include_router(observability_router)
    app.include_router(network_router)
    app.include_router(lab_router)
    app.include_router(control_room_router)
    app.include_router(connector_router)
    app.include_router(framework_router)

    static_dir = Path(__file__).resolve().parent / "static"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
    return app


app = create_app()
