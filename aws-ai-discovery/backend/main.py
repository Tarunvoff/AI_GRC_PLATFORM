"""FastAPI application entrypoint for the AWS AI Discovery Platform."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from backend.api.routes import router as discovery_router
from backend.discovery.schemas.resource import ErrorResponse
from backend.discovery.store import InMemoryScanStore


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    app = FastAPI(
        title="AWS AI Discovery, Observability & Governance Platform",
        version="0.1.0",
        description="Read-only AWS resource discovery engine for AI infrastructure visibility.",
    )
    app.state.scan_store = InMemoryScanStore()
    app.state.scanner_factory = None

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

    app.include_router(discovery_router)
    return app


app = create_app()
