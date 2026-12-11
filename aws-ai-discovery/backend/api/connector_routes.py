"""Authenticated AWS Connector registration, token lifecycle, and ingestion APIs."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from backend.discovery.schemas.resource import DiscoveryReport, NormalizedResource
from backend.governance.risk_engine import GovernanceRiskEngine
from backend.intelligence.pipeline import IntelligencePipeline
from backend.observability.schemas import ExecutionEvent, ExecutionEventType

router = APIRouter(prefix="/api/v1/connectors", tags=["Connectors"])

_CFN_PATH = (
    Path(__file__).resolve().parents[2]
    / "packages"
    / "ai-sec-connector"
    / "ai_sec_connector"
    / "onboarding"
    / "cross-account-role.yaml"
)


class ConnectorRegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    tenant_id: str = Field(default="default", min_length=1, max_length=64)
    account_id: str = Field(pattern=r"^\d{12}$")
    regions: list[str] = Field(default_factory=lambda: ["ap-south-1"])
    auth_mode: str = Field(default="aws_profile")  # aws_profile | sts_assume_role
    role_arn: str | None = None
    external_id: str | None = None


class DiscoveryIngestRequest(BaseModel):
    account_id: str | None = None
    region: str = "ap-south-1"
    resources: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    discovered_at: str | None = None


class EventsIngestRequest(BaseModel):
    events: list[dict[str, Any]] = Field(default_factory=list)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _get_store(request: Request) -> dict[str, dict[str, Any]]:
    if not hasattr(request.app.state, "connector_store"):
        request.app.state.connector_store = {}
    return request.app.state.connector_store


def _authenticate_connector(request: Request, authorization: str | None) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail={"error_code": "MISSING_CONNECTOR_TOKEN", "message": "Bearer connector token required."},
        )
    token = authorization.split(" ", 1)[1].strip()
    token_hash = _hash_token(token)
    store = _get_store(request)
    for rec in store.values():
        if rec.get("token_hash") == token_hash:
            if rec.get("revoked"):
                raise HTTPException(
                    status_code=401,
                    detail={"error_code": "CONNECTOR_REVOKED", "message": "Connector token has been revoked."},
                )
            return rec
    raise HTTPException(
        status_code=401,
        detail={"error_code": "INVALID_CONNECTOR_TOKEN", "message": "Invalid connector token."},
    )


def _public_record(rec: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in rec.items() if k != "token_hash"}


@router.get("/cloudformation-template")
def get_cloudformation_template() -> PlainTextResponse:
    """Download the read-only cross-account IAM Role CloudFormation template."""
    if not _CFN_PATH.exists():
        raise HTTPException(status_code=404, detail={"error_code": "TEMPLATE_NOT_FOUND", "message": "CloudFormation template missing."})
    return PlainTextResponse(_CFN_PATH.read_text(encoding="utf-8"), media_type="text/yaml")


@router.post("/register")
def register_connector(payload: ConnectorRegisterRequest, request: Request) -> dict[str, Any]:
    """Register an AWS account connector and issue a scoped bearer token + ExternalId."""
    cid = f"conn-{uuid.uuid4().hex[:10]}"
    ext_id = payload.external_id or f"aisec-ext-{secrets.token_hex(8)}"
    raw_token = f"aisec_tok_{secrets.token_urlsafe(24)}"
    rec = {
        "connector_id": cid,
        "name": payload.name,
        "tenant_id": payload.tenant_id,
        "account_id": payload.account_id,
        "regions": payload.regions,
        "auth_mode": payload.auth_mode,
        "role_arn": payload.role_arn,
        "external_id": ext_id,
        "token_hash": _hash_token(raw_token),
        "revoked": False,
        "status": "connected",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "last_sync_at": None,
        "last_sync_resources": 0,
    }
    _get_store(request)[cid] = rec
    return {**_public_record(rec), "token": raw_token}


@router.get("")
def list_connectors(request: Request, tenant_id: str | None = None) -> dict[str, Any]:
    store = _get_store(request)
    items = [_public_record(r) for r in store.values() if not tenant_id or r.get("tenant_id") == tenant_id]
    return {"total": len(items), "items": items}


@router.get("/{connector_id}/health")
def connector_health(connector_id: str, request: Request) -> dict[str, Any]:
    rec = _get_store(request).get(connector_id)
    if not rec:
        raise HTTPException(status_code=404, detail={"error_code": "CONNECTOR_NOT_FOUND", "message": "Connector not found."})
    return {
        "connector_id": connector_id,
        "account_id": rec["account_id"],
        "tenant_id": rec["tenant_id"],
        "healthy": not rec["revoked"],
        "revoked": rec["revoked"],
        "last_sync_at": rec["last_sync_at"],
        "last_sync_resources": rec["last_sync_resources"],
    }


@router.post("/{connector_id}/revoke")
def revoke_connector(connector_id: str, request: Request) -> dict[str, Any]:
    rec = _get_store(request).get(connector_id)
    if not rec:
        raise HTTPException(status_code=404, detail={"error_code": "CONNECTOR_NOT_FOUND", "message": "Connector not found."})
    rec["revoked"] = True
    rec["status"] = "revoked"
    rec["revoked_at"] = datetime.now(timezone.utc).isoformat()
    return _public_record(rec)


@router.post("/ingest/discovery")
def ingest_connector_discovery(
    payload: DiscoveryIngestRequest,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Authenticated, tenant/account-bound discovery ingestion from ai-sec-connector."""
    conn = _authenticate_connector(request, authorization)
    bound_account = conn["account_id"]
    bound_tenant = conn["tenant_id"]

    if payload.account_id and payload.account_id != bound_account:
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "ACCOUNT_MISMATCH",
                "message": "Ingested account_id does not match authenticated connector account.",
            },
        )

    now = payload.discovered_at or datetime.now(timezone.utc).isoformat()
    normalized: list[NormalizedResource] = []
    for raw in payload.resources:
        normalized.append(
            NormalizedResource(
                resource_id=str(raw.get("resource_id")),
                resource_arn=raw.get("resource_arn"),
                resource_name=str(raw.get("resource_name") or raw.get("resource_id")),
                service=str(raw.get("service") or "unknown"),
                resource_type=str(raw.get("resource_type") or "resource"),
                region=str(raw.get("region") or payload.region),
                account_id=bound_account,
                status=str(raw.get("status") or "active"),
                tags=dict(raw.get("tags") or {}),
                metadata=dict(raw.get("metadata") or {}),
                discovered_at=str(raw.get("discovered_at") or now),
            )
        )

    counts_by_svc: dict[str, int] = {}
    for r in normalized:
        counts_by_svc[r.service] = counts_by_svc.get(r.service, 0) + 1

    report = DiscoveryReport(
        scan_id=f"scan-{conn['connector_id']}-{uuid.uuid4().hex[:8]}",
        account_id=bound_account,
        regions=[payload.region],
        started_at=now,
        completed_at=datetime.now(timezone.utc).isoformat(),
        duration_seconds=0.1,
        total_resources=len(normalized),
        counts_by_service=counts_by_svc,
        counts_by_region={payload.region: len(normalized)},
        successful_services=sorted(counts_by_svc.keys()),
        failed_services=[],
        resources=normalized,
    )
    request.app.state.scan_store.save(report)
    workloads = IntelligencePipeline(session_manager=None, registry=request.app.state.evidence_registry).run_on_report(report)
    gov = GovernanceRiskEngine().evaluate(report.resources, workloads)
    request.app.state.latest_governance_summary = gov

    conn["last_sync_at"] = datetime.now(timezone.utc).isoformat()
    conn["last_sync_resources"] = len(normalized)

    return {
        "status": "ingested",
        "tenant_id": bound_tenant,
        "connector_id": conn["connector_id"],
        "account_id": bound_account,
        "scan_id": report.scan_id,
        "ingested_resources": len(normalized),
        "workloads_evaluated": len(workloads),
    }


@router.post("/ingest/events")
def ingest_connector_events(
    payload: EventsIngestRequest,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Authenticated runtime agent event ingestion from ai-sec-connector."""
    conn = _authenticate_connector(request, authorization)
    events: list[ExecutionEvent] = []
    for raw in payload.events:
        events.append(
            ExecutionEvent(
                event_id=str(raw.get("event_id") or f"ev-{uuid.uuid4().hex[:8]}"),
                execution_id=str(raw.get("execution_id") or f"exec-{uuid.uuid4().hex[:8]}"),
                parent_execution_id=raw.get("parent_execution_id"),
                workload_id=str(raw.get("workload_id") or "external-agent"),
                agent_id=str(raw.get("agent_id") or "external-agent"),
                identity=raw.get("identity") or f"account:{conn['account_id']}",
                event_type=ExecutionEventType(str(raw.get("event_type") or "execution_started")),
                timestamp=str(raw.get("timestamp") or datetime.now(timezone.utc).isoformat()),
                model_provider=raw.get("model_provider"),
                model_id=raw.get("model_id"),
                tool_name=raw.get("tool_name"),
                target_resource=raw.get("target_resource"),
                action=raw.get("action"),
                policy_decision=raw.get("policy_decision"),
                outcome=str(raw.get("outcome") or "observed"),
                trace_id=raw.get("trace_id"),
                source=str(raw.get("source") or f"connector:{conn['connector_id']}"),
            )
        )
    added = request.app.state.observability_store.add_events(events)
    return {
        "status": "ingested",
        "tenant_id": conn["tenant_id"],
        "connector_id": conn["connector_id"],
        "account_id": conn["account_id"],
        "ingested_events": added,
    }
