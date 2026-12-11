"""Threat Framework listing, import, evidence mapping, and L0-L4 coverage APIs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Query, Request

from backend.frameworks import (
    CoverageCalculator,
    FrameworkDefinition,
    FrameworkEntry,
    FrameworkMapper,
    FrameworkRegistry,
)

router = APIRouter(prefix="/api/v1/frameworks", tags=["Threat Frameworks"])

_LIVE_REPORT_PATH = Path("reports/milestone11a_live_validation.json")


def _get_registry(request: Request) -> FrameworkRegistry:
    if not hasattr(request.app.state, "framework_registry"):
        request.app.state.framework_registry = FrameworkRegistry()
    return request.app.state.framework_registry


def _load_live_results() -> list[dict[str, Any]]:
    if _LIVE_REPORT_PATH.exists():
        try:
            return json.loads(_LIVE_REPORT_PATH.read_text(encoding="utf-8")).get("results") or []
        except Exception:
            return []
    return []


@router.get("")
def list_frameworks(request: Request) -> dict[str, Any]:
    reg = _get_registry(request)
    fws = reg.list_frameworks()
    return {
        "total": len(fws),
        "items": [
            {
                **fw.model_dump(),
                "available_versions": reg.list_versions(fw.framework_id),
            }
            for fw in fws
        ],
    }


@router.post("/import")
def import_framework(payload: FrameworkDefinition, request: Request) -> dict[str, Any]:
    """Import or update a versioned framework while preserving historical versions."""
    reg = _get_registry(request)
    entries = [
        FrameworkEntry(
            framework_id=payload.framework_id,
            framework_name=payload.name,
            framework_version=payload.version,
            entry_id=e.entry_id,
            name=e.name,
            category_or_tactic=e.category_or_tactic,
            description=e.description,
            reference_url=e.reference_url,
        )
        for e in payload.entries
    ]
    saved = reg.register_framework(
        FrameworkDefinition(
            framework_id=payload.framework_id,
            name=payload.name,
            version=payload.version,
            source_url=payload.source_url,
            entries=entries,
        )
    )
    return {
        "status": "imported",
        "framework_id": saved.framework_id,
        "version": saved.version,
        "available_versions": reg.list_versions(saved.framework_id),
    }


@router.get("/mappings")
def get_framework_mappings(
    request: Request,
    framework_id: str | None = Query(default=None),
    account_id: str | None = Query(default=None),
) -> dict[str, Any]:
    reg = _get_registry(request)
    latest_scan = request.app.state.scan_store.get_latest_scan()
    acct = account_id or (latest_scan.account_id if latest_scan else "028231499426")
    gov = getattr(request.app.state, "latest_governance_summary", None)
    gov_findings = gov.findings if gov else []
    net_findings = list(request.app.state.network_store.findings.values())
    lab_results = getattr(request.app.state, "lab_results", [])
    live_results = _load_live_results()

    mappings = FrameworkMapper(reg).build_mappings(
        account_id=acct,
        governance_findings=gov_findings,
        network_findings=net_findings,
        lab_results=lab_results,
        live_results=live_results,
    )
    if framework_id:
        mappings = [m for m in mappings if m.framework_id == framework_id]
    return {"total": len(mappings), "items": [m.model_dump() for m in mappings]}


@router.get("/coverage")
def get_framework_coverage(
    request: Request,
    account_id: str | None = Query(default=None),
) -> dict[str, Any]:
    reg = _get_registry(request)
    latest_scan = request.app.state.scan_store.get_latest_scan()
    acct = account_id or (latest_scan.account_id if latest_scan else "028231499426")
    gov = getattr(request.app.state, "latest_governance_summary", None)
    net_cov = request.app.state.network_store.coverage

    mappings = FrameworkMapper(reg).build_mappings(
        account_id=acct,
        governance_findings=gov.findings if gov else [],
        network_findings=list(request.app.state.network_store.findings.values()),
        lab_results=getattr(request.app.state, "lab_results", []),
        live_results=_load_live_results(),
    )
    has_ct = bool(latest_scan and "cloudtrail" in (latest_scan.successful_services or []))
    return CoverageCalculator(reg).compute(
        account_id=acct,
        mappings=mappings,
        has_cloudtrail=has_ct,
        has_vpc_flow_logs=bool(net_cov and net_cov.vpc_flow_logs_available),
        has_network_firewall=bool(net_cov and net_cov.network_firewall_logs_available),
    )
