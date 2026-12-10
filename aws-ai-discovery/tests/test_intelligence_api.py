"""Unit tests for Phase 2 FastAPI workload, agent, and evidence endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend.intelligence.ai_classifier import AIClassifier
from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    TelemetryCoverage,
)
from backend.intelligence.schemas.workload import WorkloadCandidate
from backend.main import create_app


def _build_populated_client() -> TestClient:
    app = create_app()
    registry = app.state.evidence_registry

    wl = WorkloadCandidate(
        workload_id="wl-lambda-agent1",
        workload_name="support-agent",
        primary_resource_id="arn:aws:lambda:ap-south-1:123456789012:function:support-agent",
        primary_service="lambda",
        region="ap-south-1",
        account_id="123456789012",
        associated_resource_ids=["arn:aws:lambda:ap-south-1:123456789012:function:support-agent"],
    )
    registry.add_evidence(
        EvidenceItem(
            evidence_id="ev-1",
            workload_id=wl.workload_id,
            resource_id=wl.primary_resource_id,
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="bedrock_invocation_log",
            strength=EvidenceStrength.STRONG,
            summary="InvokeModel observed.",
            observed_at="2026-12-11T00:00:00+00:00",
        )
    )
    registry.add_evidence(
        EvidenceItem(
            evidence_id="ev-2",
            workload_id=wl.workload_id,
            resource_id=wl.primary_resource_id,
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="agent_tool_execution_log",
            strength=EvidenceStrength.STRONG,
            summary="Tool selection observed.",
            observed_at="2026-12-11T00:01:00+00:00",
        )
    )
    AIClassifier(registry).classify_workload(
        wl,
        TelemetryCoverage(resource_config_inspected=True, application_telemetry_inspected=True),
    )
    return TestClient(app)


def test_phase2_workload_agent_and_evidence_endpoints() -> None:
    client = _build_populated_client()

    wls = client.get("/api/v1/workloads")
    assert wls.status_code == 200
    assert wls.json()["total"] == 1

    wl = client.get("/api/v1/workloads/wl-lambda-agent1")
    assert wl.status_code == 200
    assert wl.json()["classification"] == "confirmed_ai_agent"

    ev = client.get("/api/v1/workloads/wl-lambda-agent1/evidence")
    assert ev.status_code == 200
    assert ev.json()["total"] == 2

    agents = client.get("/api/v1/agents")
    assert agents.status_code == 200
    assert agents.json()["total"] == 1

    summary = client.get("/api/v1/discovery/evidence-summary")
    assert summary.status_code == 200
    assert summary.json()["total_evidence_items"] == 2
    assert summary.json()["workloads_evaluated"] == 1

    missing = client.get("/api/v1/workloads/does-not-exist")
    assert missing.status_code == 404
    assert missing.json()["error_code"] == "WORKLOAD_NOT_FOUND"
