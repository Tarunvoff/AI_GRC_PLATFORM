"""Unit tests for Phase 5 DriftMonitoringAgent and RemediationAdvisoryAgent."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.agents.drift_agent import DriftMonitoringAgent
from backend.agents.remediation_agent import RemediationAdvisoryAgent
from backend.agents.schemas import DriftType
from backend.discovery.schemas.resource import DiscoveryReport, NormalizedResource
from backend.governance.schemas import (
    GovernanceFinding,
    GovernanceSummaryResponse,
    RiskSeverity,
)
from backend.intelligence.schemas.classification import (
    ClassifiedWorkload,
    WorkloadClassification,
)
from backend.main import create_app


def _make_report(scan_id: str, resources: list[NormalizedResource]) -> DiscoveryReport:
    return DiscoveryReport(
        scan_id=scan_id,
        account_id="123456789012",
        regions=["ap-south-1"],
        started_at="2026-12-11T00:00:00+00:00",
        completed_at="2026-12-11T00:00:01+00:00",
        duration_seconds=1.0,
        total_resources=len(resources),
        resources=resources,
    )


def test_drift_agent_detects_added_removed_and_new_ai_agent() -> None:
    r1 = NormalizedResource(
        resource_id="fn-1",
        resource_name="fn-1",
        service="lambda",
        resource_type="function",
        region="ap-south-1",
        account_id="123456789012",
        status="active",
    )
    r2 = NormalizedResource(
        resource_id="fn-2",
        resource_name="fn-2",
        service="lambda",
        resource_type="function",
        region="ap-south-1",
        account_id="123456789012",
        status="active",
    )

    base = _make_report("scan-1", [r1])
    curr = _make_report("scan-2", [r2])

    base_wl = [
        ClassifiedWorkload(
            workload_id="wl-1",
            workload_name="fn-1",
            primary_service="lambda",
            region="ap-south-1",
            account_id="123456789012",
            classification=WorkloadClassification.NON_AI,
            confidence_score=0.0,
        )
    ]
    curr_wl = [
        ClassifiedWorkload(
            workload_id="wl-1",
            workload_name="fn-1",
            primary_service="lambda",
            region="ap-south-1",
            account_id="123456789012",
            classification=WorkloadClassification.CONFIRMED_AI_AGENT,
            confidence_score=0.90,
        )
    ]

    report = DriftMonitoringAgent().compare(
        baseline_report=base,
        current_report=curr,
        baseline_workloads=base_wl,
        current_workloads=curr_wl,
    )
    types = {e.drift_type for e in report.events}
    assert DriftType.RESOURCE_ADDED in types
    assert DriftType.RESOURCE_REMOVED in types
    assert DriftType.NEW_AI_AGENT in types


def test_remediation_agent_and_phase5_endpoints(tmp_path: Path) -> None:
    finding = GovernanceFinding(
        finding_id="gov-1",
        rule_id="S3_UNENCRYPTED",
        severity=RiskSeverity.HIGH,
        title="S3 unencrypted",
        description="No SSE",
        service="s3",
        region="ap-south-1",
        resource_id="test-bucket",
        recommendation="Enable SSE",
        detected_at="2026-12-11T00:00:00+00:00",
    )
    plans = RemediationAdvisoryAgent().generate_plans([finding])
    assert len(plans) == 1
    assert plans[0].requires_human_approval is True
    assert "put-bucket-encryption" in (plans[0].aws_cli_command or "")

    app = create_app(database_url=f"sqlite:///{tmp_path / 'p5.db'}")
    app.state.scan_store.save(_make_report("scan-1", []))
    app.state.scan_store.save(
        _make_report(
            "scan-2",
            [
                NormalizedResource(
                    resource_id="new-fn",
                    resource_name="new-fn",
                    service="lambda",
                    resource_type="function",
                    region="ap-south-1",
                    account_id="123456789012",
                    status="active",
                )
            ],
        )
    )
    app.state.latest_governance_summary = GovernanceSummaryResponse(
        total_findings=1,
        counts_by_severity={"high": 1},
        counts_by_service={"s3": 1},
        findings=[finding],
    )

    client = TestClient(app)
    drift_resp = client.post("/api/v1/agents/drift/analyze", params={"baseline_scan_id": "scan-1"})
    assert drift_resp.status_code == 200
    assert drift_resp.json()["total_drift_events"] == 1

    rem_resp = client.get("/api/v1/agents/remediation")
    assert rem_resp.status_code == 200
    assert rem_resp.json()["total"] == 1
    assert rem_resp.json()["items"][0]["requires_human_approval"] is True
