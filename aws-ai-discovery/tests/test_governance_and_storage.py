"""Unit tests for Phase 3 GovernanceRiskEngine, SQLAlchemy Repository, and API."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.discovery.schemas.resource import DiscoveryReport, NormalizedResource
from backend.governance.risk_engine import GovernanceRiskEngine
from backend.governance.schemas import RiskSeverity
from backend.intelligence.schemas.classification import (
    ClassifiedWorkload,
    WorkloadClassification,
)
from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
)
from backend.intelligence.schemas.workload import AgentBehaviourType, ObservedBehaviour
from backend.main import create_app
from backend.storage.database import build_engine, build_session_factory, init_db
from backend.storage.repository import DiscoveryRepository


def _sample_report_and_workloads() -> tuple[DiscoveryReport, list[ClassifiedWorkload]]:
    resources = [
        NormalizedResource(
            resource_id="my-unencrypted-bucket",
            resource_arn="arn:aws:s3:::my-unencrypted-bucket",
            resource_name="my-unencrypted-bucket",
            service="s3",
            resource_type="bucket",
            region="ap-south-1",
            account_id="123456789012",
            status="active",
            metadata={"encryption": {"enabled": False}},
        ),
        NormalizedResource(
            resource_id="arn:aws:logs:ap-south-1:123456789012:log-group:/aws/lambda/agent",
            resource_name="/aws/lambda/agent",
            service="cloudwatch",
            resource_type="log_group",
            region="ap-south-1",
            account_id="123456789012",
            status="active",
            metadata={"retention_in_days": None},
        ),
    ]
    report = DiscoveryReport(
        scan_id="scan-gov-1",
        account_id="123456789012",
        regions=["ap-south-1"],
        started_at="2026-12-11T00:00:00+00:00",
        completed_at="2026-12-11T00:00:01+00:00",
        duration_seconds=1.0,
        total_resources=len(resources),
        resources=resources,
    )
    workloads = [
        ClassifiedWorkload(
            workload_id="wl-agent-1",
            workload_name="ops-agent",
            primary_service="lambda",
            region="ap-south-1",
            account_id="123456789012",
            associated_aws_resources=["arn:aws:lambda:ap-south-1:123456789012:function:ops-agent"],
            classification=WorkloadClassification.CONFIRMED_AI_AGENT,
            confidence_score=0.90,
            supporting_evidence=[
                EvidenceItem(
                    evidence_id="ev-iam",
                    workload_id="wl-agent-1",
                    resource_id="arn:aws:lambda:ap-south-1:123456789012:function:ops-agent",
                    source=EvidenceSource.RESOURCE_CONFIG,
                    signal_type="iam_ai_policy",
                    strength=EvidenceStrength.MODERATE,
                    summary="Broad policy",
                    observed_at="2026-12-11T00:00:00+00:00",
                    details={"policies": ["AmazonBedrockFullAccess"]},
                )
            ],
            observed_behaviours=[
                ObservedBehaviour(
                    behaviour=AgentBehaviourType.EXTERNAL_SYSTEM_MODIFICATION,
                    evidence_ids=["ev-1"],
                    description="External write tool call.",
                    observed_at="2026-12-11T00:00:00+00:00",
                )
            ],
        )
    ]
    return report, workloads


def test_governance_engine_and_sqlalchemy_persistence(tmp_path: Path) -> None:
    report, workloads = _sample_report_and_workloads()
    summary = GovernanceRiskEngine().evaluate(report.resources, workloads)

    rule_ids = {f.rule_id for f in summary.findings}
    assert "S3_UNENCRYPTED" in rule_ids
    assert "CW_NO_RETENTION" in rule_ids
    assert "AI_AGENT_EXTERNAL_MUTATION" in rule_ids
    assert "AI_IAM_FULL_ACCESS" in rule_ids

    db_path = tmp_path / "test_discovery.db"
    engine = build_engine(f"sqlite:///{db_path}")
    init_db(engine)
    repo = DiscoveryRepository(build_session_factory(engine))

    repo.save_scan_report(report)
    repo.save_workloads(workloads)
    repo.save_findings(summary.findings)

    assert len(repo.list_scans()) == 1
    assert len(repo.list_workloads()) == 1
    assert len(repo.list_findings(severity=RiskSeverity.HIGH.value)) == 3


def test_governance_api_endpoints(tmp_path: Path) -> None:
    report, workloads = _sample_report_and_workloads()
    app = create_app()
    db_path = tmp_path / "api_test.db"
    engine = build_engine(f"sqlite:///{db_path}")
    init_db(engine)
    app.state.repository = DiscoveryRepository(build_session_factory(engine))
    app.state.scan_store.save(report)
    app.state.evidence_registry.save_workload(workloads[0])

    client = TestClient(app)
    eval_resp = client.post("/api/v1/governance/evaluate")
    assert eval_resp.status_code == 200
    assert eval_resp.json()["total_findings"] == 4

    findings_resp = client.get("/api/v1/governance/findings", params={"severity": "high"})
    assert findings_resp.status_code == 200
    assert findings_resp.json()["total"] == 3

    summary_resp = client.get("/api/v1/governance/summary")
    assert summary_resp.status_code == 200
    assert summary_resp.json()["total_findings"] == 4
