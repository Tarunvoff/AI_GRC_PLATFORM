"""Unit tests for Phase 2 intelligence schemas and EvidenceRegistry."""

from __future__ import annotations

from backend.intelligence.evidence_registry import EvidenceRegistry
from backend.intelligence.schemas.classification import (
    ClassifiedWorkload,
    WorkloadClassification,
)
from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    MissingEvidenceRecord,
)


def test_evidence_registry_stores_idempotently_and_separates_workloads() -> None:
    registry = EvidenceRegistry()
    item = EvidenceItem(
        evidence_id="ev-1",
        workload_id="wl-lambda-1",
        resource_id="arn:aws:lambda:ap-south-1:123456789012:function:rag-api",
        source=EvidenceSource.APPLICATION_TELEMETRY,
        signal_type="bedrock_invoke_model",
        strength=EvidenceStrength.STRONG,
        summary="Observed bedrock:InvokeModel call in CloudWatch logs.",
        observed_at="2026-12-11T00:00:00+00:00",
    )
    registry.add_evidence(item)
    registry.add_evidence(item)  # duplicate ID should be idempotent

    registry.add_missing_evidence(
        MissingEvidenceRecord(
            source=EvidenceSource.AWS_AUDIT,
            collector="audit_collector",
            reason="AccessDenied on cloudtrail:LookupEvents",
            operation="cloudtrail:LookupEvents",
        )
    )

    workload = ClassifiedWorkload(
        workload_id="wl-lambda-1",
        workload_name="rag-api",
        primary_service="lambda",
        region="ap-south-1",
        account_id="123456789012",
        associated_aws_resources=[item.resource_id],
        classification=WorkloadClassification.CONFIRMED_AI_APPLICATION,
        confidence_score=0.88,
        supporting_evidence=[item],
        evidence_sources=[EvidenceSource.APPLICATION_TELEMETRY],
        classification_rationale=["Observed Bedrock InvokeModel telemetry."],
    )
    registry.save_workload(workload)

    assert len(registry.get_evidence_for_workload("wl-lambda-1")) == 1
    assert registry.get_workload("wl-lambda-1") is not None
    assert registry.list_agents() == []

    summary = registry.get_evidence_summary()
    assert summary.total_evidence_items == 1
    assert summary.counts_by_source == {"application_telemetry": 1}
    assert summary.missing_evidence_count == 1
    assert summary.workloads_evaluated == 1
