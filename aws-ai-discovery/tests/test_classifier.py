"""Unit tests for Stage 4 ConfidenceEngine and AIClassifier."""

from __future__ import annotations

from backend.intelligence.ai_classifier import AIClassifier
from backend.intelligence.evidence_registry import EvidenceRegistry
from backend.intelligence.schemas.classification import WorkloadClassification
from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    TelemetryCoverage,
)
from backend.intelligence.schemas.workload import WorkloadCandidate


def _make_workload(wl_id: str = "wl-1") -> WorkloadCandidate:
    return WorkloadCandidate(
        workload_id=wl_id,
        workload_name="ai-discovery-demo",
        primary_resource_id="arn:aws:lambda:ap-south-1:123456789012:function:ai-discovery-demo",
        primary_service="lambda",
        region="ap-south-1",
        account_id="123456789012",
        associated_resource_ids=["arn:aws:lambda:ap-south-1:123456789012:function:ai-discovery-demo"],
    )


def test_env_var_names_alone_cannot_confirm_ai_or_give_high_confidence() -> None:
    registry = EvidenceRegistry()
    wl = _make_workload()
    registry.add_evidence(
        EvidenceItem(
            evidence_id="ev-weak",
            workload_id=wl.workload_id,
            resource_id=wl.primary_resource_id,
            source=EvidenceSource.RESOURCE_CONFIG,
            signal_type="ai_env_var_names",
            strength=EvidenceStrength.WEAK,
            summary="Env var OPENAI_API_KEY present.",
            observed_at="2026-12-11T00:00:00+00:00",
        )
    )
    classifier = AIClassifier(registry)
    result = classifier.classify_workload(wl, TelemetryCoverage(resource_config_inspected=True))

    assert result.classification == WorkloadClassification.SUSPECTED_AI_APPLICATION
    assert result.confidence_score <= 0.35


def test_llm_invocation_alone_is_application_not_agent() -> None:
    registry = EvidenceRegistry()
    wl = _make_workload()
    registry.add_evidence(
        EvidenceItem(
            evidence_id="ev-bedrock",
            workload_id=wl.workload_id,
            resource_id=wl.primary_resource_id,
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="bedrock_invocation_log",
            strength=EvidenceStrength.STRONG,
            summary="Observed InvokeModel.",
            observed_at="2026-12-11T00:00:00+00:00",
        )
    )
    registry.add_evidence(
        EvidenceItem(
            evidence_id="ev-ct",
            workload_id=wl.workload_id,
            resource_id=wl.primary_resource_id,
            source=EvidenceSource.AWS_AUDIT,
            signal_type="cloudtrail_bedrock_invoke",
            strength=EvidenceStrength.STRONG,
            summary="CloudTrail InvokeModel.",
            observed_at="2026-12-11T00:01:00+00:00",
        )
    )
    classifier = AIClassifier(registry)
    result = classifier.classify_workload(
        wl,
        TelemetryCoverage(
            resource_config_inspected=True,
            application_telemetry_inspected=True,
            aws_audit_inspected=True,
        ),
    )

    assert result.classification == WorkloadClassification.CONFIRMED_AI_APPLICATION
    assert result.confidence_score >= 0.70


def test_agent_requires_tool_or_orchestration_behaviour() -> None:
    registry = EvidenceRegistry()
    wl = _make_workload()
    registry.add_evidence(
        EvidenceItem(
            evidence_id="ev-bedrock",
            workload_id=wl.workload_id,
            resource_id=wl.primary_resource_id,
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="bedrock_invocation_log",
            strength=EvidenceStrength.STRONG,
            summary="Observed Converse.",
            observed_at="2026-12-11T00:00:00+00:00",
        )
    )
    registry.add_evidence(
        EvidenceItem(
            evidence_id="ev-tool",
            workload_id=wl.workload_id,
            resource_id=wl.primary_resource_id,
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="mcp_tool_event",
            strength=EvidenceStrength.STRONG,
            summary="Observed MCP tools/call.",
            observed_at="2026-12-11T00:01:00+00:00",
            details={"matched_indicator": "tools/call"},
        )
    )
    classifier = AIClassifier(registry)
    result = classifier.classify_workload(
        wl, TelemetryCoverage(resource_config_inspected=True, application_telemetry_inspected=True)
    )

    assert result.classification == WorkloadClassification.CONFIRMED_AI_AGENT
    assert result.confidence_score >= 0.70


def test_missing_telemetry_never_classifies_as_non_ai() -> None:
    registry = EvidenceRegistry()
    wl = _make_workload()
    classifier = AIClassifier(registry)

    # Incomplete coverage -> UNKNOWN (never NON_AI)
    unknown_res = classifier.classify_workload(
        wl, TelemetryCoverage(resource_config_inspected=True, application_telemetry_inspected=False)
    )
    assert unknown_res.classification == WorkloadClassification.UNKNOWN

    # Complete coverage with no AI signals -> NON_AI
    non_ai_res = classifier.classify_workload(
        wl,
        TelemetryCoverage(
            resource_config_inspected=True,
            application_telemetry_inspected=True,
            aws_audit_inspected=True,
        ),
    )
    assert non_ai_res.classification == WorkloadClassification.NON_AI
