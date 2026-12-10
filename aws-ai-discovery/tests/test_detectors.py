"""Unit tests for Stage 3 WorkloadDetector and AgentDetector."""

from __future__ import annotations

from backend.discovery.schemas.resource import NormalizedResource
from backend.intelligence.agent_detector import AgentDetector
from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
)
from backend.intelligence.schemas.workload import AgentBehaviourType
from backend.intelligence.workload_detector import WorkloadDetector


def test_workload_detector_ignores_catalog_models_and_links_log_groups() -> None:
    resources = [
        NormalizedResource(
            resource_id="anthropic.claude-3",
            resource_name="Claude 3",
            service="bedrock",
            resource_type="foundation_model",
            region="ap-south-1",
            account_id="123456789012",
            status="active",
        ),
        NormalizedResource(
            resource_id="arn:aws:lambda:ap-south-1:123456789012:function:rag-fn",
            resource_name="rag-fn",
            service="lambda",
            resource_type="function",
            region="ap-south-1",
            account_id="123456789012",
            status="active",
            metadata={"execution_role_arn": "arn:aws:iam::123456789012:role/rag-role"},
        ),
        NormalizedResource(
            resource_id="arn:aws:logs:ap-south-1:123456789012:log-group:/aws/lambda/rag-fn:*",
            resource_name="/aws/lambda/rag-fn",
            service="cloudwatch",
            resource_type="log_group",
            region="ap-south-1",
            account_id="123456789012",
            status="active",
            metadata={"associated_resource": {"service": "lambda", "resource_name": "rag-fn"}},
        ),
    ]

    workloads, _ = WorkloadDetector().detect_workloads(resources)
    assert len(workloads) == 1
    assert workloads[0].workload_name == "rag-fn"
    assert workloads[0].log_group_names == ["/aws/lambda/rag-fn"]
    assert workloads[0].execution_role_arn == "arn:aws:iam::123456789012:role/rag-role"


def test_agent_detector_distinguishes_llm_call_from_agentic_behaviours() -> None:
    detector = AgentDetector()

    llm_only = [
        EvidenceItem(
            evidence_id="ev-1",
            workload_id="wl-1",
            resource_id="res-1",
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="bedrock_invocation_log",
            strength=EvidenceStrength.STRONG,
            summary="InvokeModel called",
            observed_at="2026-12-11T00:00:00+00:00",
        )
    ]
    llm_behaviours = detector.detect_behaviours(llm_only)
    assert [b.behaviour for b in llm_behaviours] == [AgentBehaviourType.MODEL_INVOCATION]
    assert detector.has_agentic_evidence(llm_behaviours) is False

    agent_evidence = llm_only + [
        EvidenceItem(
            evidence_id="ev-2",
            workload_id="wl-1",
            resource_id="res-1",
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="mcp_tool_event",
            strength=EvidenceStrength.STRONG,
            summary="MCP tools/call executed",
            observed_at="2026-12-11T00:01:00+00:00",
            details={"matched_indicator": "tools/call"},
        )
    ]
    agent_behaviours = detector.detect_behaviours(agent_evidence)
    assert detector.has_agentic_evidence(agent_behaviours) is True
    assert AgentBehaviourType.TOOL_INVOCATION in {b.behaviour for b in agent_behaviours}
