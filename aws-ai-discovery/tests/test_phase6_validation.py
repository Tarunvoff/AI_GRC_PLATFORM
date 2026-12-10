"""Phase 6: Classification accuracy (scenarios A-G), agent behaviour, and full E2E integration tests."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from backend.discovery.scanner import DiscoveryScanner
from backend.discovery.schemas.resource import NormalizedResource
from backend.intelligence.agent_detector import AgentDetector
from backend.intelligence.pipeline import IntelligencePipeline
from backend.intelligence.schemas.classification import WorkloadClassification
from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
)
from backend.intelligence.schemas.workload import AgentBehaviourType
from backend.main import create_app
from tests.conftest import FakePaginator, FakeSessionManager, make_client_error


def _build_lambda_resource(
    name: str,
    *,
    env_vars: list[str] | None = None,
    role_arn: str = "arn:aws:iam::123456789012:role/app-role",
) -> NormalizedResource:
    return NormalizedResource(
        resource_id=f"arn:aws:lambda:ap-south-1:123456789012:function:{name}",
        resource_arn=f"arn:aws:lambda:ap-south-1:123456789012:function:{name}",
        resource_name=name,
        service="lambda",
        resource_type="function",
        region="ap-south-1",
        account_id="123456789012",
        status="active",
        metadata={
            "runtime": "python3.12",
            "environment_variable_names": env_vars or [],
            "execution_role_arn": role_arn,
        },
    )


def _build_log_group(fn_name: str) -> NormalizedResource:
    return NormalizedResource(
        resource_id=f"arn:aws:logs:ap-south-1:123456789012:log-group:/aws/lambda/{fn_name}:*",
        resource_arn=f"arn:aws:logs:ap-south-1:123456789012:log-group:/aws/lambda/{fn_name}:*",
        resource_name=f"/aws/lambda/{fn_name}",
        service="cloudwatch",
        resource_type="log_group",
        region="ap-south-1",
        account_id="123456789012",
        status="active",
        metadata={"associated_resource": {"service": "lambda", "resource_name": fn_name}},
    )


def test_classification_accuracy_scenarios_a_through_g(tmp_path: Path) -> None:
    """Validate scenarios A-G end-to-end through IntelligencePipeline."""
    from backend.discovery.schemas.resource import DiscoveryReport

    # A: Confirmed AI application (Lambda invokes Bedrock Converse)
    # B: Confirmed AI agent (LLM + tool selection + tool execution + multi-step)
    # C: Suspected AI application (IAM Bedrock policy, no runtime logs)
    # D: Unknown workload (Lambda with logs:FilterLogEvents AccessDenied)
    # E: Non-AI workload (ordinary HTTP handler logs, no AI)
    # F: False-positive (OPENAI_API_KEY env var only, ordinary logs, never calls AI)
    # G: Network-only (VPC Flow Logs / Route53 DNS config only, no app-level invocation)
    names = ["fn-a", "fn-b", "fn-c", "fn-d", "fn-e", "fn-f", "fn-g"]
    resources: list[NormalizedResource] = [
        _build_lambda_resource("fn-a"),
        _build_lambda_resource("fn-b"),
        _build_lambda_resource("fn-c", role_arn="arn:aws:iam::123456789012:role/bedrock-role"),
        _build_lambda_resource("fn-d"),
        _build_lambda_resource("fn-e"),
        _build_lambda_resource("fn-f", env_vars=["OPENAI_API_KEY"]),
        _build_lambda_resource("fn-g"),
    ]
    resources[-1].metadata["vpc_id"] = "vpc-1"
    for n in names:
        resources.append(_build_log_group(n))

    report = DiscoveryReport(
        scan_id="scan-synthetic-ag",
        account_id="123456789012",
        regions=["ap-south-1"],
        started_at="2026-12-11T00:00:00+00:00",
        completed_at="2026-12-11T00:00:01+00:00",
        duration_seconds=1.0,
        total_resources=len(resources),
        resources=resources,
    )

    def filter_logs_side_effect(**kwargs: object) -> dict[str, object]:
        lg = kwargs.get("logGroupName")
        if lg == "/aws/lambda/fn-a":
            return {
                "events": [
                    {"timestamp": 1765400000000, "message": "bedrock-runtime Converse model=nova-lite"},
                    {"timestamp": 1765400002000, "message": "bedrock-runtime Converse completed"},
                ]
            }
        if lg == "/aws/lambda/fn-b":
            return {
                "events": [
                    {"timestamp": 1765400000000, "message": "LangGraph StateGraph invoking bedrock-runtime Converse"},
                    {"timestamp": 1765400001000, "message": "select_tool: search_kb"},
                    {"timestamp": 1765400002000, "message": "MCP tools/call search_kb succeeded"},
                ]
            }
        if lg == "/aws/lambda/fn-c":
            return {"events": []}
        if lg == "/aws/lambda/fn-d":
            raise make_client_error("AccessDeniedException", "Not authorized to read logs")
        if lg == "/aws/lambda/fn-e":
            return {"events": [{"timestamp": 1765400000000, "message": "GET /health 200 OK"}]}
        if lg == "/aws/lambda/fn-f":
            return {"events": [{"timestamp": 1765400000000, "message": "Processed invoice #1042"}]}
        if lg == "/aws/lambda/fn-g":
            return {"events": []}
        return {"events": []}

    logs_client = MagicMock()
    logs_client.filter_log_events.side_effect = filter_logs_side_effect

    iam_client = MagicMock()
    iam_client.list_attached_role_policies.side_effect = lambda **kw: (
        {"AttachedPolicies": [{"PolicyName": "AmazonBedrockReadOnly"}]}
        if kw.get("RoleName") == "bedrock-role"
        else {"AttachedPolicies": []}
    )

    ct_client = MagicMock()
    ct_client.lookup_events.return_value = {"Events": []}

    ec2_client = MagicMock()
    ec2_client.describe_flow_logs.return_value = {"FlowLogs": [{"ResourceId": "vpc-1"}]}

    r53_client = MagicMock()
    r53_client.list_resolver_query_log_configs.return_value = {"ResolverQueryLogConfigs": []}

    nfw_client = MagicMock()
    nfw_client.list_firewalls.return_value = {"Firewalls": []}

    sm = FakeSessionManager(
        {
            ("logs", "ap-south-1"): logs_client,
            ("iam", "ap-south-1"): iam_client,
            ("cloudtrail", "ap-south-1"): ct_client,
            ("ec2", "ap-south-1"): ec2_client,
            ("route53resolver", "ap-south-1"): r53_client,
            ("network-firewall", "ap-south-1"): nfw_client,
        }
    )

    results = IntelligencePipeline(session_manager=sm).run_on_report(
        report, save_path=tmp_path / "ag_workloads.json"
    )
    by_name = {w.workload_name: w for w in results}

    # A: Confirmed AI application
    assert by_name["fn-a"].classification == WorkloadClassification.CONFIRMED_AI_APPLICATION
    assert by_name["fn-a"].confidence_score >= 0.70

    # B: Confirmed AI agent
    assert by_name["fn-b"].classification == WorkloadClassification.CONFIRMED_AI_AGENT
    assert by_name["fn-b"].confidence_score >= 0.70

    # C: Suspected AI application (IAM policy only)
    assert by_name["fn-c"].classification == WorkloadClassification.SUSPECTED_AI_APPLICATION
    assert by_name["fn-c"].confidence_score < 0.70

    # D: Unknown workload (incomplete telemetry)
    assert by_name["fn-d"].classification == WorkloadClassification.UNKNOWN

    # E: Non-AI workload (positive ordinary app logs, full telemetry)
    assert by_name["fn-e"].classification == WorkloadClassification.NON_AI

    # F: False-positive guard (OPENAI_API_KEY env var alone never confirms AI)
    assert by_name["fn-f"].classification == WorkloadClassification.SUSPECTED_AI_APPLICATION
    assert by_name["fn-f"].confidence_score <= 0.35

    # G: Network-only guard (network metadata alone never confirms AI)
    assert by_name["fn-g"].classification == WorkloadClassification.SUSPECTED_AI_APPLICATION
    assert by_name["fn-g"].confidence_score <= 0.35


def test_all_ten_agent_behaviours_detected_without_chain_of_thought() -> None:
    """Verify all 10 observable agent behaviours in Section 3 are detected."""
    items = [
        EvidenceItem(
            evidence_id="ev-1",
            workload_id="wl-1",
            resource_id="res-1",
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="bedrock_invocation_log",
            strength=EvidenceStrength.STRONG,
            summary="Converse invoked",
            observed_at="2026-12-11T00:00:00+00:00",
        ),
        EvidenceItem(
            evidence_id="ev-2",
            workload_id="wl-1",
            resource_id="res-1",
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="mcp_tool_event",
            strength=EvidenceStrength.STRONG,
            summary="MCP tools/call executed",
            observed_at="2026-12-11T00:00:01+00:00",
            details={"matched_indicator": "tools/call"},
        ),
        EvidenceItem(
            evidence_id="ev-3",
            workload_id="wl-1",
            resource_id="res-1",
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="agent_framework_log",
            strength=EvidenceStrength.STRONG,
            summary="LangGraph StateGraph step",
            observed_at="2026-12-11T00:00:02+00:00",
            details={"matched_indicator": "StateGraph"},
        ),
        EvidenceItem(
            evidence_id="ev-4",
            workload_id="wl-1",
            resource_id="res-1",
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="ai_provider_sdk_log",
            strength=EvidenceStrength.STRONG,
            summary="External API access via openai",
            observed_at="2026-12-11T00:00:03+00:00",
        ),
        EvidenceItem(
            evidence_id="ev-5",
            workload_id="wl-1",
            resource_id="res-1",
            source=EvidenceSource.APPLICATION_TELEMETRY,
            signal_type="agent_tool_execution_log",
            strength=EvidenceStrength.STRONG,
            summary="select_tool -> delegate_to -> tool_error -> human_approval",
            observed_at="2026-12-11T00:00:04+00:00",
            details={"matched_indicator": "delegate_to"},
        ),
    ]
    behaviours = AgentDetector().detect_behaviours(items)
    detected = {b.behaviour for b in behaviours}

    expected = {
        AgentBehaviourType.MODEL_INVOCATION,
        AgentBehaviourType.TOOL_DISCOVERY,
        AgentBehaviourType.TOOL_SELECTION,
        AgentBehaviourType.TOOL_INVOCATION,
        AgentBehaviourType.MULTI_STEP_EXECUTION,
        AgentBehaviourType.STATE_TRANSITIONS,
        AgentBehaviourType.EXTERNAL_API_ACCESS,
        AgentBehaviourType.DELEGATION_BETWEEN_AGENTS,
        AgentBehaviourType.FAILED_TOOL_EXECUTION,
        AgentBehaviourType.HUMAN_APPROVAL,
    }
    assert expected.issubset(detected)


def test_full_pipeline_integration_with_partial_failures_and_repeated_scans(tmp_path: Path) -> None:
    """E2E: Discovery -> Evidence -> Classification -> Governance -> DB -> API (with partial failures & repeated scans)."""
    lambda_client = MagicMock()
    lambda_client.can_paginate.return_value = True
    lambda_client.get_paginator.return_value = FakePaginator(
        [
            {
                "Functions": [
                    {
                        "FunctionName": "agent-worker",
                        "FunctionArn": "arn:aws:lambda:ap-south-1:123456789012:function:agent-worker",
                        "Runtime": "python3.12",
                        "State": "Active",
                        "Role": "arn:aws:iam::123456789012:role/agent-role",
                    }
                ]
            }
        ]
    )
    lambda_client.list_tags.return_value = {"Tags": {}}

    # Simulate partial failure on EKS
    eks_client = MagicMock()
    eks_client.can_paginate.return_value = True
    eks_client.get_paginator.side_effect = make_client_error("AccessDeniedException", "EKS denied")

    logs_client = MagicMock()
    logs_client.can_paginate.return_value = True
    logs_client.get_paginator.return_value = FakePaginator(
        [
            {
                "logGroups": [
                    {
                        "logGroupName": "/aws/lambda/agent-worker",
                        "arn": "arn:aws:logs:ap-south-1:123456789012:log-group:/aws/lambda/agent-worker:*",
                        "retentionInDays": None,
                    }
                ]
            }
        ]
    )
    logs_client.list_tags_for_resource.return_value = {"tags": {}}
    # Duplicate events in logs should be deduplicated idempotently
    logs_client.filter_log_events.return_value = {
        "events": [
            {"timestamp": 1765400000000, "message": "bedrock-runtime Converse"},
            {"timestamp": 1765400000000, "message": "bedrock-runtime Converse"},
            {"timestamp": 1765400001000, "message": "MCP tools/call create_ticket"},
        ]
    }

    s3_client = MagicMock()
    s3_client.list_buckets.return_value = {
        "Buckets": [{"Name": "bkt-1", "CreationDate": datetime(2026, 1, 1, tzinfo=timezone.utc)}]
    }
    s3_client.get_bucket_location.return_value = {"LocationConstraint": "ap-south-1"}
    s3_client.get_bucket_encryption.side_effect = make_client_error(
        "ServerSideEncryptionConfigurationNotFoundError", "No SSE"
    )
    s3_client.get_bucket_tagging.side_effect = make_client_error("NoSuchTagSet", "No tags")

    iam_client = MagicMock()
    iam_client.list_attached_role_policies.return_value = {
        "AttachedPolicies": [{"PolicyName": "AmazonBedrockFullAccess"}]
    }

    ct_client = MagicMock()
    ct_client.lookup_events.return_value = {"Events": []}

    ec2_client = MagicMock()
    ec2_client.describe_flow_logs.return_value = {"FlowLogs": []}

    r53_client = MagicMock()
    r53_client.list_resolver_query_log_configs.return_value = {"ResolverQueryLogConfigs": []}

    nfw_client = MagicMock()
    nfw_client.list_firewalls.return_value = {"Firewalls": []}

    sm = FakeSessionManager(
        {
            ("lambda", "ap-south-1"): lambda_client,
            ("eks", "ap-south-1"): eks_client,
            ("logs", "ap-south-1"): logs_client,
            ("s3", "ap-south-1"): s3_client,
            ("iam", "ap-south-1"): iam_client,
            ("cloudtrail", "ap-south-1"): ct_client,
            ("ec2", "ap-south-1"): ec2_client,
            ("route53resolver", "ap-south-1"): r53_client,
            ("network-firewall", "ap-south-1"): nfw_client,
        }
    )

    app = create_app(database_url=f"sqlite:///{tmp_path / 'integration.db'}")
    app.state.scanner_factory = lambda _p: DiscoveryScanner(
        session_manager=sm, reports_dir=tmp_path
    )
    client = TestClient(app)

    # First scan
    r1 = client.post(
        "/api/v1/platform/run",
        json={"regions": ["ap-south-1"], "services": ["lambda", "eks", "cloudwatch", "s3"], "save_report": False},
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["total_resources"] == 3
    assert d1["agents_detected"] == 1
    assert d1["governance_findings"] >= 3

    # Repeated scan
    r2 = client.post(
        "/api/v1/platform/run",
        json={"regions": ["ap-south-1"], "services": ["lambda", "eks", "cloudwatch", "s3"], "save_report": False},
    )
    assert r2.status_code == 200
    assert r2.json()["total_resources"] == 3

    # Verify DB persistence & API endpoints
    assert len(app.state.repository.list_scans()) == 2
    assert len(app.state.repository.list_workloads()) == 1

    drift = client.post("/api/v1/agents/drift/analyze", params={"baseline_scan_id": d1["scan_id"]})
    assert drift.status_code == 200
    assert drift.json()["total_drift_events"] == 0

    remediation = client.get("/api/v1/agents/remediation")
    assert remediation.status_code == 200
    assert remediation.json()["total"] >= 3
