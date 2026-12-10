"""Unit tests for Stage 2 EvidenceCollector (config, telemetry, audit, network)."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock

from backend.discovery.schemas.resource import NormalizedResource
from backend.intelligence.evidence_collector import EvidenceCollector
from backend.intelligence.evidence_registry import EvidenceRegistry
from backend.intelligence.schemas.evidence import EvidenceSource, EvidenceStrength
from backend.intelligence.schemas.workload import WorkloadCandidate
from tests.conftest import FakeSessionManager, make_client_error


def test_evidence_collector_collects_telemetry_audit_and_handles_missing_permissions() -> None:
    logs_client = MagicMock()
    logs_client.filter_log_events.return_value = {
        "events": [
            {
                "timestamp": 1765400000000,
                "message": "Calling bedrock-runtime InvokeModel for claude-3",
            },
            {
                "timestamp": 1765400005000,
                "message": "AgentExecutor tool_calls: tools/call weather_lookup",
            },
        ]
    }

    ct_client = MagicMock()
    ct_client.lookup_events.return_value = {
        "Events": [
            {
                "EventId": "evt-1",
                "EventName": "InvokeModel",
                "EventSource": "bedrock.amazonaws.com",
                "EventTime": datetime(2026, 12, 11, 0, 0, tzinfo=timezone.utc),
                "Username": "rag-role",
            }
        ]
    }

    ec2_client = MagicMock()
    ec2_client.describe_flow_logs.side_effect = make_client_error("UnauthorizedOperation", "No flow log perms")

    r53_client = MagicMock()
    r53_client.list_resolver_query_log_configs.return_value = {"ResolverQueryLogConfigs": [{"Name": "dns-qlog"}]}

    nfw_client = MagicMock()
    nfw_client.list_firewalls.return_value = {"Firewalls": []}

    iam_client = MagicMock()
    iam_client.list_attached_role_policies.return_value = {
        "AttachedPolicies": [{"PolicyName": "AmazonBedrockFullAccess"}]
    }

    sm = FakeSessionManager(
        {
            ("logs", "ap-south-1"): logs_client,
            ("cloudtrail", "ap-south-1"): ct_client,
            ("ec2", "ap-south-1"): ec2_client,
            ("route53resolver", "ap-south-1"): r53_client,
            ("network-firewall", "ap-south-1"): nfw_client,
            ("iam", "ap-south-1"): iam_client,
        }
    )

    res = NormalizedResource(
        resource_id="arn:aws:lambda:ap-south-1:123456789012:function:my-fn",
        resource_arn="arn:aws:lambda:ap-south-1:123456789012:function:my-fn",
        resource_name="my-fn",
        service="lambda",
        resource_type="function",
        region="ap-south-1",
        account_id="123456789012",
        status="active",
        metadata={"environment_variable_names": ["OPENAI_API_KEY"]},
    )
    wl = WorkloadCandidate(
        workload_id="wl-lambda-my-fn",
        workload_name="my-fn",
        primary_resource_id=res.resource_id,
        primary_service="lambda",
        region="ap-south-1",
        account_id="123456789012",
        execution_role_arn="arn:aws:iam::123456789012:role/my-fn-role",
        log_group_names=["/aws/lambda/my-fn"],
    )

    registry = EvidenceRegistry()
    collector = EvidenceCollector(session_manager=sm, registry=registry)
    cov_map = collector.collect_all([wl], {res.resource_id: res}, regions=["ap-south-1"])

    evidence = registry.get_evidence_for_workload("wl-lambda-my-fn")
    signals = {e.signal_type: e for e in evidence}

    assert "ai_env_var_names" in signals
    assert signals["ai_env_var_names"].strength == EvidenceStrength.WEAK
    assert "iam_ai_policy" in signals
    assert "bedrock_invocation_log" in signals
    assert "mcp_tool_event" in signals
    assert "agent_tool_execution_log" in signals
    assert "cloudtrail_bedrock_invoke" in signals
    assert "route53_resolver_query_logging" in signals

    cov = cov_map["wl-lambda-my-fn"]
    assert cov.resource_config_inspected is True
    assert cov.application_telemetry_inspected is True
    assert cov.aws_audit_inspected is True
    assert cov.network_metadata_inspected is True

    summary = registry.get_evidence_summary()
    assert summary.missing_evidence_count == 1
    assert summary.missing_evidence[0].source == EvidenceSource.NETWORK_METADATA
