"""End-to-end tests for the unified Phase 1->2->3 platform endpoint and dashboard."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from backend.discovery.scanner import DiscoveryScanner
from backend.main import create_app
from tests.conftest import FakePaginator, FakeSessionManager, make_client_error


def test_unified_platform_run_and_dashboard(tmp_path: Path) -> None:
    lambda_client = MagicMock()
    lambda_client.can_paginate.return_value = True
    lambda_client.get_paginator.return_value = FakePaginator(
        [
            {
                "Functions": [
                    {
                        "FunctionName": "agent-service",
                        "FunctionArn": "arn:aws:lambda:ap-south-1:123456789012:function:agent-service",
                        "Runtime": "python3.12",
                        "State": "Active",
                        "Role": "arn:aws:iam::123456789012:role/agent-role",
                    }
                ]
            }
        ]
    )
    lambda_client.list_tags.return_value = {"Tags": {}}

    logs_client = MagicMock()
    logs_client.can_paginate.return_value = True
    logs_client.get_paginator.return_value = FakePaginator(
        [
            {
                "logGroups": [
                    {
                        "logGroupName": "/aws/lambda/agent-service",
                        "arn": "arn:aws:logs:ap-south-1:123456789012:log-group:/aws/lambda/agent-service:*",
                        "retentionInDays": None,
                    }
                ]
            }
        ]
    )
    logs_client.list_tags_for_resource.return_value = {"tags": {}}
    logs_client.filter_log_events.return_value = {
        "events": [
            {"timestamp": 1765400000000, "message": "bedrock-runtime Converse"},
            {"timestamp": 1765400001000, "message": "MCP tools/call execute_action"},
        ]
    }

    s3_client = MagicMock()
    s3_client.list_buckets.return_value = {
        "Buckets": [{"Name": "raw-bucket", "CreationDate": datetime(2026, 1, 1, tzinfo=timezone.utc)}]
    }
    s3_client.get_bucket_location.return_value = {"LocationConstraint": "ap-south-1"}
    s3_client.get_bucket_encryption.side_effect = make_client_error(
        "ServerSideEncryptionConfigurationNotFoundError", "No SSE"
    )
    s3_client.get_bucket_tagging.side_effect = make_client_error("NoSuchTagSet", "No tags")

    iam_client = MagicMock()
    iam_client.list_attached_role_policies.return_value = {"AttachedPolicies": []}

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
            ("logs", "ap-south-1"): logs_client,
            ("s3", "ap-south-1"): s3_client,
            ("iam", "ap-south-1"): iam_client,
            ("cloudtrail", "ap-south-1"): ct_client,
            ("ec2", "ap-south-1"): ec2_client,
            ("route53resolver", "ap-south-1"): r53_client,
            ("network-firewall", "ap-south-1"): nfw_client,
        }
    )

    db_url = f"sqlite:///{tmp_path / 'e2e.db'}"
    app = create_app(database_url=db_url)
    app.state.scanner_factory = lambda _payload: DiscoveryScanner(
        session_manager=sm, reports_dir=tmp_path
    )

    client = TestClient(app)

    dash_resp = client.get("/")
    assert dash_resp.status_code == 200
    assert "AWS AI Discovery, Observability" in dash_resp.text

    run_resp = client.post(
        "/api/v1/platform/run",
        json={"regions": ["ap-south-1"], "services": ["lambda", "cloudwatch", "s3"], "save_report": False},
    )
    assert run_resp.status_code == 200
    data = run_resp.json()
    assert data["total_resources"] == 3
    assert data["workloads_evaluated"] == 1
    assert data["agents_detected"] == 1
    assert data["governance_findings"] >= 2

    repo = app.state.repository
    assert len(repo.list_scans()) == 1
    assert len(repo.list_workloads()) == 1
    assert len(repo.list_findings()) >= 2
