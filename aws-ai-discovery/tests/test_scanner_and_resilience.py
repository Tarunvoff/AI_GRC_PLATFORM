"""Unit tests for DiscoveryScanner orchestration, error isolation, retries, and STS."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import EndpointConnectionError

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import AssumeRoleError, ThrottlingError
from backend.discovery.pagination import call_with_retry
from backend.discovery.scanner import DiscoveryScanner
from backend.discovery.schemas.resource import ServiceScanOutcome
from tests.conftest import FakePaginator, FakeSessionManager, make_client_error


def test_throttling_retries_with_exponential_backoff_and_succeeds() -> None:
    calls = 0
    sleep_delays: list[float] = []

    def flaky_call() -> str:
        nonlocal calls
        calls += 1
        if calls < 3:
            raise make_client_error("ThrottlingException", "Rate exceeded")
        return "ok"

    result = call_with_retry(
        flaky_call,
        max_attempts=4,
        base_delay=0.1,
        sleep_fn=sleep_delays.append,
        service="lambda",
        region="ap-south-1",
    )
    assert result == "ok"
    assert calls == 3
    assert len(sleep_delays) == 2
    assert sleep_delays[1] >= sleep_delays[0]


def test_throttling_exhausts_retries_and_raises() -> None:
    def always_throttled() -> None:
        raise make_client_error("TooManyRequestsException", "Too many requests")

    with pytest.raises(ThrottlingError):
        call_with_retry(
            always_throttled,
            max_attempts=3,
            base_delay=0.01,
            sleep_fn=lambda _: None,
            service="bedrock",
            region="ap-south-1",
        )


def test_scanner_distinguishes_empty_from_failed_and_isolates_failures(tmp_path: Path) -> None:
    lambda_client = MagicMock()
    lambda_client.can_paginate.return_value = True
    lambda_client.get_paginator.return_value = FakePaginator(
        [
            {
                "Functions": [
                    {
                        "FunctionName": "fn-1",
                        "FunctionArn": "arn:aws:lambda:ap-south-1:123456789012:function:fn-1",
                        "Runtime": "python3.12",
                        "State": "Active",
                    }
                ]
            }
        ]
    )
    lambda_client.list_tags.return_value = {"Tags": {}}

    ec2_client = MagicMock()
    ec2_client.can_paginate.return_value = True
    ec2_client.get_paginator.return_value = FakePaginator([{"Reservations": []}])

    eks_client = MagicMock()
    eks_client.can_paginate.return_value = True
    eks_client.get_paginator.side_effect = make_client_error("AccessDeniedException", "Denied")

    sm = FakeSessionManager(
        {
            ("lambda", "ap-south-1"): lambda_client,
            ("ec2", "ap-south-1"): ec2_client,
            ("eks", "ap-south-1"): eks_client,
        }
    )
    scanner = DiscoveryScanner(session_manager=sm, reports_dir=tmp_path)
    report = scanner.scan(
        regions=["ap-south-1"],
        services=["lambda", "ec2", "eks"],
        save_report=True,
    )

    assert report.total_resources == 1
    assert report.counts_by_service == {"lambda": 1}
    assert report.counts_by_region == {"ap-south-1": 1}
    assert report.successful_services == ["lambda", "ec2"]
    assert report.failed_services == ["eks"]
    assert len(report.permission_errors) == 1

    statuses = {s.service: s for s in report.service_statuses}
    assert statuses["lambda"].status == ServiceScanOutcome.SUCCESS
    assert statuses["ec2"].status == ServiceScanOutcome.EMPTY
    assert statuses["eks"].status == ServiceScanOutcome.FAILED
    assert statuses["eks"].error_type == "AccessDeniedError"

    assert report.report_path is not None
    saved = json.loads(Path(report.report_path).read_text(encoding="utf-8"))
    assert saved["scan_id"] == report.scan_id
    assert saved["total_resources"] == 1


def test_scanner_handles_unsupported_region_and_expired_credentials(tmp_path: Path) -> None:
    bedrock_client = MagicMock()
    bedrock_client.list_foundation_models.side_effect = EndpointConnectionError(
        endpoint_url="https://bedrock.eu-north-1.amazonaws.com"
    )
    bedrock_client.list_provisioned_model_throughputs.side_effect = EndpointConnectionError(
        endpoint_url="https://bedrock.eu-north-1.amazonaws.com"
    )
    bedrock_client.list_inference_profiles.side_effect = EndpointConnectionError(
        endpoint_url="https://bedrock.eu-north-1.amazonaws.com"
    )
    agent_client = MagicMock()
    agent_client.list_agents.side_effect = EndpointConnectionError(
        endpoint_url="https://bedrock-agent.eu-north-1.amazonaws.com"
    )

    ec2_client = MagicMock()
    ec2_client.can_paginate.return_value = True
    ec2_client.get_paginator.side_effect = make_client_error(
        "ExpiredTokenException", "Security token expired"
    )

    sm = FakeSessionManager(
        {
            ("bedrock", "eu-north-1"): bedrock_client,
            ("bedrock-agent", "eu-north-1"): agent_client,
            ("ec2", "eu-north-1"): ec2_client,
        }
    )
    scanner = DiscoveryScanner(session_manager=sm, reports_dir=tmp_path)
    report = scanner.scan(
        regions=["eu-north-1"],
        services=["bedrock", "ec2"],
        save_report=False,
    )

    statuses = {s.service: s for s in report.service_statuses}
    assert statuses["ec2"].status == ServiceScanOutcome.FAILED
    assert statuses["ec2"].error_type == "ExpiredCredentialsError"
    assert statuses["bedrock"].status == ServiceScanOutcome.FAILED


def test_multi_region_discovery_and_idempotency(tmp_path: Path) -> None:
    def make_ec2(instance_id: str) -> MagicMock:
        c = MagicMock()
        c.can_paginate.return_value = True
        c.get_paginator.return_value = FakePaginator(
            [{"Reservations": [{"Instances": [{"InstanceId": instance_id, "State": {"Name": "running"}}]}]}]
        )
        return c

    sm = FakeSessionManager(
        {
            ("ec2", "ap-south-1"): make_ec2("i-ap-1"),
            ("ec2", "us-east-1"): make_ec2("i-us-1"),
        }
    )
    scanner = DiscoveryScanner(session_manager=sm, reports_dir=tmp_path)

    report1 = scanner.scan(regions=["ap-south-1", "us-east-1"], services=["ec2"], save_report=False)
    report2 = scanner.scan(regions=["ap-south-1", "us-east-1"], services=["ec2"], save_report=False)

    assert report1.total_resources == 2
    assert report1.counts_by_region == {"ap-south-1": 1, "us-east-1": 1}
    assert [(r.resource_id, r.region) for r in report1.resources] == [
        (r.resource_id, r.region) for r in report2.resources
    ]


def test_sts_assume_role_with_external_id() -> None:
    mock_sts = MagicMock()
    mock_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "ASIAEXAMPLEKEY",
            "SecretAccessKey": "secret",
            "SessionToken": "token",
        }
    }
    mock_root_session = MagicMock()
    mock_root_session.client.return_value = mock_sts

    with patch("backend.discovery.aws_session.boto3.Session", side_effect=[mock_root_session, MagicMock()]):
        AWSSessionManager(
            profile_name="ai-discovery-dev",
            default_region="ap-south-1",
            role_arn="arn:aws:iam::999999999999:role/DiscoveryReadOnly",
            external_id="ext-12345",
        )

    mock_sts.assume_role.assert_called_once()
    call_kwargs = mock_sts.assume_role.call_args.kwargs
    assert call_kwargs["RoleArn"] == "arn:aws:iam::999999999999:role/DiscoveryReadOnly"
    assert call_kwargs["ExternalId"] == "ext-12345"


def test_sts_assume_role_failure_raises_assume_role_error() -> None:
    mock_sts = MagicMock()
    mock_sts.assume_role.side_effect = make_client_error("AccessDenied", "Cannot assume role")
    mock_root_session = MagicMock()
    mock_root_session.client.return_value = mock_sts

    with patch("backend.discovery.aws_session.boto3.Session", return_value=mock_root_session):
        with pytest.raises(AssumeRoleError):
            AWSSessionManager(
                profile_name="ai-discovery-dev",
                role_arn="arn:aws:iam::999999999999:role/BadRole",
            )
