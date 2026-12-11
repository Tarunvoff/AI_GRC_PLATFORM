"""Unit tests for CloudWatchNetworkCollector (real log parsing, pagination, checkpoints)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

from backend.network.cloudwatch_collector import CloudWatchNetworkCollector
from backend.network.schemas import NetworkAsset
from tests.conftest import FakeSessionManager, make_client_error


def test_cloudwatch_network_collector_parses_correlates_and_checkpoints() -> None:
    ec2_client = MagicMock()
    ec2_client.describe_flow_logs.return_value = {
        "FlowLogs": [
            {
                "LogDestinationType": "cloud-watch-logs",
                "LogGroupName": "/aws/vpc/flowlogs",
                "DeliverLogsStatus": "SUCCESS",
            }
        ]
    }

    r53_client = MagicMock()
    r53_client.list_resolver_query_log_configs.return_value = {
        "ResolverQueryLogConfigs": [
            {
                "DestinationArn": "arn:aws:logs:ap-south-1:028231499426:log-group:/aws/route53/resolver-query-logs"
            }
        ]
    }

    dns_json = json.dumps(
        {
            "version": "1.100000",
            "account_id": "028231499426",
            "vpc_id": "vpc-1",
            "query_timestamp": "2026-12-11T07:35:19Z",
            "query_name": "sqs.ap-south-1.amazonaws.com.",
            "query_type": "A",
            "rcode": "NOERROR",
            "srcaddr": "172.31.44.88",
            "srcport": "39182",
            "transport": "UDP",
            "srcids": {"instance": "i-08f0634cec5d6daeb"},
        }
    )

    logs_client = MagicMock()
    logs_client.filter_log_events.side_effect = [
        {
            "events": [
                {
                    "timestamp": 1796974862000,
                    "message": "2 028231499426 eni-020075db270ff82e2 172.31.44.88 15.207.13.9 41096 443 6 19 6237 1796974862 1796974887 ACCEPT OK",
                }
            ]
        },
        {"events": [{"timestamp": 1796974519000, "message": dns_json}]},
        {"events": []},  # second run: checkpointed, no new flow events
        {"events": []},  # second run: checkpointed, no new dns events
    ]

    sm = FakeSessionManager(
        {
            ("ec2", "ap-south-1"): ec2_client,
            ("route53resolver", "ap-south-1"): r53_client,
            ("logs", "ap-south-1"): logs_client,
        }
    )

    assets = [
        NetworkAsset(
            asset_id="net-1",
            eni_id="eni-020075db270ff82e2",
            private_ip="172.31.44.88",
            resource_arn="i-08f0634cec5d6daeb",
            workload_id="wl-ec2-demo",
            region="ap-south-1",
            source="ec2:DescribeNetworkInterfaces",
            observed_at="2026-12-11T07:40:00Z",
        )
    ]

    collector = CloudWatchNetworkCollector()
    obs1, errs1 = collector.collect(sm, regions=["ap-south-1"], assets=assets)
    assert errs1 == []
    assert len(obs1) == 2
    assert all(o.is_synthetic is False for o in obs1)
    assert all(o.workload_id == "wl-ec2-demo" for o in obs1)

    # Second run uses updated checkpoints and returns 0 duplicates
    obs2, errs2 = collector.collect(sm, regions=["ap-south-1"], assets=assets)
    assert errs2 == []
    assert obs2 == []


def test_cloudwatch_network_collector_handles_access_denied() -> None:
    ec2_client = MagicMock()
    ec2_client.describe_flow_logs.return_value = {
        "FlowLogs": [
            {
                "LogDestinationType": "cloud-watch-logs",
                "LogGroupName": "/aws/vpc/flowlogs",
                "DeliverLogsStatus": "SUCCESS",
            }
        ]
    }
    r53_client = MagicMock()
    r53_client.list_resolver_query_log_configs.return_value = {"ResolverQueryLogConfigs": []}

    logs_client = MagicMock()
    logs_client.filter_log_events.side_effect = make_client_error("AccessDeniedException", "Denied")

    sm = FakeSessionManager(
        {
            ("ec2", "ap-south-1"): ec2_client,
            ("route53resolver", "ap-south-1"): r53_client,
            ("logs", "ap-south-1"): logs_client,
        }
    )

    obs, errs = CloudWatchNetworkCollector().collect(sm, regions=["ap-south-1"])
    assert obs == []
    assert len(errs) == 1
    assert "logs:FilterLogEvents(/aws/vpc/flowlogs)" in errs[0]
