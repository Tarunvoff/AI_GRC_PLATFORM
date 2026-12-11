"""Phase 9 Tasks 2 & 3: Persistent CloudWatch checkpoints and restart reliability tests."""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import MagicMock

from backend.network.cloudwatch_collector import CloudWatchNetworkCollector
from backend.storage.database import build_engine, build_session_factory, init_db
from backend.storage.repository import DiscoveryRepository
from tests.conftest import FakeSessionManager, make_client_error


def _make_repo(tmp_path: Path) -> DiscoveryRepository:
    engine = build_engine(f"sqlite:///{tmp_path / 'checkpoints.db'}")
    init_db(engine)
    return DiscoveryRepository(build_session_factory(engine))


def test_checkpoint_persists_across_restart_and_prevents_duplicates(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)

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
            {"DestinationArn": "arn:aws:logs:ap-south-1:028231499426:log-group:/aws/route53/resolver-query-logs"}
        ]
    }

    dns_msg = json.dumps(
        {
            "query_timestamp": "2026-12-11T08:00:00Z",
            "query_name": "api.openai.com.",
            "query_type": "A",
            "rcode": "NOERROR",
            "srcaddr": "172.31.1.10",
        }
    )

    now_ms = int(time.time() * 1000)
    flow_ts = now_ms - 60_000
    dns_ts = now_ms - 55_000

    logs_client = MagicMock()
    logs_client.filter_log_events.side_effect = [
        {
            "events": [
                {
                    "timestamp": flow_ts,
                    "message": "2 028231499426 eni-1 172.31.1.10 15.207.13.9 50000 443 6 5 1200 1796976000 1796976010 ACCEPT OK",
                }
            ]
        },
        {"events": [{"timestamp": dns_ts, "message": dns_msg}]},
        # After restart: collector 2 queries with startTime = flow_ts + 1 and dns_ts + 1
        {"events": []},
        {"events": []},
    ]

    sm = FakeSessionManager(
        {
            ("ec2", "ap-south-1"): ec2_client,
            ("route53resolver", "ap-south-1"): r53_client,
            ("logs", "ap-south-1"): logs_client,
        },
        account_id="028231499426",
    )

    # Run 1
    c1 = CloudWatchNetworkCollector(repository=repo, account_id="028231499426")
    obs1, errs1 = c1.collect(sm, regions=["ap-south-1"])
    assert errs1 == []
    assert len(obs1) == 2

    cp_flow = repo.get_checkpoint(
        account_id="028231499426",
        region="ap-south-1",
        log_group_name="/aws/vpc/flowlogs",
        source_type="vpc_flow_logs",
    )
    cp_dns = repo.get_checkpoint(
        account_id="028231499426",
        region="ap-south-1",
        log_group_name="/aws/route53/resolver-query-logs",
        source_type="route53_resolver",
    )
    assert cp_flow is not None and cp_flow.last_event_timestamp_ms == flow_ts + 1
    assert cp_dns is not None and cp_dns.last_event_timestamp_ms == dns_ts + 1

    # Simulated server restart: brand new collector instance backed by same DB
    c2 = CloudWatchNetworkCollector(repository=repo, account_id="028231499426")
    obs2, errs2 = c2.collect(sm, regions=["ap-south-1"])
    assert errs2 == []
    assert obs2 == []

    # Verify FilterLogEvents was called with restored checkpoints
    calls = logs_client.filter_log_events.call_args_list
    assert calls[2].kwargs["startTime"] == flow_ts + 1
    assert calls[3].kwargs["startTime"] == dns_ts + 1
    assert len(repo.list_network_observations()) == 2


def test_access_denied_and_empty_batch_do_not_corrupt_checkpoint(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)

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

    ev_ts = int(time.time() * 1000) - 60_000
    logs_client = MagicMock()
    logs_client.filter_log_events.side_effect = [
        {
            "events": [
                {
                    "timestamp": ev_ts,
                    "message": "2 028231499426 eni-1 172.31.1.10 1.1.1.1 50000 443 6 1 100 1796976100 1796976110 ACCEPT OK",
                }
            ]
        },
        make_client_error("AccessDeniedException", "Denied"),
        {"events": []},  # recovery empty batch
    ]

    sm = FakeSessionManager(
        {
            ("ec2", "ap-south-1"): ec2_client,
            ("route53resolver", "ap-south-1"): r53_client,
            ("logs", "ap-south-1"): logs_client,
        },
        account_id="028231499426",
    )

    c1 = CloudWatchNetworkCollector(repository=repo, account_id="028231499426")
    obs1, errs1 = c1.collect(sm, regions=["ap-south-1"])
    assert len(obs1) == 1
    assert errs1 == []

    # Second run fails with AccessDenied -> checkpoint must stay at 1796976100001
    obs2, errs2 = c1.collect(sm, regions=["ap-south-1"])
    assert obs2 == []
    assert len(errs2) == 1

    # Third run returns empty batch -> checkpoint still intact, no error
    obs3, errs3 = c1.collect(sm, regions=["ap-south-1"])
    assert obs3 == []
    assert errs3 == []

    cp = repo.get_checkpoint(
        account_id="028231499426",
        region="ap-south-1",
        log_group_name="/aws/vpc/flowlogs",
        source_type="vpc_flow_logs",
    )
    assert cp is not None
    assert cp.last_event_timestamp_ms == ev_ts + 1
    assert cp.events_processed == 1
