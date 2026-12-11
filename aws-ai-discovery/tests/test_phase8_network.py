"""Phase 8: Unit and integration tests for Network Intelligence, Attribution, and Risk."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from backend.discovery.schemas.resource import DiscoveryReport, NormalizedResource
from backend.intelligence.schemas.classification import (
    ClassifiedWorkload,
    TelemetryCoverage,
    WorkloadClassification,
)
from backend.intelligence.schemas.workload import WorkloadCandidate
from backend.main import create_app
from backend.network.asset_correlator import NetworkAssetCorrelator
from backend.network.behaviour_analyzer import NetworkBehaviourAnalyzer
from backend.network.pipeline import NetworkIntelligencePipeline
from backend.network.provider_registry import AIProviderRegistry
from backend.network.schemas import AIProviderEntry, DestinationClassification
from backend.network.telemetry_ingestor import NetworkTelemetryIngestor
from backend.observability.schemas import ExecutionEvent, ExecutionEventType
from tests.conftest import FakePaginator, FakeSessionManager, make_client_error


def test_flow_dns_firewall_normalization() -> None:
    ingestor = NetworkTelemetryIngestor()

    flow_lines = [
        "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status",
        "2 123456789012 eni-001 10.0.1.10 52.94.236.248 51234 443 6 12 4096 1765400000 1765400060 ACCEPT OK",
    ]
    flow_obs = ingestor.parse_vpc_flow_logs(flow_lines, is_synthetic=True)
    assert len(flow_obs) == 1
    assert flow_obs[0].interface_id == "eni-001"
    assert flow_obs[0].bytes_transferred == 4096
    assert flow_obs[0].is_synthetic is True

    dns_obs = ingestor.parse_route53_query_logs(
        [
            {
                "query_name": "api.openai.com.",
                "query_type": "A",
                "rcode": "NOERROR",
                "srcaddr": "10.0.1.10",
                "query_timestamp": "2026-12-11T02:00:00Z",
                "srcids": {"resolver_endpoint": "rslvr-out-1"},
            }
        ],
        is_synthetic=True,
    )
    assert len(dns_obs) == 1
    assert dns_obs[0].query_name == "api.openai.com"
    assert dns_obs[0].resolver_endpoint == "rslvr-out-1"

    fw_obs = ingestor.parse_network_firewall_logs(
        [
            {
                "event": {
                    "timestamp": "2026-12-11T02:00:01Z",
                    "src_ip": "10.0.1.10",
                    "dest_ip": "198.51.100.10",
                    "src_port": 51235,
                    "dest_port": 443,
                    "proto": "TCP",
                    "app_proto": "tls",
                    "tls": {"sni": "api.anthropic.com"},
                    "alert": {"action": "allowed", "signature": "ALLOW_TLS"},
                }
            }
        ],
        is_synthetic=True,
    )
    assert len(fw_obs) == 1
    assert fw_obs[0].query_name == "api.anthropic.com"
    assert fw_obs[0].app_protocol == "tls"


def test_ai_destination_attribution_and_ambiguity_guards() -> None:
    reg = AIProviderRegistry(
        custom_entries=[
            AIProviderEntry(
                provider_id="internal-llm",
                provider_name="Internal LLM Gateway",
                domain_patterns=["llm.internal.corp"],
                service_category="internal_ai_gateway",
                intelligence_source="custom_org_intel",
                last_updated="2026-12-11T00:00:00Z",
                confidence_level=0.90,
            )
        ]
    )
    obs = NetworkTelemetryIngestor().parse_route53_query_logs(
        [{"query_name": "api.openai.com", "query_timestamp": "2026-12-11T02:00:00Z"}],
        is_synthetic=True,
    )

    # DNS alone -> suspected_ai_endpoint (never confirmed)
    suspected = reg.classify_destination("api.openai.com", obs, has_app_or_audit_corroboration=False)
    assert suspected.classification == DestinationClassification.SUSPECTED_AI_ENDPOINT
    assert suspected.confidence < 0.70

    # With app/audit corroboration -> confirmed_ai_endpoint
    confirmed = reg.classify_destination("api.openai.com", obs, has_app_or_audit_corroboration=True)
    assert confirmed.classification == DestinationClassification.CONFIRMED_AI_ENDPOINT

    # Generic cloud domain -> general_cloud_endpoint (not AI)
    aws_gen = reg.classify_destination("s3.ap-south-1.amazonaws.com", obs)
    assert aws_gen.classification == DestinationClassification.GENERAL_CLOUD_ENDPOINT

    # Unattributed IP -> unknown_endpoint
    unknown_ip = reg.classify_destination("203.0.113.55", obs)
    assert unknown_ip.classification == DestinationClassification.UNKNOWN_ENDPOINT

    # Custom org domain matches
    assert reg.match_domain("llm.internal.corp") is not None


def test_behaviour_baselines_anomalies_and_possible_exfiltration() -> None:
    ingestor = NetworkTelemetryIngestor()
    history = ingestor.parse_vpc_flow_logs(
        [
            {"workload_id": "wl-1", "dst_ip": "10.0.2.5", "dst_port": 443, "bytes": 1000, "action": "ACCEPT", "start": "2026-12-11T00:00:00Z"},
            {"workload_id": "wl-1", "dst_ip": "10.0.2.5", "dst_port": 443, "bytes": 1200, "action": "ACCEPT", "start": "2026-12-11T00:05:00Z"},
            {"workload_id": "wl-1", "dst_ip": "10.0.2.5", "dst_port": 443, "bytes": 1100, "action": "ACCEPT", "start": "2026-12-11T00:10:00Z"},
        ],
        is_synthetic=True,
    )
    analyzer = NetworkBehaviourAnalyzer()
    baselines = analyzer.build_baselines(history)
    assert "wl-1" in baselines
    assert baselines["wl-1"].median_bytes == 1100.0

    # Insufficient history (<3) must not invent baseline
    assert analyzer.build_baselines(history[:2]) == {}

    current = ingestor.parse_vpc_flow_logs(
        [
            {"workload_id": "wl-1", "src_ip": "10.0.1.5", "dst_ip": "198.51.100.99", "dst_port": 8443, "bytes": 80_000_000, "action": "ACCEPT", "start": "2026-12-11T01:00:00Z"},
            {"workload_id": "wl-1", "src_ip": "10.0.1.5", "dst_ip": "198.51.100.99", "dst_port": 443, "bytes": 0, "action": "REJECT", "start": "2026-12-11T01:01:00Z"},
            {"workload_id": "wl-1", "src_ip": "10.0.1.5", "dst_ip": "198.51.100.99", "dst_port": 443, "bytes": 0, "action": "REJECT", "start": "2026-12-11T01:02:00Z"},
            {"workload_id": "wl-1", "src_ip": "10.0.1.5", "dst_ip": "198.51.100.99", "dst_port": 443, "bytes": 0, "action": "REJECT", "start": "2026-12-11T01:03:00Z"},
        ],
        is_synthetic=True,
    )
    reg = AIProviderRegistry()
    dest_map = {"198.51.100.99": reg.classify_destination("198.51.100.99", current)}
    anomalies = analyzer.analyze(current, dest_map, baselines, vpc_cidrs=["10.0.0.0/16"])
    types = {a.anomaly_type for a in anomalies}
    assert "possible_data_exfiltration" in types
    assert "unexpected_external_destination" in types
    assert "unusual_outbound_port" in types
    assert "repeated_rejected_connections" in types


def test_eni_correlation_missing_permissions_and_shared_lambda_uncertainty() -> None:
    ec2_client = MagicMock()
    ec2_client.can_paginate.return_value = True
    ec2_paginators = {
        "describe_network_interfaces": FakePaginator(
            [
                {
                    "NetworkInterfaces": [
                        {
                            "NetworkInterfaceId": "eni-ec2",
                            "VpcId": "vpc-1",
                            "SubnetId": "subnet-1",
                            "PrivateIpAddress": "10.0.1.10",
                            "AvailabilityZone": "ap-south-1a",
                            "Attachment": {"InstanceId": "i-111"},
                            "Groups": [{"GroupId": "sg-1"}],
                        },
                        {
                            "NetworkInterfaceId": "eni-lambda-shared",
                            "VpcId": "vpc-1",
                            "SubnetId": "subnet-1",
                            "PrivateIpAddress": "10.0.1.20",
                            "Description": "AWS Lambda VPC ENI-123",
                        },
                    ]
                }
            ]
        ),
        "describe_route_tables": FakePaginator([{"RouteTables": []}]),
    }
    ec2_client.get_paginator.side_effect = lambda op: (
        ec2_paginators[op]
        if op in ec2_paginators
        else (_ for _ in ()).throw(make_client_error("UnauthorizedOperation", "NACL denied"))
    )

    sm = FakeSessionManager({("ec2", "ap-south-1"): ec2_client})
    workloads = [
        WorkloadCandidate(
            workload_id="wl-ec2-1",
            workload_name="web-ec2",
            primary_resource_id="i-111",
            primary_service="ec2",
            region="ap-south-1",
            account_id="123456789012",
            metadata={"vpc_id": "vpc-1"},
        ),
        WorkloadCandidate(
            workload_id="wl-fn-1",
            workload_name="fn-1",
            primary_resource_id="arn:fn-1",
            primary_service="lambda",
            region="ap-south-1",
            account_id="123456789012",
            metadata={"vpc_id": "vpc-1"},
        ),
        WorkloadCandidate(
            workload_id="wl-fn-2",
            workload_name="fn-2",
            primary_resource_id="arn:fn-2",
            primary_service="lambda",
            region="ap-south-1",
            account_id="123456789012",
            metadata={"vpc_id": "vpc-1"},
        ),
    ]

    assets, errors = NetworkAssetCorrelator().discover_and_correlate(
        sm, workloads, regions=["ap-south-1"]
    )
    assert len(assets) == 2
    assert len(errors) == 1  # NACL permission error isolated without failing ENIs
    by_eni = {a.eni_id: a for a in assets}
    assert by_eni["eni-ec2"].workload_id == "wl-ec2-1"
    assert by_eni["eni-ec2"].uncertain is False
    assert by_eni["eni-lambda-shared"].uncertain is True


def test_network_pipeline_persistence_and_all_api_endpoints(tmp_path: Path) -> None:
    ec2_client = MagicMock()
    ec2_client.can_paginate.return_value = True
    ec2_client.get_paginator.side_effect = lambda op: FakePaginator(
        [{"NetworkInterfaces": [{"NetworkInterfaceId": "eni-1", "VpcId": "vpc-1", "SubnetId": "sub-1", "PrivateIpAddress": "10.0.1.5", "Attachment": {"InstanceId": "i-1"}}]}]
        if op == "describe_network_interfaces"
        else FakePaginator([{"RouteTables": []}, {"NetworkAcls": []}])
    )
    sm = FakeSessionManager({("ec2", "ap-south-1"): ec2_client})

    report = DiscoveryReport(
        scan_id="scan-net-1",
        account_id="123456789012",
        regions=["ap-south-1"],
        started_at="2026-12-11T02:00:00Z",
        completed_at="2026-12-11T02:00:01Z",
        duration_seconds=1.0,
        total_resources=1,
        resources=[
            NormalizedResource(
                resource_id="i-1",
                resource_name="agent-node",
                service="ec2",
                resource_type="instance",
                region="ap-south-1",
                account_id="123456789012",
                status="running",
                metadata={"vpc_id": "vpc-1"},
            )
        ],
    )
    workloads = [
        ClassifiedWorkload(
            workload_id="wl-ec2-agent",
            workload_name="agent-node",
            primary_service="ec2",
            region="ap-south-1",
            account_id="123456789012",
            classification=WorkloadClassification.CONFIRMED_AI_AGENT,
            confidence_score=0.90,
            telemetry_coverage=TelemetryCoverage(
                resource_config_inspected=True,
                application_telemetry_inspected=True,
                aws_audit_inspected=True,
            ),
        )
    ]

    app = create_app(database_url=f"sqlite:///{tmp_path / 'net.db'}")
    app.state.scan_store.save(report)
    app.state.evidence_registry.save_workload(workloads[0])
    app.state.network_session_factory = lambda _r: sm

    # Run pipeline with synthetic observations directly to verify correlation & DB exclusion of synthetic obs
    synth_obs = NetworkTelemetryIngestor().parse_vpc_flow_logs(
        [{"interface_id": "eni-1", "src_ip": "10.0.1.5", "dst_ip": "198.51.100.20", "dst_port": 443, "bytes": 60_000_000, "action": "ACCEPT", "start": "2026-12-11T02:00:00Z"}],
        is_synthetic=True,
    )
    exec_ev = ExecutionEvent(
        event_id="ev-net-1",
        execution_id="exec-net-1",
        workload_id=workloads[0].workload_id,
        agent_id="agent-node",
        event_type=ExecutionEventType.EXTERNAL_API_CALLED,
        timestamp="2026-12-11T02:00:00Z",
        source="application_telemetry",
    )
    NetworkIntelligencePipeline(store=app.state.network_store).run(
        session_manager=sm,
        report=report,
        workloads=workloads,
        observations=synth_obs,
        execution_events=[exec_ev],
    )

    client = TestClient(app)
    assert client.get("/api/v1/network/assets").json()["total"] == 1
    assert client.get("/api/v1/network/connections").json()["total"] == 1
    assert client.get("/api/v1/network/destinations").json()["total"] == 1
    assert client.get("/api/v1/network/ai-providers").json()["total"] >= 9
    assert client.get("/api/v1/network/anomalies").json()["total"] >= 1
    assert client.get("/api/v1/network/findings").json()["total"] >= 1
    assert client.get("/api/v1/network/coverage").status_code == 200
    assert client.get("/api/v1/network/agents/agent-node/activity").status_code == 200
    assert client.get("/api/v1/network/workloads/wl-ec2-agent/activity").status_code == 200
    assert client.post("/api/v1/network/intelligence/refresh").status_code == 200
    assert client.post("/api/v1/network/analyze").status_code == 200
    assert client.get("/").status_code == 200

    # Verify synthetic observations are NOT persisted into production DB observation table
    with app.state.repository.session_factory() as db_sess:
        from backend.storage.models import NetworkObservationRecord
        assert db_sess.query(NetworkObservationRecord).count() == 0
