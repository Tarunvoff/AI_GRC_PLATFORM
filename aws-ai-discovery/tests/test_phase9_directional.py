"""Phase 9 Task 1: Directional port analysis and false-positive elimination tests."""

from __future__ import annotations

from backend.network.behaviour_analyzer import NetworkBehaviourAnalyzer
from backend.network.telemetry_ingestor import NetworkTelemetryIngestor

VPC_CIDRS = ["172.31.0.0/16", "192.168.0.0/16"]


def _analyze_one(record: dict[str, object], cidrs: list[str] | None = VPC_CIDRS):
    obs = NetworkTelemetryIngestor().parse_vpc_flow_logs([record], is_synthetic=True)
    anomalies = NetworkBehaviourAnalyzer().analyze(obs, {}, vpc_cidrs=cidrs)
    return obs[0], anomalies


def test_outbound_https_and_dns_with_ephemeral_source_port() -> None:
    https_obs, https_anom = _analyze_one(
        {"src_ip": "172.31.44.88", "dst_ip": "15.207.13.9", "src_port": 41096, "dst_port": 443, "bytes": 6237, "action": "ACCEPT"}
    )
    assert https_obs.traffic_direction == "outbound"
    assert https_obs.source_is_internal is True
    assert https_obs.destination_is_internal is False
    assert https_obs.evaluated_port == 443
    assert not any(a.anomaly_type == "unusual_outbound_port" for a in https_anom)

    dns_obs, dns_anom = _analyze_one(
        {"src_ip": "172.31.44.88", "dst_ip": "8.8.8.8", "src_port": 39182, "dst_port": 53, "bytes": 120, "action": "ACCEPT"}
    )
    assert dns_obs.traffic_direction == "outbound"
    assert dns_obs.evaluated_port == 53
    assert not any(a.anomaly_type == "unusual_outbound_port" for a in dns_anom)


def test_inbound_return_traffic_with_ephemeral_dst_port_not_flagged() -> None:
    # Exact pattern from live AWS Flow Logs: remote 443/123 -> local 172.31.44.88:41096 / 33262
    obs_https_ret, anom_https = _analyze_one(
        {"src_ip": "15.207.13.9", "dst_ip": "172.31.44.88", "src_port": 443, "dst_port": 41096, "bytes": 6237, "action": "ACCEPT"}
    )
    assert obs_https_ret.traffic_direction == "inbound"
    assert obs_https_ret.source_is_internal is False
    assert obs_https_ret.destination_is_internal is True
    assert obs_https_ret.evaluated_port == 443
    assert "return traffic" in (obs_https_ret.port_evaluation_reason or "").lower()
    assert not any(a.anomaly_type == "unusual_outbound_port" for a in anom_https)

    obs_ntp_ret, anom_ntp = _analyze_one(
        {"src_ip": "3.109.185.52", "dst_ip": "172.31.44.88", "src_port": 123, "dst_port": 33262, "bytes": 76, "action": "ACCEPT"}
    )
    assert obs_ntp_ret.traffic_direction == "inbound"
    assert not any(a.anomaly_type == "unusual_outbound_port" for a in anom_ntp)


def test_genuine_suspicious_outbound_port_still_flagged() -> None:
    obs, anom = _analyze_one(
        {"src_ip": "172.31.44.88", "dst_ip": "198.51.100.99", "src_port": 51234, "dst_port": 4444, "bytes": 500, "action": "ACCEPT"}
    )
    assert obs.traffic_direction == "outbound"
    assert obs.evaluated_port == 4444
    port_anoms = [a for a in anom if a.anomaly_type == "unusual_outbound_port"]
    assert len(port_anoms) == 1
    assert port_anoms[0].evaluated_port == 4444
    assert port_anoms[0].traffic_direction == "outbound"


def test_internal_vpc_to_vpc_and_cidr_boundaries() -> None:
    # Two known VPC CIDRs communicating internally
    obs_internal, anom_internal = _analyze_one(
        {"src_ip": "172.31.0.0", "dst_ip": "192.168.255.254", "src_port": 50000, "dst_port": 8080, "bytes": 1000, "action": "ACCEPT"}
    )
    assert obs_internal.traffic_direction == "internal"
    assert obs_internal.source_is_internal is True
    assert obs_internal.destination_is_internal is True
    assert not any(a.anomaly_type == "unusual_outbound_port" for a in anom_internal)

    # Just outside 172.31.0.0/16 -> 172.32.0.1 is external
    obs_boundary, anom_boundary = _analyze_one(
        {"src_ip": "172.31.255.254", "dst_ip": "172.32.0.1", "src_port": 50000, "dst_port": 8080, "bytes": 1000, "action": "ACCEPT"}
    )
    assert obs_boundary.traffic_direction == "outbound"
    assert obs_boundary.destination_is_internal is False
    assert any(a.anomaly_type == "unusual_outbound_port" for a in anom_boundary)


def test_unknown_direction_and_missing_ip_or_port() -> None:
    # No known VPC CIDRs -> unknown
    obs_no_cidr, anom_no_cidr = _analyze_one(
        {"src_ip": "10.0.0.5", "dst_ip": "198.51.100.1", "src_port": 50000, "dst_port": 8080, "bytes": 100},
        cidrs=[],
    )
    assert obs_no_cidr.traffic_direction == "unknown"
    assert not any(a.anomaly_type == "unusual_outbound_port" for a in anom_no_cidr)

    # Missing IP -> unknown
    obs_missing_ip, _ = _analyze_one({"dst_ip": "198.51.100.1", "dst_port": 8080})
    assert obs_missing_ip.traffic_direction == "unknown"

    # Missing port on outbound -> no port anomaly
    obs_missing_port, anom_missing_port = _analyze_one(
        {"src_ip": "172.31.1.5", "dst_ip": "198.51.100.1", "bytes": 100}
    )
    assert obs_missing_port.traffic_direction == "outbound"
    assert obs_missing_port.evaluated_port is None
    assert not any(a.anomaly_type == "unusual_outbound_port" for a in anom_missing_port)
