"""Normalized network telemetry ingestion for Flow Logs, Route 53 DNS, and Firewall."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from backend.network.schemas import NetworkObservation


def _obs_id(source_type: str, seed: str) -> str:
    digest = hashlib.sha256(f"{source_type}|{seed}".encode("utf-8")).hexdigest()[:16]
    return f"netobs-{digest}"


def _epoch_to_iso(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return datetime.fromtimestamp(float(val), tz=timezone.utc).isoformat()
    s = str(val).strip()
    if s.isdigit():
        return datetime.fromtimestamp(int(s), tz=timezone.utc).isoformat()
    return s


def _safe_int(val: Any) -> int | None:
    if val is None or val == "-":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


class NetworkTelemetryIngestor:
    """Normalizes VPC Flow Logs, Route 53 Resolver DNS logs, and Network Firewall logs."""

    def parse_vpc_flow_logs(
        self,
        records: list[str | dict[str, Any]],
        *,
        is_synthetic: bool = False,
    ) -> list[NetworkObservation]:
        """Parse standard AWS Flow Log v2 lines or dict records into NetworkObservations."""
        observations: list[NetworkObservation] = []
        for idx, rec in enumerate(records):
            if isinstance(rec, str):
                parts = rec.strip().split()
                if len(parts) < 14 or parts[0] == "version":
                    continue
                # Standard v2 format:
                # version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status
                data = {
                    "account_id": parts[1],
                    "interface_id": parts[2],
                    "src_ip": parts[3],
                    "dst_ip": parts[4],
                    "src_port": _safe_int(parts[5]),
                    "dst_port": _safe_int(parts[6]),
                    "protocol": parts[7],
                    "packets": _safe_int(parts[8]),
                    "bytes_transferred": _safe_int(parts[9]),
                    "start_time": _epoch_to_iso(parts[10]),
                    "end_time": _epoch_to_iso(parts[11]),
                    "action": parts[12],
                    "flow_status": parts[13],
                }
            else:
                data = {
                    "account_id": rec.get("account_id") or rec.get("account-id"),
                    "vpc_id": rec.get("vpc_id") or rec.get("vpc-id"),
                    "interface_id": rec.get("interface_id") or rec.get("interface-id"),
                    "workload_id": rec.get("workload_id"),
                    "src_ip": rec.get("src_ip") or rec.get("srcaddr"),
                    "dst_ip": rec.get("dst_ip") or rec.get("dstaddr"),
                    "src_port": _safe_int(rec.get("src_port") or rec.get("srcport")),
                    "dst_port": _safe_int(rec.get("dst_port") or rec.get("dstport")),
                    "protocol": str(rec.get("protocol")) if rec.get("protocol") is not None else None,
                    "packets": _safe_int(rec.get("packets")),
                    "bytes_transferred": _safe_int(rec.get("bytes_transferred") or rec.get("bytes")),
                    "start_time": _epoch_to_iso(rec.get("start_time") or rec.get("start")),
                    "end_time": _epoch_to_iso(rec.get("end_time") or rec.get("end")),
                    "action": rec.get("action"),
                    "flow_status": rec.get("flow_status") or rec.get("log-status"),
                }

            seed = f"{data.get('interface_id')}|{data.get('src_ip')}|{data.get('dst_ip')}|{data.get('dst_port')}|{data.get('start_time')}|{idx}"
            observations.append(
                NetworkObservation(
                    observation_id=_obs_id("vpc_flow_logs", seed),
                    source_type="vpc_flow_logs",
                    is_synthetic=is_synthetic,
                    **data,
                )
            )
        return observations

    def parse_route53_query_logs(
        self,
        records: list[dict[str, Any]],
        *,
        is_synthetic: bool = False,
    ) -> list[NetworkObservation]:
        """Normalize Route 53 Resolver DNS query logs."""
        observations: list[NetworkObservation] = []
        for idx, rec in enumerate(records):
            qname = str(rec.get("query_name") or "").rstrip(".")
            ts = str(rec.get("query_timestamp") or rec.get("timestamp") or "")
            src = rec.get("srcaddr") or rec.get("src_ip")
            answers = [
                str(ans.get("Rdata"))
                for ans in (rec.get("answers") or [])
                if isinstance(ans, dict) and ans.get("Rdata")
            ]
            seed = f"{qname}|{src}|{ts}|{idx}"
            observations.append(
                NetworkObservation(
                    observation_id=_obs_id("route53_resolver", seed),
                    source_type="route53_resolver",
                    account_id=rec.get("account_id"),
                    vpc_id=rec.get("vpc_id"),
                    workload_id=rec.get("workload_id"),
                    src_ip=src,
                    src_port=_safe_int(rec.get("srcport")),
                    protocol=rec.get("transport"),
                    start_time=ts or None,
                    end_time=ts or None,
                    query_name=qname or None,
                    query_type=rec.get("query_type"),
                    response_code=rec.get("rcode") or rec.get("response_code"),
                    resolver_endpoint=(rec.get("srcids") or {}).get("resolver_endpoint")
                    or rec.get("resolver_endpoint"),
                    resolved_ips=answers,
                    is_synthetic=is_synthetic,
                )
            )
        return observations

    def parse_network_firewall_logs(
        self,
        records: list[dict[str, Any]],
        *,
        is_synthetic: bool = False,
    ) -> list[NetworkObservation]:
        """Normalize AWS Network Firewall alert/flow/TLS log events."""
        observations: list[NetworkObservation] = []
        for idx, rec in enumerate(records):
            event = rec.get("event") if isinstance(rec.get("event"), dict) else rec
            ts = str(event.get("timestamp") or rec.get("event_timestamp") or "")
            src_ip = event.get("src_ip")
            dst_ip = event.get("dest_ip") or event.get("dst_ip")
            alert = event.get("alert") or {}
            tls = event.get("tls") or {}
            sni = tls.get("sni") or event.get("http", {}).get("hostname")
            seed = f"{src_ip}|{dst_ip}|{sni}|{ts}|{idx}"

            observations.append(
                NetworkObservation(
                    observation_id=_obs_id("network_firewall", seed),
                    source_type="network_firewall",
                    workload_id=rec.get("workload_id"),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=_safe_int(event.get("src_port")),
                    dst_port=_safe_int(event.get("dest_port") or event.get("dst_port")),
                    protocol=event.get("proto") or event.get("protocol"),
                    bytes_transferred=_safe_int((event.get("flow") or {}).get("bytes_toserver")),
                    start_time=ts or None,
                    end_time=ts or None,
                    action=alert.get("action") or event.get("action") or "allowed",
                    rule_info=alert.get("signature") or event.get("rule_info"),
                    app_protocol=event.get("app_proto") or event.get("app_protocol"),
                    query_name=sni,
                    is_synthetic=is_synthetic,
                )
            )
        return observations
