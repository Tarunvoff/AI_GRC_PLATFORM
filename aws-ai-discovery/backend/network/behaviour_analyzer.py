"""Statistically explainable network behavioural analytics and exfiltration indicators."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import statistics
from collections import Counter, defaultdict

from backend.network.schemas import (
    DestinationClassification,
    NetworkAnomaly,
    NetworkBaseline,
    NetworkDestination,
    NetworkObservation,
)

_STANDARD_PORTS = frozenset({53, 80, 123, 443})


def _anom_id(anom_type: str, seed: str) -> str:
    digest = hashlib.sha256(f"{anom_type}|{seed}".encode("utf-8")).hexdigest()[:14]
    return f"anom-{digest}"


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _parse_networks(vpc_cidrs: list[str] | None) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    for cidr in vpc_cidrs or []:
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))  # type: ignore[arg-type]
        except ValueError:
            continue
    return nets


def _ip_in_networks(ip_str: str | None, nets: list[ipaddress.IPv4Network]) -> bool | None:
    if not ip_str or not nets:
        return None
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    return any(addr in net for net in nets)


def classify_flow_direction(
    obs: NetworkObservation,
    vpc_networks: list[ipaddress.IPv4Network],
) -> tuple[str, bool | None, bool | None, int | None, str]:
    """Classify flow direction against known VPC CIDRs and determine evaluated port."""
    src_internal = _ip_in_networks(obs.src_ip, vpc_networks)
    dst_internal = _ip_in_networks(obs.dst_ip, vpc_networks)

    if src_internal is None or dst_internal is None:
        return (
            "unknown",
            src_internal,
            dst_internal,
            None,
            "Direction unknown: missing IP address or no known VPC CIDR ranges.",
        )

    if src_internal and not dst_internal:
        return (
            "outbound",
            True,
            False,
            obs.dst_port,
            f"Outbound flow from VPC IP {obs.src_ip} to external {obs.dst_ip}; evaluating remote dst_port={obs.dst_port}.",
        )

    if not src_internal and dst_internal:
        # Check for reverse-direction return traffic (remote well-known service port -> local ephemeral port)
        if (
            obs.src_port is not None
            and obs.src_port in _STANDARD_PORTS
            and obs.dst_port is not None
            and obs.dst_port >= 1024
        ):
            return (
                "inbound",
                False,
                True,
                obs.src_port,
                f"Inbound return traffic from remote service port {obs.src_port} to local ephemeral port {obs.dst_port}; not an unusual outbound port.",
            )
        return (
            "inbound",
            False,
            True,
            obs.dst_port,
            f"Inbound flow to local VPC IP {obs.dst_ip} on local service dst_port={obs.dst_port}; not evaluated as outbound egress.",
        )

    if src_internal and dst_internal:
        return (
            "internal",
            True,
            True,
            obs.dst_port,
            f"Internal VPC-to-VPC flow between {obs.src_ip} and {obs.dst_ip} on dst_port={obs.dst_port}.",
        )

    return (
        "unknown",
        False,
        False,
        None,
        "Neither source nor destination IP belongs to a known VPC CIDR.",
    )


class NetworkBehaviourAnalyzer:
    """Computes median/MAD baselines and detects explainable outbound anomalies."""

    def build_baselines(
        self, historical_observations: list[NetworkObservation]
    ) -> dict[str, NetworkBaseline]:
        """Build workload baselines only when >= 3 historical observations exist."""
        by_wl: dict[str, list[NetworkObservation]] = defaultdict(list)
        for obs in historical_observations:
            if obs.workload_id:
                by_wl[obs.workload_id].append(obs)

        baselines: dict[str, NetworkBaseline] = {}
        for wl_id, items in by_wl.items():
            if len(items) < 3:
                # Never invent statistical baselines when history is insufficient.
                continue
            byte_vals = [float(o.bytes_transferred or 0) for o in items]
            med_bytes = statistics.median(byte_vals)
            mad_bytes = statistics.median([abs(b - med_bytes) for b in byte_vals])

            # Group by hour/window or treat per-observation frequency
            by_dest = Counter(o.query_name or o.dst_ip or "unknown" for o in items)
            freq_vals = [float(v) for v in by_dest.values()]
            med_conn = statistics.median(freq_vals)
            mad_conn = statistics.median([abs(c - med_conn) for c in freq_vals])

            timestamps = [t for o in items for t in (o.start_time, o.end_time) if t]
            baselines[wl_id] = NetworkBaseline(
                workload_id=wl_id,
                sample_count=len(items),
                median_bytes=round(med_bytes, 2),
                mad_bytes=round(mad_bytes, 2),
                median_connections=round(med_conn, 2),
                mad_connections=round(mad_conn, 2),
                known_destinations=sorted(by_dest.keys()),
                known_ports=sorted({o.dst_port for o in items if o.dst_port is not None}),
                window_start=min(timestamps) if timestamps else None,
                window_end=max(timestamps) if timestamps else None,
            )
        return baselines

    def analyze(
        self,
        observations: list[NetworkObservation],
        destinations_by_name: dict[str, NetworkDestination],
        baselines: dict[str, NetworkBaseline] | None = None,
        *,
        vpc_cidrs: list[str] | None = None,
        high_volume_threshold_bytes: int = 50_000_000,
    ) -> list[NetworkAnomaly]:
        """Detect behavioural anomalies and possible exfiltration indicators."""
        baselines = baselines or {}
        vpc_networks = _parse_networks(vpc_cidrs)
        anomalies: list[NetworkAnomaly] = []

        for obs in observations:
            if obs.source_type in {"vpc_flow_logs", "network_firewall"}:
                direction, src_int, dst_int, eval_port, reason = classify_flow_direction(
                    obs, vpc_networks
                )
                obs.traffic_direction = direction
                obs.source_is_internal = src_int
                obs.destination_is_internal = dst_int
                obs.evaluated_port = eval_port
                obs.port_evaluation_reason = reason

        # 1. Repeated rejected connections
        rejected_by_src: dict[str, list[NetworkObservation]] = defaultdict(list)
        for obs in observations:
            if (obs.action or "").upper() in {"REJECT", "DROP", "BLOCK", "DENY"}:
                key = obs.workload_id or obs.src_ip or "unknown"
                rejected_by_src[key].append(obs)

        for key, rej in rejected_by_src.items():
            if len(rej) >= 3:
                anomalies.append(
                    NetworkAnomaly(
                        anomaly_id=_anom_id("repeated_rejected_connections", key),
                        anomaly_type="repeated_rejected_connections",
                        workload_id=rej[0].workload_id,
                        destination=rej[0].dst_ip or rej[0].query_name,
                        observed_behaviour=f"{len(rej)} rejected outbound/network connections.",
                        baseline="Normal operation expects < 3 rejected connection attempts.",
                        deviation=f"+{len(rej) - 2} rejected attempts above threshold.",
                        evidence_source=rej[0].source_type,
                        time_window=f"{rej[0].start_time or 'unknown'} -> {rej[-1].end_time or 'unknown'}",
                        confidence=0.85,
                        explanation="Repeated blocked/rejected connections may indicate misconfiguration or unauthorized outbound probing.",
                        evidence_ids=[o.observation_id for o in rej],
                    )
                )

        # 2. Direction-aware unusual outbound port detection
        for obs in observations:
            if (
                obs.source_type in {"vpc_flow_logs", "network_firewall"}
                and obs.traffic_direction == "outbound"
                and obs.evaluated_port is not None
                and obs.evaluated_port not in _STANDARD_PORTS
                and obs.evaluated_port < 49152
            ):
                anomalies.append(
                    NetworkAnomaly(
                        anomaly_id=_anom_id("unusual_outbound_port", obs.observation_id),
                        anomaly_type="unusual_outbound_port",
                        workload_id=obs.workload_id,
                        destination=obs.dst_ip or obs.query_name,
                        observed_behaviour=f"Outbound traffic to non-standard remote port {obs.evaluated_port}.",
                        baseline=f"Expected standard egress ports {sorted(_STANDARD_PORTS)}.",
                        deviation=f"Outbound dst_port {obs.evaluated_port} outside standard web/DNS/NTP ports.",
                        evidence_source=obs.source_type,
                        time_window=f"{obs.start_time or 'unknown'} -> {obs.end_time or 'unknown'}",
                        confidence=0.70,
                        explanation=obs.port_evaluation_reason
                        or "Non-standard outbound destination port observed.",
                        traffic_direction=obs.traffic_direction,
                        evaluated_port=obs.evaluated_port,
                        port_evaluation_reason=obs.port_evaluation_reason,
                        evidence_ids=[obs.observation_id],
                    )
                )

        # 3. DNS suspicious / tunneling patterns (never claim DNS alone proves exfiltration)
        dns_counts: dict[str, list[NetworkObservation]] = defaultdict(list)
        for obs in observations:
            if obs.source_type == "route53_resolver" and obs.query_name:
                dns_counts[obs.query_name].append(obs)
                labels = obs.query_name.split(".")
                longest_sub = max((len(lbl) for lbl in labels[:-2]), default=0)
                ent = _shannon_entropy(labels[0]) if labels else 0.0
                if longest_sub >= 36 or ent >= 4.0:
                    anomalies.append(
                        NetworkAnomaly(
                            anomaly_id=_anom_id("suspicious_dns_activity", obs.observation_id),
                            anomaly_type="suspicious_dns_activity",
                            workload_id=obs.workload_id,
                            destination=obs.query_name,
                            observed_behaviour=f"High-entropy/long subdomain DNS query (len={longest_sub}, entropy={ent:.2f}).",
                            baseline="Normal DNS labels are < 36 chars with entropy < 4.0.",
                            deviation=f"Label length={longest_sub}, entropy={ent:.2f}.",
                            evidence_source="route53_resolver",
                            time_window=obs.start_time or "unknown",
                            confidence=0.60,
                            explanation="DNS pattern warrants review; DNS query metadata alone does not confirm model invocation or exfiltration.",
                            evidence_ids=[obs.observation_id],
                        )
                    )

        # 4. Outbound volume & possible exfiltration + baseline deviations
        by_wl_dest: dict[tuple[str, str], list[NetworkObservation]] = defaultdict(list)
        for obs in observations:
            dest = (obs.query_name or obs.dst_ip or "").lower()
            if dest:
                by_wl_dest[(obs.workload_id or obs.src_ip or "unknown", dest)].append(obs)

        for (wl_key, dest), items in by_wl_dest.items():
            total_bytes = sum(o.bytes_transferred or 0 for o in items)
            dest_info = destinations_by_name.get(dest)
            base = baselines.get(wl_key)

            # Baseline deviation check
            is_volume_anomaly = False
            baseline_desc = f"Threshold < {high_volume_threshold_bytes} bytes"
            deviation_desc = ""
            if base is not None:
                upper = base.median_bytes + max(3.0 * base.mad_bytes, 1_000_000.0)
                if total_bytes > upper:
                    is_volume_anomaly = True
                    baseline_desc = f"Historical median={base.median_bytes}B, MAD={base.mad_bytes}B (n={base.sample_count})"
                    deviation_desc = f"Observed {total_bytes}B exceeds median + 3*MAD ({upper:.0f}B)."
            elif total_bytes >= high_volume_threshold_bytes:
                is_volume_anomaly = True
                deviation_desc = f"Observed {total_bytes}B exceeds deterministic threshold ({high_volume_threshold_bytes}B)."

            if base is not None and dest not in base.known_destinations:
                anomalies.append(
                    NetworkAnomaly(
                        anomaly_id=_anom_id("first_seen_destination", f"{wl_key}:{dest}"),
                        anomaly_type="unexpected_external_destination",
                        workload_id=items[0].workload_id,
                        destination=dest,
                        observed_behaviour=f"First-seen outbound destination '{dest}'.",
                        baseline=f"Known destinations: {len(base.known_destinations)} historical targets.",
                        deviation="Destination absent from historical baseline.",
                        evidence_source=items[0].source_type,
                        time_window=f"{items[0].start_time or 'unknown'} -> {items[-1].end_time or 'unknown'}",
                        confidence=0.70,
                        explanation="Workload communicated with a destination not seen in its historical baseline.",
                        evidence_ids=[o.observation_id for o in items],
                    )
                )

            if is_volume_anomaly:
                anom_type = (
                    "possible_data_exfiltration"
                    if (
                        dest_info is not None
                        and dest_info.classification
                        in {
                            DestinationClassification.UNKNOWN_ENDPOINT,
                            DestinationClassification.SUSPECTED_AI_ENDPOINT,
                        }
                    )
                    else "unusual_outbound_volume"
                )
                anomalies.append(
                    NetworkAnomaly(
                        anomaly_id=_anom_id(anom_type, f"{wl_key}:{dest}"),
                        anomaly_type=anom_type,
                        workload_id=items[0].workload_id,
                        destination=dest,
                        observed_behaviour=f"Transferred {total_bytes} bytes across {len(items)} observation(s) to '{dest}'.",
                        baseline=baseline_desc,
                        deviation=deviation_desc,
                        evidence_source=items[0].source_type,
                        time_window=f"{items[0].start_time or 'unknown'} -> {items[-1].end_time or 'unknown'}",
                        confidence=0.72 if anom_type == "unusual_outbound_volume" else 0.68,
                        explanation=(
                            "Large outbound transfer observed. Encrypted flow metadata does not reveal "
                            "payload contents; labeled 'possible_data_exfiltration' pending application/audit corroboration."
                        ),
                        evidence_ids=[o.observation_id for o in items],
                    )
                )

        return anomalies
