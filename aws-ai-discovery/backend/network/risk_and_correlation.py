"""Network-to-agent correlation, network risk engine, and telemetry coverage."""

from __future__ import annotations

import hashlib

from backend.discovery.normalizer import utc_now_iso
from backend.intelligence.schemas.classification import ClassifiedWorkload
from backend.network.schemas import (
    DestinationClassification,
    NetworkAnomaly,
    NetworkAsset,
    NetworkCorrelationEdge,
    NetworkCoverageReport,
    NetworkDestination,
    NetworkObservation,
    NetworkSecurityFinding,
)
from backend.observability.schemas import ExecutionEvent


def _hash_id(prefix: str, seed: str) -> str:
    return f"{prefix}-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:14]}"


class NetworkCorrelator:
    """Correlates Agent -> Execution -> Workload -> ENI -> Connection -> Destination."""

    def correlate(
        self,
        assets: list[NetworkAsset],
        observations: list[NetworkObservation],
        executions: list[ExecutionEvent] | None = None,
    ) -> list[NetworkCorrelationEdge]:
        """Build defensible correlations using explicit IDs/IPs (never timestamp alone)."""
        assets_by_eni = {a.eni_id: a for a in assets if a.eni_id}
        assets_by_ip = {a.private_ip: a for a in assets if a.private_ip}
        assets_by_wl = {a.workload_id: a for a in assets if a.workload_id}

        exec_by_wl: dict[str, list[ExecutionEvent]] = {}
        for ev in executions or []:
            exec_by_wl.setdefault(ev.workload_id, []).append(ev)

        edges: list[NetworkCorrelationEdge] = []
        for obs in observations:
            asset = None
            confidence = 0.0
            missing: list[str] = []

            if obs.interface_id and obs.interface_id in assets_by_eni:
                asset = assets_by_eni[obs.interface_id]
                confidence = 0.90
            elif obs.src_ip and obs.src_ip in assets_by_ip:
                asset = assets_by_ip[obs.src_ip]
                confidence = 0.75 if not asset.uncertain else 0.40
            elif obs.workload_id and obs.workload_id in assets_by_wl:
                asset = assets_by_wl[obs.workload_id]
                confidence = 0.70

            wl_id = obs.workload_id or (asset.workload_id if asset else None)
            if asset is None:
                missing.append("missing_eni_or_ip_asset_mapping")
            if wl_id is None:
                missing.append("missing_workload_correlation")

            matched_execs = exec_by_wl.get(wl_id or "", [])
            exec_ev = matched_execs[0] if matched_execs else None
            if exec_ev is None:
                missing.append("missing_agent_execution_correlation")

            dest = obs.query_name or obs.dst_ip
            edges.append(
                NetworkCorrelationEdge(
                    correlation_id=_hash_id("ncorr", f"{obs.observation_id}|{wl_id}|{asset.eni_id if asset else ''}"),
                    agent_id=exec_ev.agent_id if exec_ev else None,
                    execution_id=exec_ev.execution_id if exec_ev else None,
                    workload_id=wl_id,
                    eni_id=asset.eni_id if asset else obs.interface_id,
                    observation_id=obs.observation_id,
                    destination=dest,
                    tool_or_api=exec_ev.tool_name or exec_ev.model_id if exec_ev else obs.app_protocol,
                    outcome=obs.action or (exec_ev.outcome if exec_ev else None),
                    confidence=confidence if not missing else min(confidence or 0.35, 0.75),
                    evidence_ids=[obs.observation_id] + ([exec_ev.event_id] if exec_ev else []),
                    missing_evidence=missing,
                )
            )
        return edges


class NetworkRiskEngine:
    """Produces explainable NetworkSecurityFindings with evidence-backed ATLAS/OWASP tags."""

    def evaluate(
        self,
        anomalies: list[NetworkAnomaly],
        destinations: list[NetworkDestination],
    ) -> list[NetworkSecurityFinding]:
        now = utc_now_iso()
        findings: list[NetworkSecurityFinding] = []

        for anom in anomalies:
            sev = "medium"
            mitre_atlas: str | None = None
            owasp: str | None = None
            mapping_rationale = "No MITRE ATLAS or OWASP mapping applied; evidence indicates generic network anomaly."

            if anom.anomaly_type == "possible_data_exfiltration":
                sev = "high"
                mitre_atlas = "AML.T0024 (Exfiltration via Cyber Means)"
                owasp = "OWASP-LLM06 (Sensitive Information Disclosure)"
                mapping_rationale = "Mapped due to high-volume outbound transfer to unverified/external destination."
            elif anom.anomaly_type == "repeated_rejected_connections":
                sev = "medium"
                mapping_rationale = "Not mapped to an AI attack technique; repeated denied egress may be misconfiguration."
            elif anom.anomaly_type == "suspicious_dns_activity":
                sev = "medium"
                mapping_rationale = "Not mapped to exfiltration; DNS query entropy alone is insufficient to confirm data exfiltration."

            findings.append(
                NetworkSecurityFinding(
                    finding_id=_hash_id("netgov", anom.anomaly_id),
                    finding_type=anom.anomaly_type,
                    resource_or_workload_id=anom.workload_id or "unattributed-workload",
                    destination=anom.destination,
                    severity=sev,
                    confidence=anom.confidence,
                    evidence_references=anom.evidence_ids,
                    observation_window=anom.time_window,
                    risk_explanation=anom.explanation,
                    potential_impact="Potential unauthorized egress, shadow AI usage, or data exposure.",
                    recommended_mitigation="Inspect workload IAM/egress security groups, enable VPC Flow Logs/Route 53 Resolver logging, and verify destination ownership.",
                    mitre_atlas=mitre_atlas,
                    owasp_mapping=owasp,
                    mapping_rationale=mapping_rationale,
                    detected_at=now,
                )
            )

        for dest in destinations:
            if dest.classification == DestinationClassification.SUSPECTED_AI_ENDPOINT:
                findings.append(
                    NetworkSecurityFinding(
                        finding_id=_hash_id("netgov", f"suspected_ai:{dest.destination}"),
                        finding_type="unusual_ai_provider_communication",
                        resource_or_workload_id="network-egress",
                        destination=dest.destination,
                        severity="low",
                        confidence=dest.confidence,
                        evidence_references=[dest.destination_id],
                        observation_window=f"{dest.first_seen or 'unknown'} -> {dest.last_seen or 'unknown'}",
                        risk_explanation=f"Network/DNS metadata matched AI provider '{dest.provider_name}' without application-level corroboration.",
                        potential_impact="Possible unapproved or shadow AI API integration.",
                        recommended_mitigation="Correlate with CloudWatch application logs and verify approved AI provider usage.",
                        mitre_atlas=None,
                        owasp_mapping=None,
                        mapping_rationale="Not mapped to ATLAS/OWASP because DNS/network metadata alone does not confirm model invocation.",
                        detected_at=now,
                    )
                )

        return findings


class NetworkCoverageCalculator:
    """Computes network observability coverage separately from security risk."""

    def compute(
        self,
        *,
        assets: list[NetworkAsset],
        observations: list[NetworkObservation],
        workloads: list[ClassifiedWorkload],
        permission_errors: list[str],
        has_app_logs: bool,
        has_cloudtrail: bool,
    ) -> NetworkCoverageReport:
        sources = {o.source_type for o in observations}
        vpc_flow = "vpc_flow_logs" in sources
        r53_dns = "route53_resolver" in sources
        nfw = "network_firewall" in sources
        eni_corr = any(a.workload_id is not None for a in assets)

        missing: list[str] = []
        if not vpc_flow:
            missing.append("vpc_flow_logs")
        if not r53_dns:
            missing.append("route53_resolver_logs")
        if not nfw:
            missing.append("network_firewall_logs")
        if not has_app_logs:
            missing.append("application_logs")
        if not has_cloudtrail:
            missing.append("cloudtrail")
        if not eni_corr:
            missing.append("workload_eni_correlation")

        correlated_wls = {a.workload_id for a in assets if a.workload_id}
        incomplete_wls = [
            w.workload_name for w in workloads if w.workload_id not in correlated_wls
        ]

        available_count = sum([vpc_flow, r53_dns, nfw, has_app_logs, has_cloudtrail, eni_corr])
        if available_count == 6:
            status = "full"
        elif available_count >= 2:
            status = "partial"
        else:
            status = "insufficient_visibility"

        return NetworkCoverageReport(
            vpc_flow_logs_available=vpc_flow,
            route53_resolver_logs_available=r53_dns,
            network_firewall_logs_available=nfw,
            application_logs_available=has_app_logs,
            cloudtrail_available=has_cloudtrail,
            workload_eni_correlation_available=eni_corr,
            visibility_status=status,
            missing_sources=missing,
            permission_errors=permission_errors,
            workloads_with_incomplete_visibility=incomplete_wls,
        )
