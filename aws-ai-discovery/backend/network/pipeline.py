"""End-to-end Phase 8 Network Intelligence orchestrator."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.schemas.resource import DiscoveryReport
from backend.intelligence.schemas.classification import (
    ClassifiedWorkload,
    WorkloadClassification,
)
from backend.intelligence.workload_detector import WorkloadDetector
from backend.network.asset_correlator import NetworkAssetCorrelator
from backend.network.behaviour_analyzer import NetworkBehaviourAnalyzer
from backend.network.cloudwatch_collector import CloudWatchNetworkCollector
from backend.network.risk_and_correlation import (
    NetworkCorrelator,
    NetworkCoverageCalculator,
    NetworkRiskEngine,
)
from backend.network.schemas import NetworkDestination, NetworkObservation
from backend.network.store import NetworkIntelligenceStore
from backend.observability.schemas import ExecutionEvent


class NetworkIntelligencePipeline:
    """Coordinates network asset correlation, attribution, analytics, and risk scoring."""

    def __init__(
        self,
        store: NetworkIntelligenceStore | None = None,
        cw_collector: CloudWatchNetworkCollector | None = None,
    ) -> None:
        self.store = store or NetworkIntelligenceStore()
        self.asset_correlator = NetworkAssetCorrelator()
        self.cw_collector = cw_collector or CloudWatchNetworkCollector()
        self.behaviour_analyzer = NetworkBehaviourAnalyzer()
        self.correlator = NetworkCorrelator()
        self.risk_engine = NetworkRiskEngine()
        self.coverage_calc = NetworkCoverageCalculator()

    def run(
        self,
        *,
        session_manager: AWSSessionManager | None,
        report: DiscoveryReport,
        workloads: list[ClassifiedWorkload],
        observations: list[NetworkObservation] | None = None,
        historical_observations: list[NetworkObservation] | None = None,
        execution_events: list[ExecutionEvent] | None = None,
    ) -> dict[str, Any]:
        """Run Phase 8 analysis and update the NetworkIntelligenceStore."""
        candidates, _ = WorkloadDetector().detect_workloads(report.resources)
        assets, perm_errors = self.asset_correlator.discover_and_correlate(
            session_manager, candidates, regions=report.regions
        )
        vpc_cidrs = self.asset_correlator.discover_vpc_cidrs(
            session_manager, regions=report.regions
        )

        if observations is None and session_manager is not None:
            collected_obs, cw_errors = self.cw_collector.collect(
                session_manager, regions=report.regions, assets=assets
            )
            perm_errors.extend(cw_errors)
            obs_list = collected_obs
        else:
            obs_list = list(observations or [])
        # Correlate DNS answers (resolved IP -> domain) from Route 53 Resolver observations
        ip_to_domain: dict[str, str] = {}
        for obs in obs_list:
            if obs.source_type == "route53_resolver" and obs.query_name:
                for rip in obs.resolved_ips:
                    ip_to_domain[rip] = obs.query_name

        by_dest: dict[str, list[NetworkObservation]] = defaultdict(list)
        for obs in obs_list:
            if not obs.query_name and obs.dst_ip and obs.dst_ip in ip_to_domain:
                obs.query_name = ip_to_domain[obs.dst_ip]
            dest = (obs.query_name or obs.dst_ip or "").strip().lower()
            if dest:
                by_dest[dest].append(obs)

        corroborated_ai = any(
            w.classification
            in {
                WorkloadClassification.CONFIRMED_AI_APPLICATION,
                WorkloadClassification.CONFIRMED_AI_AGENT,
            }
            for w in workloads
        )

        destinations: list[NetworkDestination] = []
        dest_by_name: dict[str, NetworkDestination] = {}
        for dest_name, dest_obs in by_dest.items():
            wl_ids = {o.workload_id for o in dest_obs if o.workload_id}
            has_corrob = corroborated_ai and any(
                w.workload_id in wl_ids
                and w.classification
                in {
                    WorkloadClassification.CONFIRMED_AI_APPLICATION,
                    WorkloadClassification.CONFIRMED_AI_AGENT,
                }
                for w in workloads
            )
            classified_dest = self.store.provider_registry.classify_destination(
                dest_name, dest_obs, has_app_or_audit_corroboration=has_corrob
            )
            destinations.append(classified_dest)
            dest_by_name[dest_name] = classified_dest

        baselines = self.behaviour_analyzer.build_baselines(historical_observations or [])
        anomalies = self.behaviour_analyzer.analyze(
            obs_list, dest_by_name, baselines, vpc_cidrs=vpc_cidrs
        )
        findings = self.risk_engine.evaluate(anomalies, destinations)
        correlations = self.correlator.correlate(assets, obs_list, execution_events)

        has_app = any(w.telemetry_coverage.application_telemetry_inspected for w in workloads)
        has_ct = any(w.telemetry_coverage.aws_audit_inspected for w in workloads)
        coverage_obs = list(
            {o.observation_id: o for o in [*self.store.observations.values(), *obs_list]}.values()
        )
        coverage = self.coverage_calc.compute(
            assets=assets,
            observations=coverage_obs,
            workloads=workloads,
            permission_errors=perm_errors,
            has_app_logs=has_app,
            has_cloudtrail=has_ct,
        )

        self.store.save_run(
            assets=assets,
            observations=obs_list,
            destinations=destinations,
            baselines=baselines,
            anomalies=anomalies,
            findings=findings,
            correlations=correlations,
            coverage=coverage,
        )

        return {
            "assets_discovered": len(assets),
            "observations_analyzed": len(obs_list),
            "destinations_classified": len(destinations),
            "anomalies_detected": len(anomalies),
            "findings_generated": len(findings),
            "correlations_built": len(correlations),
            "visibility_status": coverage.visibility_status,
        }
