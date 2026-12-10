"""Thread-safe in-memory store for Phase 8 network intelligence artifacts."""

from __future__ import annotations

import threading

from backend.network.provider_registry import AIProviderRegistry
from backend.network.schemas import (
    NetworkAnomaly,
    NetworkAsset,
    NetworkBaseline,
    NetworkCorrelationEdge,
    NetworkCoverageReport,
    NetworkDestination,
    NetworkObservation,
    NetworkSecurityFinding,
)


class NetworkIntelligenceStore:
    """Stores discovered network assets, observations, destinations, anomalies, and findings."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.provider_registry = AIProviderRegistry()
        self.assets: dict[str, NetworkAsset] = {}
        self.observations: dict[str, NetworkObservation] = {}
        self.destinations: dict[str, NetworkDestination] = {}
        self.baselines: dict[str, NetworkBaseline] = {}
        self.anomalies: dict[str, NetworkAnomaly] = {}
        self.findings: dict[str, NetworkSecurityFinding] = {}
        self.correlations: dict[str, NetworkCorrelationEdge] = {}
        self.coverage: NetworkCoverageReport = NetworkCoverageReport()

    def clear_observations(self) -> None:
        with self._lock:
            self.assets.clear()
            self.observations.clear()
            self.destinations.clear()
            self.baselines.clear()
            self.anomalies.clear()
            self.findings.clear()
            self.correlations.clear()
            self.coverage = NetworkCoverageReport()

    def save_run(
        self,
        *,
        assets: list[NetworkAsset],
        observations: list[NetworkObservation],
        destinations: list[NetworkDestination],
        baselines: dict[str, NetworkBaseline],
        anomalies: list[NetworkAnomaly],
        findings: list[NetworkSecurityFinding],
        correlations: list[NetworkCorrelationEdge],
        coverage: NetworkCoverageReport,
    ) -> None:
        with self._lock:
            for a in assets:
                self.assets[a.asset_id] = a
            for o in observations:
                self.observations[o.observation_id] = o
            for d in destinations:
                self.destinations[d.destination_id] = d
            self.baselines.update(baselines)
            for an in anomalies:
                self.anomalies[an.anomaly_id] = an
            for f in findings:
                self.findings[f.finding_id] = f
            for c in correlations:
                self.correlations[c.correlation_id] = c
            self.coverage = coverage
