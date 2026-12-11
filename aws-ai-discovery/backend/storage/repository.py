"""Repository for persisting and querying discovery, workload, and governance records."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from backend.discovery.schemas.resource import DiscoveryReport
from backend.governance.schemas import GovernanceFinding
from backend.intelligence.schemas.classification import ClassifiedWorkload
from backend.network.schemas import (
    AIProviderEntry,
    NetworkAnomaly,
    NetworkAsset,
    NetworkBaseline,
    NetworkCorrelationEdge,
    NetworkDestination,
    NetworkObservation,
    NetworkSecurityFinding,
)
from backend.observability.schemas import ExecutionEvent
from backend.storage.models import (
    AIProviderIntelRecord,
    ExecutionEventRecord,
    GovernanceFindingRecord,
    IngestionCheckpointRecord,
    NetworkAnomalyRecord,
    NetworkAssetRecord,
    NetworkBaselineRecord,
    NetworkCorrelationRecord,
    NetworkDestinationRecord,
    NetworkFindingRecord,
    NetworkObservationRecord,
    ResourceRecord,
    ScanRecord,
    WorkloadRecord,
)


class DiscoveryRepository:
    """Data-access layer for Phase 1-3 records."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self.session_factory = session_factory

    def save_scan_report(self, report: DiscoveryReport) -> None:
        """Persist a DiscoveryReport and its NormalizedResource items."""
        with self.session_factory() as session:
            existing = session.get(ScanRecord, report.scan_id)
            if existing is None:
                session.add(
                    ScanRecord(
                        scan_id=report.scan_id,
                        account_id=report.account_id,
                        regions=report.regions,
                        started_at=report.started_at,
                        completed_at=report.completed_at,
                        duration_seconds=report.duration_seconds,
                        total_resources=report.total_resources,
                        counts_by_service=report.counts_by_service,
                        counts_by_region=report.counts_by_region,
                        successful_services=report.successful_services,
                        failed_services=report.failed_services,
                    )
                )
                for res in report.resources:
                    session.add(
                        ResourceRecord(
                            scan_id=report.scan_id,
                            resource_id=res.resource_id,
                            resource_arn=res.resource_arn,
                            resource_name=res.resource_name,
                            service=res.service,
                            resource_type=res.resource_type,
                            region=res.region,
                            account_id=res.account_id,
                            status=res.status,
                            tags=res.tags,
                            extra_metadata=res.metadata,
                            discovered_at=res.discovered_at,
                        )
                    )
            session.commit()

    def save_workloads(self, workloads: list[ClassifiedWorkload]) -> None:
        """Upsert classified workloads."""
        with self.session_factory() as session:
            for wl in workloads:
                session.merge(
                    WorkloadRecord(
                        workload_id=wl.workload_id,
                        workload_name=wl.workload_name,
                        primary_service=wl.primary_service,
                        region=wl.region,
                        account_id=wl.account_id,
                        classification=wl.classification.value,
                        confidence_score=wl.confidence_score,
                        associated_aws_resources=wl.associated_aws_resources,
                        evidence_sources=[s.value for s in wl.evidence_sources],
                        classification_rationale=wl.classification_rationale,
                        first_seen=wl.first_seen,
                        last_seen=wl.last_seen,
                    )
                )
            session.commit()

    def save_findings(self, findings: list[GovernanceFinding]) -> None:
        """Upsert governance findings."""
        with self.session_factory() as session:
            for f in findings:
                session.merge(
                    GovernanceFindingRecord(
                        finding_id=f.finding_id,
                        rule_id=f.rule_id,
                        severity=f.severity.value,
                        title=f.title,
                        description=f.description,
                        service=f.service,
                        region=f.region,
                        resource_id=f.resource_id,
                        workload_id=f.workload_id,
                        recommendation=f.recommendation,
                        detected_at=f.detected_at,
                    )
                )
            session.commit()

    def list_scans(self) -> list[ScanRecord]:
        """Return all persisted discovery scan summaries."""
        with self.session_factory() as session:
            return list(session.scalars(select(ScanRecord)).all())

    def list_workloads(self) -> list[WorkloadRecord]:
        """Return all persisted classified workloads."""
        with self.session_factory() as session:
            return list(session.scalars(select(WorkloadRecord)).all())

    def list_findings(self, *, severity: str | None = None) -> list[GovernanceFindingRecord]:
        """Return persisted governance findings with optional severity filter."""
        with self.session_factory() as session:
            stmt = select(GovernanceFindingRecord)
            if severity:
                stmt = stmt.where(GovernanceFindingRecord.severity == severity.lower())
            return list(session.scalars(stmt).all())

    def save_execution_events(self, events: list[ExecutionEvent]) -> None:
        """Upsert normalized agent execution events."""
        with self.session_factory() as session:
            for ev in events:
                session.merge(
                    ExecutionEventRecord(
                        event_id=ev.event_id,
                        execution_id=ev.execution_id,
                        parent_execution_id=ev.parent_execution_id,
                        workload_id=ev.workload_id,
                        agent_id=ev.agent_id,
                        identity=ev.identity,
                        event_type=ev.event_type.value,
                        timestamp=ev.timestamp,
                        model_provider=ev.model_provider,
                        model_id=ev.model_id,
                        tool_name=ev.tool_name,
                        target_resource=ev.target_resource,
                        action=ev.action,
                        policy_decision=ev.policy_decision,
                        outcome=ev.outcome,
                        trace_id=ev.trace_id,
                        source=ev.source,
                        evidence_confidence=ev.evidence_confidence,
                    )
                )
            session.commit()

    def list_execution_events(self, *, agent_id: str | None = None) -> list[ExecutionEventRecord]:
        """Return persisted execution events with optional agent_id filter."""
        with self.session_factory() as session:
            stmt = select(ExecutionEventRecord)
            if agent_id:
                stmt = stmt.where(ExecutionEventRecord.agent_id == agent_id)
            return list(session.scalars(stmt).all())

    def save_network_snapshot(
        self,
        *,
        assets: list[NetworkAsset],
        observations: list[NetworkObservation],
        destinations: list[NetworkDestination],
        providers: list[AIProviderEntry],
        baselines: list[NetworkBaseline],
        anomalies: list[NetworkAnomaly],
        findings: list[NetworkSecurityFinding],
        correlations: list[NetworkCorrelationEdge],
    ) -> None:
        """Persist Phase 8 network intelligence records idempotently (never storing synthetic obs in prod unless passed)."""
        with self.session_factory() as session:
            for a in assets:
                session.merge(
                    NetworkAssetRecord(
                        asset_id=a.asset_id,
                        vpc_id=a.vpc_id,
                        subnet_id=a.subnet_id,
                        eni_id=a.eni_id,
                        private_ip=a.private_ip,
                        public_ip=a.public_ip,
                        workload_id=a.workload_id,
                        mapping_confidence=a.mapping_confidence,
                        uncertain=1 if a.uncertain else 0,
                        region=a.region,
                        observed_at=a.observed_at,
                    )
                )
            for o in observations:
                if o.is_synthetic:
                    continue
                session.merge(
                    NetworkObservationRecord(
                        observation_id=o.observation_id,
                        source_type=o.source_type,
                        workload_id=o.workload_id,
                        interface_id=o.interface_id,
                        src_ip=o.src_ip,
                        dst_ip=o.dst_ip,
                        dst_port=o.dst_port,
                        bytes_transferred=o.bytes_transferred,
                        query_name=o.query_name,
                        action=o.action,
                        start_time=o.start_time,
                        is_synthetic=0,
                    )
                )
            for d in destinations:
                session.merge(
                    NetworkDestinationRecord(
                        destination_id=d.destination_id,
                        destination=d.destination,
                        classification=d.classification.value,
                        provider_name=d.provider_name,
                        confidence=d.confidence,
                        total_bytes=d.total_bytes,
                        connection_count=d.connection_count,
                    )
                )
            for p in providers:
                session.merge(
                    AIProviderIntelRecord(
                        provider_id=p.provider_id,
                        provider_name=p.provider_name,
                        domain_patterns=p.domain_patterns,
                        service_category=p.service_category,
                        intelligence_source=p.intelligence_source,
                        last_updated=p.last_updated,
                    )
                )
            for b in baselines:
                session.merge(
                    NetworkBaselineRecord(
                        workload_id=b.workload_id,
                        sample_count=b.sample_count,
                        median_bytes=b.median_bytes,
                        mad_bytes=b.mad_bytes,
                        known_destinations=b.known_destinations,
                    )
                )
            for an in anomalies:
                session.merge(
                    NetworkAnomalyRecord(
                        anomaly_id=an.anomaly_id,
                        anomaly_type=an.anomaly_type,
                        workload_id=an.workload_id,
                        destination=an.destination,
                        confidence=an.confidence,
                        explanation=an.explanation,
                        time_window=an.time_window,
                    )
                )
            for f in findings:
                session.merge(
                    NetworkFindingRecord(
                        finding_id=f.finding_id,
                        finding_type=f.finding_type,
                        resource_or_workload_id=f.resource_or_workload_id,
                        destination=f.destination,
                        severity=f.severity,
                        confidence=f.confidence,
                        mitre_atlas=f.mitre_atlas,
                        owasp_mapping=f.owasp_mapping,
                        detected_at=f.detected_at,
                    )
                )
            for c in correlations:
                session.merge(
                    NetworkCorrelationRecord(
                        correlation_id=c.correlation_id,
                        agent_id=c.agent_id,
                        execution_id=c.execution_id,
                        workload_id=c.workload_id,
                        eni_id=c.eni_id,
                        destination=c.destination,
                        confidence=c.confidence,
                    )
                )
            session.commit()

    def list_network_assets(self) -> list[NetworkAssetRecord]:
        with self.session_factory() as session:
            return list(session.scalars(select(NetworkAssetRecord)).all())

    def list_network_findings(self) -> list[NetworkFindingRecord]:
        with self.session_factory() as session:
            return list(session.scalars(select(NetworkFindingRecord)).all())

    def list_network_observations(self) -> list[NetworkObservationRecord]:
        with self.session_factory() as session:
            return list(session.scalars(select(NetworkObservationRecord)).all())

    @staticmethod
    def checkpoint_key(
        account_id: str, region: str, log_group_name: str, source_type: str
    ) -> str:
        import hashlib

        raw = f"{account_id}|{region}|{log_group_name}|{source_type}"
        return f"cp-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]}"

    def get_checkpoint(
        self,
        *,
        account_id: str,
        region: str,
        log_group_name: str,
        source_type: str,
    ) -> IngestionCheckpointRecord | None:
        cp_id = self.checkpoint_key(account_id, region, log_group_name, source_type)
        with self.session_factory() as session:
            return session.get(IngestionCheckpointRecord, cp_id)

    def save_observations_and_checkpoint(
        self,
        *,
        account_id: str,
        region: str,
        log_group_name: str,
        source_type: str,
        observations: list[NetworkObservation],
        last_event_timestamp_ms: int,
        next_token: str | None,
        updated_at: str,
    ) -> None:
        """Atomically persist non-synthetic observations and advance checkpoint."""
        cp_id = self.checkpoint_key(account_id, region, log_group_name, source_type)
        with self.session_factory() as session:
            for o in observations:
                if o.is_synthetic:
                    continue
                session.merge(
                    NetworkObservationRecord(
                        observation_id=o.observation_id,
                        source_type=o.source_type,
                        workload_id=o.workload_id,
                        interface_id=o.interface_id,
                        src_ip=o.src_ip,
                        dst_ip=o.dst_ip,
                        dst_port=o.dst_port,
                        bytes_transferred=o.bytes_transferred,
                        query_name=o.query_name,
                        action=o.action,
                        start_time=o.start_time,
                        is_synthetic=0,
                    )
                )
            existing = session.get(IngestionCheckpointRecord, cp_id)
            prev_count = existing.events_processed if existing else 0
            session.merge(
                IngestionCheckpointRecord(
                    checkpoint_id=cp_id,
                    account_id=account_id,
                    region=region,
                    log_group_name=log_group_name,
                    source_type=source_type,
                    last_event_timestamp_ms=last_event_timestamp_ms,
                    next_token=next_token,
                    events_processed=prev_count + len(observations),
                    updated_at=updated_at,
                )
            )
            session.commit()
