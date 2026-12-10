"""Repository for persisting and querying discovery, workload, and governance records."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from backend.discovery.schemas.resource import DiscoveryReport
from backend.governance.schemas import GovernanceFinding
from backend.intelligence.schemas.classification import ClassifiedWorkload
from backend.observability.schemas import ExecutionEvent
from backend.storage.models import (
    ExecutionEventRecord,
    GovernanceFindingRecord,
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
