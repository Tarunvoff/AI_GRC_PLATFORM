"""SQLAlchemy ORM models for scans, resources, workloads, evidence, and findings."""

from __future__ import annotations

from sqlalchemy import Float, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.storage.database import Base


class ScanRecord(Base):
    """Persisted Phase 1 discovery scan summary."""

    __tablename__ = "discovery_scans"

    scan_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), index=True)
    regions: Mapped[list[str]] = mapped_column(JSON, default=list)
    started_at: Mapped[str] = mapped_column(String(64))
    completed_at: Mapped[str] = mapped_column(String(64))
    duration_seconds: Mapped[float] = mapped_column(Float)
    total_resources: Mapped[int] = mapped_column(Integer)
    counts_by_service: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    counts_by_region: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    successful_services: Mapped[list[str]] = mapped_column(JSON, default=list)
    failed_services: Mapped[list[str]] = mapped_column(JSON, default=list)


class ResourceRecord(Base):
    """Persisted normalized AWS resource record."""

    __tablename__ = "discovered_resources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(128), index=True)
    resource_id: Mapped[str] = mapped_column(String(512), index=True)
    resource_arn: Mapped[str | None] = mapped_column(String(512), nullable=True)
    resource_name: Mapped[str] = mapped_column(String(256))
    service: Mapped[str] = mapped_column(String(64), index=True)
    resource_type: Mapped[str] = mapped_column(String(64), index=True)
    region: Mapped[str] = mapped_column(String(64), index=True)
    account_id: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(64))
    tags: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    extra_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    discovered_at: Mapped[str] = mapped_column(String(64))


class WorkloadRecord(Base):
    """Persisted Phase 2 classified workload."""

    __tablename__ = "classified_workloads"

    workload_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    workload_name: Mapped[str] = mapped_column(String(256))
    primary_service: Mapped[str] = mapped_column(String(64), index=True)
    region: Mapped[str] = mapped_column(String(64), index=True)
    account_id: Mapped[str] = mapped_column(String(32))
    classification: Mapped[str] = mapped_column(String(64), index=True)
    confidence_score: Mapped[float] = mapped_column(Float)
    associated_aws_resources: Mapped[list[str]] = mapped_column(JSON, default=list)
    evidence_sources: Mapped[list[str]] = mapped_column(JSON, default=list)
    classification_rationale: Mapped[list[str]] = mapped_column(JSON, default=list)
    first_seen: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_seen: Mapped[str | None] = mapped_column(String(64), nullable=True)


class GovernanceFindingRecord(Base):
    """Persisted Phase 3 governance or security posture finding."""

    __tablename__ = "governance_findings"

    finding_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(256))
    description: Mapped[str] = mapped_column(Text)
    service: Mapped[str] = mapped_column(String(64), index=True)
    region: Mapped[str] = mapped_column(String(64))
    resource_id: Mapped[str] = mapped_column(String(512), index=True)
    workload_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    recommendation: Mapped[str] = mapped_column(Text)
    detected_at: Mapped[str] = mapped_column(String(64))


class ExecutionEventRecord(Base):
    """Persisted Phase 7 normalized agent execution event (no prompt/response bodies)."""

    __tablename__ = "agent_execution_events"

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    execution_id: Mapped[str] = mapped_column(String(128), index=True)
    parent_execution_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    workload_id: Mapped[str] = mapped_column(String(128), index=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    identity: Mapped[str | None] = mapped_column(String(256), nullable=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    timestamp: Mapped[str] = mapped_column(String(64), index=True)
    model_provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tool_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    target_resource: Mapped[str | None] = mapped_column(String(512), nullable=True)
    action: Mapped[str | None] = mapped_column(String(128), nullable=True)
    policy_decision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(64))
    trace_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    source: Mapped[str] = mapped_column(String(64))
    evidence_confidence: Mapped[float] = mapped_column(Float)
