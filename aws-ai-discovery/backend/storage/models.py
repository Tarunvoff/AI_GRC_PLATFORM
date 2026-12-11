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


class NetworkAssetRecord(Base):
    """Persisted Phase 8 AWS network asset and workload mapping."""

    __tablename__ = "network_assets"

    asset_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    vpc_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    subnet_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    eni_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    private_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    public_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    workload_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    mapping_confidence: Mapped[float] = mapped_column(Float)
    uncertain: Mapped[int] = mapped_column(Integer, default=0)
    region: Mapped[str] = mapped_column(String(64), index=True)
    observed_at: Mapped[str] = mapped_column(String(64))


class NetworkObservationRecord(Base):
    """Persisted Phase 8 normalized network telemetry observation."""

    __tablename__ = "network_observations"

    observation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    source_type: Mapped[str] = mapped_column(String(64), index=True)
    workload_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    interface_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    bytes_transferred: Mapped[int | None] = mapped_column(Integer, nullable=True)
    query_name: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    action: Mapped[str | None] = mapped_column(String(64), nullable=True)
    start_time: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_synthetic: Mapped[int] = mapped_column(Integer, default=0)


class NetworkDestinationRecord(Base):
    """Persisted Phase 8 classified network destination."""

    __tablename__ = "network_destinations"

    destination_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    destination: Mapped[str] = mapped_column(String(256), index=True)
    classification: Mapped[str] = mapped_column(String(64), index=True)
    provider_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    confidence: Mapped[float] = mapped_column(Float)
    total_bytes: Mapped[int] = mapped_column(Integer, default=0)
    connection_count: Mapped[int] = mapped_column(Integer, default=0)


class AIProviderIntelRecord(Base):
    """Persisted Phase 8 versioned AI provider domain intelligence entry."""

    __tablename__ = "ai_provider_intelligence"

    provider_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    provider_name: Mapped[str] = mapped_column(String(128))
    domain_patterns: Mapped[list[str]] = mapped_column(JSON, default=list)
    service_category: Mapped[str] = mapped_column(String(64))
    intelligence_source: Mapped[str] = mapped_column(String(128))
    last_updated: Mapped[str] = mapped_column(String(64))


class NetworkBaselineRecord(Base):
    """Persisted Phase 8 workload network behaviour baseline."""

    __tablename__ = "network_baselines"

    workload_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    sample_count: Mapped[int] = mapped_column(Integer)
    median_bytes: Mapped[float] = mapped_column(Float)
    mad_bytes: Mapped[float] = mapped_column(Float)
    known_destinations: Mapped[list[str]] = mapped_column(JSON, default=list)


class NetworkAnomalyRecord(Base):
    """Persisted Phase 8 network behavioural anomaly."""

    __tablename__ = "network_anomalies"

    anomaly_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    anomaly_type: Mapped[str] = mapped_column(String(64), index=True)
    workload_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    destination: Mapped[str | None] = mapped_column(String(256), nullable=True)
    confidence: Mapped[float] = mapped_column(Float)
    explanation: Mapped[str] = mapped_column(Text)
    time_window: Mapped[str] = mapped_column(String(128))


class NetworkFindingRecord(Base):
    """Persisted Phase 8 network security finding."""

    __tablename__ = "network_security_findings"

    finding_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    finding_type: Mapped[str] = mapped_column(String(64), index=True)
    resource_or_workload_id: Mapped[str] = mapped_column(String(256), index=True)
    destination: Mapped[str | None] = mapped_column(String(256), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), index=True)
    confidence: Mapped[float] = mapped_column(Float)
    mitre_atlas: Mapped[str | None] = mapped_column(String(128), nullable=True)
    owasp_mapping: Mapped[str | None] = mapped_column(String(128), nullable=True)
    detected_at: Mapped[str] = mapped_column(String(64))


class NetworkCorrelationRecord(Base):
    """Persisted Phase 8 agent-to-network correlation edge."""

    __tablename__ = "network_correlations"

    correlation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    agent_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    execution_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    workload_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    eni_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    destination: Mapped[str | None] = mapped_column(String(256), nullable=True)
    confidence: Mapped[float] = mapped_column(Float)


class IngestionCheckpointRecord(Base):
    """Persistent CloudWatch ingestion checkpoint keyed by account/region/group/source."""

    __tablename__ = "ingestion_checkpoints"

    checkpoint_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), index=True)
    region: Mapped[str] = mapped_column(String(64), index=True)
    log_group_name: Mapped[str] = mapped_column(String(256), index=True)
    source_type: Mapped[str] = mapped_column(String(64), index=True)
    last_event_timestamp_ms: Mapped[int] = mapped_column(Integer)
    next_token: Mapped[str | None] = mapped_column(Text, nullable=True)
    events_processed: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[str] = mapped_column(String(64))
