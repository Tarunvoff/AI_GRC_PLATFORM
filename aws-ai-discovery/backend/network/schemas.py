"""Pydantic schemas for Phase 8 Network Intelligence, Attribution, and Risk."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class DestinationClassification(str, Enum):
    """Evidence-based classification for network destinations."""

    CONFIRMED_AI_ENDPOINT = "confirmed_ai_endpoint"
    SUSPECTED_AI_ENDPOINT = "suspected_ai_endpoint"
    GENERAL_CLOUD_ENDPOINT = "general_cloud_endpoint"
    UNKNOWN_ENDPOINT = "unknown_endpoint"


class NetworkAsset(BaseModel):
    """Normalized AWS network asset correlated with workload identities."""

    asset_id: str
    vpc_id: str | None = None
    subnet_id: str | None = None
    eni_id: str | None = None
    private_ip: str | None = None
    public_ip: str | None = None
    security_group_ids: list[str] = Field(default_factory=list)
    route_table_id: str | None = None
    network_acl_id: str | None = None
    availability_zone: str | None = None
    resource_arn: str | None = None
    workload_id: str | None = None
    workload_name: str | None = None
    mapping_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    uncertain: bool = False
    uncertainty_reason: str | None = None
    region: str
    source: str
    observed_at: str


class AIProviderEntry(BaseModel):
    """Versioned AI provider-domain intelligence registry entry."""

    provider_id: str
    provider_name: str
    domain_patterns: list[str] = Field(default_factory=list)
    endpoint_patterns: list[str] = Field(default_factory=list)
    service_category: str
    region: str | None = None
    intelligence_source: str
    last_updated: str
    confidence_level: float = Field(default=0.8, ge=0.0, le=1.0)
    is_custom: bool = False


class NetworkObservation(BaseModel):
    """Normalized network telemetry record from Flow Logs, Route 53 DNS, or Firewall."""

    observation_id: str
    source_type: str  # vpc_flow_logs | route53_resolver | network_firewall | cloudwatch_app
    account_id: str | None = None
    vpc_id: str | None = None
    interface_id: str | None = None
    workload_id: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    packets: int | None = None
    bytes_transferred: int | None = None
    start_time: str | None = None
    end_time: str | None = None
    action: str | None = None
    flow_status: str | None = None
    query_name: str | None = None
    query_type: str | None = None
    response_code: str | None = None
    resolver_endpoint: str | None = None
    rule_info: str | None = None
    app_protocol: str | None = None
    traffic_direction: str = "unknown"  # outbound | inbound | internal | unknown
    source_is_internal: bool | None = None
    destination_is_internal: bool | None = None
    evaluated_port: int | None = None
    port_evaluation_reason: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    is_synthetic: bool = False


class NetworkDestination(BaseModel):
    """Aggregated destination attribution record."""

    destination_id: str
    destination: str  # domain or IP
    classification: DestinationClassification
    provider_name: str | None = None
    service_category: str | None = None
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    total_bytes: int = 0
    connection_count: int = 0
    evidence_sources: list[str] = Field(default_factory=list)
    rationale: list[str] = Field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None


class NetworkBaseline(BaseModel):
    """Workload-specific statistical baseline (median & MAD) from historical telemetry."""

    workload_id: str
    sample_count: int
    median_bytes: float
    mad_bytes: float
    median_connections: float
    mad_connections: float
    known_destinations: list[str] = Field(default_factory=list)
    known_ports: list[int] = Field(default_factory=list)
    window_start: str | None = None
    window_end: str | None = None


class NetworkAnomaly(BaseModel):
    """Explainable network behavioural anomaly or exfiltration indicator."""

    anomaly_id: str
    anomaly_type: str
    workload_id: str | None = None
    destination: str | None = None
    observed_behaviour: str
    baseline: str
    deviation: str
    evidence_source: str
    time_window: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    explanation: str
    traffic_direction: str | None = None
    evaluated_port: int | None = None
    port_evaluation_reason: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)


class NetworkSecurityFinding(BaseModel):
    """Network security finding integrated with governance and optional ATLAS/OWASP."""

    finding_id: str
    finding_type: str
    resource_or_workload_id: str
    destination: str | None = None
    severity: str  # critical | high | medium | low | informational
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence_references: list[str] = Field(default_factory=list)
    observation_window: str
    risk_explanation: str
    potential_impact: str
    recommended_mitigation: str
    mitre_atlas: str | None = None
    owasp_mapping: str | None = None
    mapping_rationale: str
    detected_at: str


class NetworkCorrelationEdge(BaseModel):
    """Correlated relationship linking Agent/Execution/Workload -> ENI -> Connection -> Destination."""

    correlation_id: str
    agent_id: str | None = None
    execution_id: str | None = None
    workload_id: str | None = None
    eni_id: str | None = None
    observation_id: str | None = None
    destination: str | None = None
    tool_or_api: str | None = None
    outcome: str | None = None
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence_ids: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)


class NetworkCoverageReport(BaseModel):
    """Observability coverage across network and correlated telemetry sources."""

    vpc_flow_logs_available: bool = False
    route53_resolver_logs_available: bool = False
    network_firewall_logs_available: bool = False
    application_logs_available: bool = False
    cloudtrail_available: bool = False
    workload_eni_correlation_available: bool = False
    visibility_status: str = "insufficient_visibility"  # full | partial | insufficient_visibility | unknown
    missing_sources: list[str] = Field(default_factory=list)
    permission_errors: list[str] = Field(default_factory=list)
    workloads_with_incomplete_visibility: list[str] = Field(default_factory=list)
