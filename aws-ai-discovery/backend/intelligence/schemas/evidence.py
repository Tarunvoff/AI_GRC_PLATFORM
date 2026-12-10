"""Schemas for collected evidence items, sources, and telemetry coverage."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EvidenceSource(str, Enum):
    """Category of AWS data source from which an observation was collected."""

    RESOURCE_CONFIG = "resource_config"
    APPLICATION_TELEMETRY = "application_telemetry"
    AWS_AUDIT = "aws_audit"
    NETWORK_METADATA = "network_metadata"


class EvidenceStrength(str, Enum):
    """Qualitative strength of an individual observation."""

    STRONG = "strong"
    MODERATE = "moderate"
    WEAK = "weak"


class EvidenceItem(BaseModel):
    """Single atomic, immutable observation linked to an AWS resource or workload."""

    evidence_id: str
    workload_id: str
    resource_id: str
    source: EvidenceSource
    signal_type: str = Field(
        ...,
        description="Specific signal category (e.g. bedrock_invoke_log, iam_policy_ai, name_heuristic).",
    )
    strength: EvidenceStrength
    summary: str
    observed_at: str
    details: dict[str, Any] = Field(default_factory=dict)


class MissingEvidenceRecord(BaseModel):
    """Records telemetry or permissions that were unavailable during collection."""

    source: EvidenceSource
    collector: str
    reason: str
    resource_id: str | None = None
    operation: str | None = None


class TelemetryCoverage(BaseModel):
    """Summarizes which evidence sources were successfully inspected."""

    resource_config_inspected: bool = False
    application_telemetry_inspected: bool = False
    aws_audit_inspected: bool = False
    network_metadata_inspected: bool = False
    partial_failures: list[str] = Field(default_factory=list)


class EvidenceSummaryResponse(BaseModel):
    """Aggregated summary of all collected evidence and coverage gaps."""

    total_evidence_items: int
    counts_by_source: dict[str, int] = Field(default_factory=dict)
    counts_by_strength: dict[str, int] = Field(default_factory=dict)
    missing_evidence_count: int = 0
    missing_evidence: list[MissingEvidenceRecord] = Field(default_factory=list)
    workloads_evaluated: int = 0
