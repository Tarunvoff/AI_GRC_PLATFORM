"""Schemas for workload classification, confidence scoring, and rationale."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field

from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceSource,
    MissingEvidenceRecord,
    TelemetryCoverage,
)
from backend.intelligence.schemas.workload import ObservedBehaviour


class WorkloadClassification(str, Enum):
    """Allowed classification labels for evaluated AWS workloads."""

    CONFIRMED_AI_APPLICATION = "confirmed_ai_application"
    SUSPECTED_AI_APPLICATION = "suspected_ai_application"
    CONFIRMED_AI_AGENT = "confirmed_ai_agent"
    SUSPECTED_AI_AGENT = "suspected_ai_agent"
    NON_AI = "non_ai"
    UNKNOWN = "unknown"


class ClassifiedWorkload(BaseModel):
    """Complete, explainable classification output for a single workload."""

    workload_id: str
    workload_name: str
    primary_service: str
    region: str
    account_id: str
    associated_aws_resources: list[str] = Field(default_factory=list)
    classification: WorkloadClassification
    confidence_score: float = Field(..., ge=0.0, le=1.0)
    supporting_evidence: list[EvidenceItem] = Field(default_factory=list)
    evidence_sources: list[EvidenceSource] = Field(default_factory=list)
    observed_behaviours: list[ObservedBehaviour] = Field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    telemetry_coverage: TelemetryCoverage = Field(default_factory=TelemetryCoverage)
    missing_evidence: list[MissingEvidenceRecord] = Field(default_factory=list)
    classification_rationale: list[str] = Field(default_factory=list)
