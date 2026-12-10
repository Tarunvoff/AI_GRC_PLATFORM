"""Pydantic schemas for AI governance findings and risk summaries."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class RiskSeverity(str, Enum):
    """Severity levels for governance and security posture findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class GovernanceFinding(BaseModel):
    """Evidence-backed governance or security posture finding."""

    finding_id: str
    rule_id: str
    severity: RiskSeverity
    title: str
    description: str
    service: str
    region: str
    resource_id: str
    workload_id: str | None = None
    recommendation: str
    detected_at: str


class GovernanceSummaryResponse(BaseModel):
    """Aggregated summary of governance findings across severity and service."""

    total_findings: int
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    counts_by_service: dict[str, int] = Field(default_factory=dict)
    findings: list[GovernanceFinding] = Field(default_factory=list)
