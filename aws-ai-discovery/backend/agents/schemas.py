"""Pydantic schemas for drift detection and read-only remediation advisories."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class DriftType(str, Enum):
    """Types of infrastructure or AI-workload drift between two scans."""

    RESOURCE_ADDED = "resource_added"
    RESOURCE_REMOVED = "resource_removed"
    SHADOW_AI_DETECTED = "shadow_ai_detected"
    NEW_AI_AGENT = "new_ai_agent"
    CLASSIFICATION_CHANGED = "classification_changed"


class DriftEvent(BaseModel):
    """Single detected change between a baseline scan and a current scan."""

    drift_id: str
    drift_type: DriftType
    severity: str
    service: str
    region: str
    resource_id: str
    resource_name: str
    summary: str
    previous_value: Any = None
    current_value: Any = None
    detected_at: str


class DriftReport(BaseModel):
    """Aggregated drift report comparing two discovery/classification snapshots."""

    baseline_scan_id: str
    current_scan_id: str
    total_drift_events: int
    counts_by_type: dict[str, int] = Field(default_factory=dict)
    events: list[DriftEvent] = Field(default_factory=list)


class RemediationPlan(BaseModel):
    """Read-only remediation advisory for a governance finding (requires human approval)."""

    finding_id: str
    rule_id: str
    severity: str
    resource_id: str
    summary: str
    aws_cli_command: str | None = None
    iam_policy_snippet: dict[str, Any] | None = None
    guidance: str
    requires_human_approval: bool = True
