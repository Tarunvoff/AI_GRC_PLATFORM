"""Pydantic schemas for normalized AWS resources, scan requests, and reports."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class ServiceScanOutcome(str, Enum):
    """Execution status of an individual service discovery run."""

    SUCCESS = "success"
    EMPTY = "empty"
    PARTIAL = "partial"
    FAILED = "failed"


class NormalizedResource(BaseModel):
    """Common normalized representation of any discovered AWS resource."""

    resource_id: str = Field(..., description="Unique identifier for the resource.")
    resource_arn: str | None = Field(
        default=None, description="AWS ARN if available for the resource."
    )
    resource_name: str = Field(..., description="Human-readable resource name.")
    service: str = Field(..., description="AWS service identifier (e.g. lambda, bedrock).")
    resource_type: str = Field(..., description="Normalized resource type (e.g. function).")
    region: str = Field(..., description="AWS region where the resource resides.")
    account_id: str = Field(..., description="AWS account ID owning the resource.")
    status: str = Field(default="unknown", description="Normalized lifecycle/health status.")
    tags: dict[str, str] = Field(default_factory=dict, description="Resource key-value tags.")
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Service-specific attributes."
    )
    discovered_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO-8601 UTC discovery timestamp.",
    )


class PermissionErrorRecord(BaseModel):
    """Structured record of an IAM permission denial encountered during discovery."""

    service: str
    region: str
    operation: str
    error_code: str
    message: str


class ServiceScanStatus(BaseModel):
    """Status and telemetry for a single service + region discovery execution."""

    service: str
    region: str
    status: ServiceScanOutcome
    resource_count: int = 0
    duration_seconds: float = 0.0
    error_type: str | None = None
    error_message: str | None = None
    permission_errors: list[PermissionErrorRecord] = Field(default_factory=list)


class DiscoveryReport(BaseModel):
    """Complete discovery scan report with summary counts and normalized records."""

    scan_id: str
    account_id: str
    regions: list[str]
    started_at: str
    completed_at: str
    duration_seconds: float
    total_resources: int
    counts_by_service: dict[str, int] = Field(default_factory=dict)
    counts_by_region: dict[str, int] = Field(default_factory=dict)
    successful_services: list[str] = Field(default_factory=list)
    failed_services: list[str] = Field(default_factory=list)
    service_statuses: list[ServiceScanStatus] = Field(default_factory=list)
    permission_errors: list[PermissionErrorRecord] = Field(default_factory=list)
    resources: list[NormalizedResource] = Field(default_factory=list)
    report_path: str | None = None


class ScanSummaryResponse(BaseModel):
    """Lightweight summary view of a discovery scan without the full resource list."""

    scan_id: str
    account_id: str
    regions: list[str]
    started_at: str
    completed_at: str
    duration_seconds: float
    total_resources: int
    counts_by_service: dict[str, int]
    counts_by_region: dict[str, int]
    successful_services: list[str]
    failed_services: list[str]
    permission_errors_count: int
    report_path: str | None = None


class ScanRequest(BaseModel):
    """Validated request payload for triggering a discovery scan via API."""

    regions: list[str] = Field(
        default_factory=lambda: ["ap-south-1"],
        min_length=1,
        description="List of AWS regions to scan.",
    )
    services: list[str] | None = Field(
        default=None,
        description="Optional subset of services to scan. Scans all supported services if omitted.",
    )
    profile_name: str | None = Field(
        default="ai-discovery-dev",
        description="Local AWS CLI profile name for development.",
    )
    role_arn: str | None = Field(
        default=None,
        description="Optional cross-account IAM role ARN to assume via STS.",
    )
    external_id: str | None = Field(
        default=None,
        description="Optional STS ExternalId used with role_arn.",
    )
    save_report: bool = Field(
        default=True,
        description="Whether to persist the JSON discovery report locally.",
    )

    @field_validator("regions")
    @classmethod
    def validate_regions(cls, value: list[str]) -> list[str]:
        cleaned = [r.strip() for r in value if r and r.strip()]
        if not cleaned:
            raise ValueError("At least one valid AWS region must be provided.")
        return list(dict.fromkeys(cleaned))

    @field_validator("role_arn")
    @classmethod
    def validate_role_arn(cls, value: str | None) -> str | None:
        if value is not None and not value.startswith("arn:aws"):
            raise ValueError("role_arn must be a valid AWS IAM Role ARN.")
        return value


class ErrorResponse(BaseModel):
    """Structured API error response."""

    error_code: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
