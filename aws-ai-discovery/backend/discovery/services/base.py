"""Shared base structures and permission-safe helpers for service discovery modules."""

from __future__ import annotations

from dataclasses import dataclass, field

from backend.discovery.exceptions import AccessDeniedError, UnsupportedRegionError
from backend.discovery.schemas.resource import NormalizedResource, PermissionErrorRecord


@dataclass
class ServiceDiscoveryResult:
    """Result returned by an individual AWS service discovery module."""

    resources: list[NormalizedResource] = field(default_factory=list)
    permission_errors: list[PermissionErrorRecord] = field(default_factory=list)
    sub_operation_errors: list[str] = field(default_factory=list)


def record_permission_error(
    result: ServiceDiscoveryResult,
    *,
    service: str,
    region: str,
    operation: str,
    exc: AccessDeniedError,
) -> None:
    """Append a structured permission error to a ServiceDiscoveryResult."""
    result.permission_errors.append(
        PermissionErrorRecord(
            service=service,
            region=region,
            operation=operation,
            error_code=exc.error_code or "AccessDenied",
            message=exc.message,
        )
    )


def is_unsupported_or_denied(exc: Exception) -> bool:
    """Return True if an exception represents an expected partial-access boundary."""
    return isinstance(exc, (AccessDeniedError, UnsupportedRegionError))
