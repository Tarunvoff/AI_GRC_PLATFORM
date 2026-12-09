"""Resource normalization helpers for converting AWS API payloads to a common schema."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from backend.discovery.schemas.resource import NormalizedResource


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def safe_iso_timestamp(value: Any) -> str | None:
    """Convert datetime or string values to ISO-8601 strings."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc).isoformat()
        return value.isoformat()
    return str(value)


def tags_list_to_dict(tags: Any) -> dict[str, str]:
    """Normalize AWS tag lists ([{'Key': k, 'Value': v}]) or dicts into {str: str}."""
    if not tags:
        return {}
    if isinstance(tags, dict):
        return {str(k): str(v) for k, v in tags.items() if k is not None}
    if isinstance(tags, list):
        result: dict[str, str] = {}
        for item in tags:
            if not isinstance(item, dict):
                continue
            key = item.get("Key") if "Key" in item else item.get("key")
            val = item.get("Value") if "Value" in item else item.get("value")
            if key is not None:
                result[str(key)] = "" if val is None else str(val)
        return result
    return {}


def normalize_resource(
    *,
    resource_id: str,
    resource_name: str,
    service: str,
    resource_type: str,
    region: str,
    account_id: str,
    status: str = "unknown",
    resource_arn: str | None = None,
    tags: Any = None,
    metadata: dict[str, Any] | None = None,
    discovered_at: str | None = None,
) -> NormalizedResource:
    """Build a validated NormalizedResource record."""
    return NormalizedResource(
        resource_id=resource_id,
        resource_arn=resource_arn,
        resource_name=resource_name,
        service=service,
        resource_type=resource_type,
        region=region,
        account_id=account_id,
        status=status.lower() if isinstance(status, str) else "unknown",
        tags=tags_list_to_dict(tags),
        metadata=metadata or {},
        discovered_at=discovered_at or utc_now_iso(),
    )
