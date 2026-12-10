"""AWS CloudTrail read-only resource discovery."""

from __future__ import annotations

from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import AccessDeniedError, classify_botocore_error
from backend.discovery.normalizer import (
    normalize_resource,
    safe_iso_timestamp,
    tags_list_to_dict,
)
from backend.discovery.pagination import call_with_retry
from backend.discovery.services.base import ServiceDiscoveryResult, record_permission_error

SERVICE_NAME = "cloudtrail"


def _get_trail_status(
    client: Any, trail_arn: str, region: str, result: ServiceDiscoveryResult
) -> dict[str, Any]:
    try:
        return call_with_retry(
            client.get_trail_status,
            Name=trail_arn,
            service=SERVICE_NAME,
            region=region,
        )
    except Exception as exc:
        classified = classify_botocore_error(exc, service=SERVICE_NAME, region=region)
        if isinstance(classified, AccessDeniedError):
            record_permission_error(
                result,
                service=SERVICE_NAME,
                region=region,
                operation="cloudtrail:GetTrailStatus",
                exc=classified,
            )
        return {}


def _get_event_selectors(
    client: Any, trail_arn: str, region: str, result: ServiceDiscoveryResult
) -> dict[str, Any]:
    try:
        return call_with_retry(
            client.get_event_selectors,
            TrailName=trail_arn,
            service=SERVICE_NAME,
            region=region,
        )
    except Exception as exc:
        classified = classify_botocore_error(exc, service=SERVICE_NAME, region=region)
        if isinstance(classified, AccessDeniedError):
            record_permission_error(
                result,
                service=SERVICE_NAME,
                region=region,
                operation="cloudtrail:GetEventSelectors",
                exc=classified,
            )
        return {}


def discover(
    session_manager: AWSSessionManager,
    region: str,
    account_id: str,
) -> ServiceDiscoveryResult:
    """Discover AWS CloudTrail trails, logging status, and event selectors."""
    result = ServiceDiscoveryResult()
    client = session_manager.get_client(SERVICE_NAME, region)

    resp = call_with_retry(
        client.describe_trails,
        includeShadowTrails=False,
        service=SERVICE_NAME,
        region=region,
    )
    trails = resp.get("trailList", []) or []

    tags_by_arn: dict[str, dict[str, str]] = {}
    trail_arns = [t.get("TrailARN") for t in trails if t.get("TrailARN")]
    if trail_arns:
        try:
            tag_resp = call_with_retry(
                client.list_tags,
                ResourceIdList=trail_arns,
                service=SERVICE_NAME,
                region=region,
            )
            for item in tag_resp.get("ResourceTagList", []) or []:
                rid = item.get("ResourceId")
                if rid:
                    tags_by_arn[rid] = tags_list_to_dict(item.get("TagsList"))
        except Exception as exc:
            classified = classify_botocore_error(
                exc, service=SERVICE_NAME, region=region
            )
            if isinstance(classified, AccessDeniedError):
                record_permission_error(
                    result,
                    service=SERVICE_NAME,
                    region=region,
                    operation="cloudtrail:ListTags",
                    exc=classified,
                )

    for trail in trails:
        trail_name = trail.get("Name", "")
        trail_arn = trail.get("TrailARN") or trail_name
        home_region = trail.get("HomeRegion") or region

        status_resp = _get_trail_status(client, trail_arn, region, result)
        selectors_resp = _get_event_selectors(client, trail_arn, region, result)

        is_logging = status_resp.get("IsLogging")
        event_selectors = selectors_resp.get("EventSelectors", []) or []
        advanced_selectors = selectors_resp.get("AdvancedEventSelectors", []) or []

        management_events_enabled = any(
            sel.get("IncludeManagementEvents", False) for sel in event_selectors
        )
        read_write_types = sorted(
            {
                str(sel.get("ReadWriteType"))
                for sel in event_selectors
                if sel.get("ReadWriteType")
            }
        )

        result.resources.append(
            normalize_resource(
                resource_id=trail_arn,
                resource_arn=trail.get("TrailARN"),
                resource_name=trail_name,
                service=SERVICE_NAME,
                resource_type="trail",
                region=home_region,
                account_id=account_id,
                status="logging" if is_logging else ("stopped" if is_logging is False else "unknown"),
                tags=tags_by_arn.get(trail_arn, {}),
                metadata={
                    "is_logging": is_logging,
                    "is_multi_region_trail": trail.get("IsMultiRegionTrail"),
                    "is_organization_trail": trail.get("IsOrganizationTrail"),
                    "s3_bucket_name": trail.get("S3BucketName"),
                    "log_file_validation_enabled": trail.get(
                        "LogFileValidationEnabled"
                    ),
                    "kms_key_id": trail.get("KmsKeyId"),
                    "latest_delivery_time": safe_iso_timestamp(
                        status_resp.get("LatestDeliveryTime")
                    ),
                    "management_events_enabled": management_events_enabled,
                    "read_write_types": read_write_types,
                    "event_selectors": event_selectors,
                    "advanced_event_selectors": advanced_selectors,
                },
            )
        )

    return result
