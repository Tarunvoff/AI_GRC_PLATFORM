"""Amazon S3 read-only bucket discovery (never retrieves object contents)."""

from __future__ import annotations

from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import (
    AccessDeniedError,
    classify_botocore_error,
    extract_error_code,
)
from backend.discovery.normalizer import (
    normalize_resource,
    safe_iso_timestamp,
    tags_list_to_dict,
)
from backend.discovery.pagination import call_with_retry
from backend.discovery.services.base import ServiceDiscoveryResult, record_permission_error

SERVICE_NAME = "s3"


def _get_bucket_region(
    client: Any, bucket_name: str, default_region: str, result: ServiceDiscoveryResult
) -> str:
    try:
        resp = call_with_retry(
            client.get_bucket_location,
            Bucket=bucket_name,
            service=SERVICE_NAME,
            region=default_region,
        )
        loc = resp.get("LocationConstraint")
        if loc is None:
            return "us-east-1"
        if loc == "EU":
            return "eu-west-1"
        return str(loc)
    except Exception as exc:
        classified = classify_botocore_error(
            exc, service=SERVICE_NAME, region=default_region
        )
        if isinstance(classified, AccessDeniedError):
            record_permission_error(
                result,
                service=SERVICE_NAME,
                region=default_region,
                operation="s3:GetBucketLocation",
                exc=classified,
            )
        return default_region


def _get_bucket_encryption(
    client: Any, bucket_name: str, bucket_region: str, result: ServiceDiscoveryResult
) -> dict[str, Any]:
    try:
        resp = call_with_retry(
            client.get_bucket_encryption,
            Bucket=bucket_name,
            service=SERVICE_NAME,
            region=bucket_region,
        )
        rules = (resp.get("ServerSideEncryptionConfiguration") or {}).get("Rules", [])
        return {"enabled": True, "rules": rules}
    except Exception as exc:
        code = extract_error_code(exc)
        if code == "ServerSideEncryptionConfigurationNotFoundError":
            return {"enabled": False, "rules": []}
        classified = classify_botocore_error(
            exc, service=SERVICE_NAME, region=bucket_region
        )
        if isinstance(classified, AccessDeniedError):
            record_permission_error(
                result,
                service=SERVICE_NAME,
                region=bucket_region,
                operation="s3:GetBucketEncryption",
                exc=classified,
            )
            return {"enabled": None, "error": "AccessDenied"}
        return {"enabled": None, "error": classified.message}


def _get_bucket_tags(
    client: Any, bucket_name: str, bucket_region: str, result: ServiceDiscoveryResult
) -> dict[str, str]:
    try:
        resp = call_with_retry(
            client.get_bucket_tagging,
            Bucket=bucket_name,
            service=SERVICE_NAME,
            region=bucket_region,
        )
        return tags_list_to_dict(resp.get("TagSet"))
    except Exception as exc:
        code = extract_error_code(exc)
        if code == "NoSuchTagSet":
            return {}
        classified = classify_botocore_error(
            exc, service=SERVICE_NAME, region=bucket_region
        )
        if isinstance(classified, AccessDeniedError):
            record_permission_error(
                result,
                service=SERVICE_NAME,
                region=bucket_region,
                operation="s3:GetBucketTagging",
                exc=classified,
            )
        return {}


def discover(
    session_manager: AWSSessionManager,
    region: str,
    account_id: str,
    *,
    target_regions: set[str] | None = None,
) -> ServiceDiscoveryResult:
    """Discover S3 bucket metadata, regions, encryption, and tags (no object access)."""
    result = ServiceDiscoveryResult()
    client = session_manager.get_client(SERVICE_NAME, region)

    response = call_with_retry(
        client.list_buckets,
        service=SERVICE_NAME,
        region=region,
    )
    buckets = response.get("Buckets", []) or []

    for bucket in buckets:
        name = bucket.get("Name", "")
        if not name:
            continue

        bucket_region = _get_bucket_region(client, name, region, result)
        if target_regions and bucket_region not in target_regions:
            continue

        encryption = _get_bucket_encryption(client, name, bucket_region, result)
        tags = _get_bucket_tags(client, name, bucket_region, result)
        bucket_arn = f"arn:aws:s3:::{name}"

        result.resources.append(
            normalize_resource(
                resource_id=name,
                resource_arn=bucket_arn,
                resource_name=name,
                service=SERVICE_NAME,
                resource_type="bucket",
                region=bucket_region,
                account_id=account_id,
                status="active",
                tags=tags,
                metadata={
                    "creation_date": safe_iso_timestamp(bucket.get("CreationDate")),
                    "encryption": encryption,
                },
            )
        )

    return result
