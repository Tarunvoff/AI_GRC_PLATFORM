"""Amazon CloudWatch Logs read-only resource discovery."""

from __future__ import annotations

from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import AccessDeniedError, classify_botocore_error
from backend.discovery.normalizer import normalize_resource
from backend.discovery.pagination import call_with_retry, paginate_boto3
from backend.discovery.services.base import ServiceDiscoveryResult, record_permission_error

SERVICE_NAME = "cloudwatch"
BOTO_SERVICE_NAME = "logs"


def _infer_associated_resource(log_group_name: str) -> dict[str, str] | None:
    """Infer associated AWS service/resource from standard CloudWatch log group prefixes."""
    if log_group_name.startswith("/aws/lambda/"):
        return {
            "service": "lambda",
            "resource_name": log_group_name.removeprefix("/aws/lambda/"),
        }
    if log_group_name.startswith("/aws/sagemaker/"):
        return {
            "service": "sagemaker",
            "resource_name": log_group_name.removeprefix("/aws/sagemaker/"),
        }
    if log_group_name.startswith("/aws/ecs/"):
        return {
            "service": "ecs",
            "resource_name": log_group_name.removeprefix("/aws/ecs/"),
        }
    if log_group_name.startswith("/aws/eks/"):
        return {
            "service": "eks",
            "resource_name": log_group_name.removeprefix("/aws/eks/"),
        }
    if log_group_name.startswith("/aws/bedrock/"):
        return {
            "service": "bedrock",
            "resource_name": log_group_name.removeprefix("/aws/bedrock/"),
        }
    return None


def _fetch_log_group_tags(
    client: Any,
    log_group_arn: str,
    *,
    region: str,
    result: ServiceDiscoveryResult,
) -> dict[str, str]:
    if not log_group_arn:
        return {}
    clean_arn = log_group_arn.rstrip(":*")
    try:
        resp = call_with_retry(
            client.list_tags_for_resource,
            resourceArn=clean_arn,
            service=SERVICE_NAME,
            region=region,
        )
        return {str(k): str(v) for k, v in (resp.get("tags") or {}).items()}
    except Exception as exc:
        classified = classify_botocore_error(exc, service=SERVICE_NAME, region=region)
        if isinstance(classified, AccessDeniedError):
            record_permission_error(
                result,
                service=SERVICE_NAME,
                region=region,
                operation="logs:ListTagsForResource",
                exc=classified,
            )
        return {}


def discover(
    session_manager: AWSSessionManager,
    region: str,
    account_id: str,
) -> ServiceDiscoveryResult:
    """Discover Amazon CloudWatch log groups and retention policies."""
    result = ServiceDiscoveryResult()
    client = session_manager.get_client(BOTO_SERVICE_NAME, region)

    log_groups = paginate_boto3(
        client,
        "describe_log_groups",
        "logGroups",
        service=SERVICE_NAME,
        region=region,
    )

    for lg in log_groups:
        name = lg.get("logGroupName", "")
        arn = lg.get("arn")
        tags = _fetch_log_group_tags(client, arn or "", region=region, result=result)
        associated = _infer_associated_resource(name)

        metadata: dict[str, Any] = {
            "retention_in_days": lg.get("retentionInDays"),
            "stored_bytes": lg.get("storedBytes"),
            "kms_key_id": lg.get("kmsKeyId"),
            "creation_time_ms": lg.get("creationTime"),
            "log_group_class": lg.get("logGroupClass"),
            "associated_resource": associated,
        }

        result.resources.append(
            normalize_resource(
                resource_id=arn or name,
                resource_arn=arn,
                resource_name=name,
                service=SERVICE_NAME,
                resource_type="log_group",
                region=region,
                account_id=account_id,
                status="active",
                tags=tags,
                metadata=metadata,
            )
        )

    return result
