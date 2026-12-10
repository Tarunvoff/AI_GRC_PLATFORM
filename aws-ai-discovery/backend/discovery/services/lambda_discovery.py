"""AWS Lambda read-only resource discovery."""

from __future__ import annotations

from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import AccessDeniedError, classify_botocore_error
from backend.discovery.normalizer import normalize_resource, safe_iso_timestamp
from backend.discovery.pagination import call_with_retry, paginate_boto3
from backend.discovery.services.base import ServiceDiscoveryResult, record_permission_error

SERVICE_NAME = "lambda"


def _fetch_function_tags(
    client: Any,
    function_arn: str,
    *,
    region: str,
    result: ServiceDiscoveryResult,
) -> dict[str, str]:
    """Fetch tags for a Lambda function, degrading gracefully on AccessDenied."""
    if not function_arn:
        return {}
    try:
        resp = call_with_retry(
            client.list_tags,
            Resource=function_arn,
            service=SERVICE_NAME,
            region=region,
        )
        return {str(k): str(v) for k, v in (resp.get("Tags") or {}).items()}
    except Exception as exc:
        classified = classify_botocore_error(exc, service=SERVICE_NAME, region=region)
        if isinstance(classified, AccessDeniedError):
            record_permission_error(
                result,
                service=SERVICE_NAME,
                region=region,
                operation="lambda:ListTags",
                exc=classified,
            )
            return {}
        return {}


def discover(
    session_manager: AWSSessionManager,
    region: str,
    account_id: str,
) -> ServiceDiscoveryResult:
    """Discover AWS Lambda functions in the specified region."""
    result = ServiceDiscoveryResult()
    client = session_manager.get_client(SERVICE_NAME, region)

    functions = paginate_boto3(
        client,
        "list_functions",
        "Functions",
        service=SERVICE_NAME,
        region=region,
    )

    for fn in functions:
        fn_name = fn.get("FunctionName", "")
        fn_arn = fn.get("FunctionArn")
        env_vars = fn.get("Environment", {}).get("Variables", {}) or {}
        # Never expose environment variable values (may contain secrets).
        env_var_names = sorted(str(k) for k in env_vars.keys())
        tags = _fetch_function_tags(client, fn_arn or "", region=region, result=result)

        state = fn.get("State") or "Active"
        metadata: dict[str, Any] = {
            "runtime": fn.get("Runtime"),
            "handler": fn.get("Handler"),
            "memory_size_mb": fn.get("MemorySize"),
            "timeout_seconds": fn.get("Timeout"),
            "environment_variable_names": env_var_names,
            "execution_role_arn": fn.get("Role"),
            "last_modified": safe_iso_timestamp(fn.get("LastModified")),
            "package_type": fn.get("PackageType"),
            "architectures": fn.get("Architectures", []),
            "code_size_bytes": fn.get("CodeSize"),
            "version": fn.get("Version"),
        }

        result.resources.append(
            normalize_resource(
                resource_id=fn_arn or fn_name,
                resource_arn=fn_arn,
                resource_name=fn_name,
                service=SERVICE_NAME,
                resource_type="function",
                region=region,
                account_id=account_id,
                status=str(state),
                tags=tags,
                metadata=metadata,
            )
        )

    return result
