"""Amazon ECS read-only resource discovery (clusters, services, task definitions)."""

from __future__ import annotations

from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import AccessDeniedError, classify_botocore_error
from backend.discovery.normalizer import normalize_resource, tags_list_to_dict
from backend.discovery.pagination import call_with_retry, paginate_boto3
from backend.discovery.services.base import ServiceDiscoveryResult, record_permission_error

SERVICE_NAME = "ecs"


def _chunked(items: list[str], size: int) -> list[list[str]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def discover(
    session_manager: AWSSessionManager,
    region: str,
    account_id: str,
) -> ServiceDiscoveryResult:
    """Discover Amazon ECS clusters, services, and task definitions."""
    result = ServiceDiscoveryResult()
    client = session_manager.get_client(SERVICE_NAME, region)

    cluster_arns = paginate_boto3(
        client, "list_clusters", "clusterArns", service=SERVICE_NAME, region=region
    )

    for batch in _chunked(cluster_arns, 100):
        try:
            resp = call_with_retry(
                client.describe_clusters,
                clusters=batch,
                include=["TAGS", "SETTINGS"],
                service=SERVICE_NAME,
                region=region,
            )
            clusters = resp.get("clusters", []) or []
        except Exception as exc:
            classified = classify_botocore_error(
                exc, service=SERVICE_NAME, region=region
            )
            if isinstance(classified, AccessDeniedError):
                record_permission_error(
                    result,
                    service=SERVICE_NAME,
                    region=region,
                    operation="ecs:DescribeClusters",
                    exc=classified,
                )
                clusters = [{"clusterArn": arn} for arn in batch]
            else:
                raise classified from exc

        for cluster in clusters:
            c_arn = cluster.get("clusterArn", "")
            c_name = cluster.get("clusterName") or c_arn.rsplit("/", 1)[-1]
            result.resources.append(
                normalize_resource(
                    resource_id=c_arn or c_name,
                    resource_arn=c_arn or None,
                    resource_name=c_name,
                    service=SERVICE_NAME,
                    resource_type="cluster",
                    region=region,
                    account_id=account_id,
                    status=str(cluster.get("status", "unknown")),
                    tags=tags_list_to_dict(cluster.get("tags")),
                    metadata={
                        "running_tasks_count": cluster.get("runningTasksCount"),
                        "pending_tasks_count": cluster.get("pendingTasksCount"),
                        "active_services_count": cluster.get("activeServicesCount"),
                        "registered_container_instances_count": cluster.get(
                            "registeredContainerInstancesCount"
                        ),
                    },
                )
            )

    for cluster_arn in cluster_arns:
        try:
            service_arns = paginate_boto3(
                client,
                "list_services",
                "serviceArns",
                service=SERVICE_NAME,
                region=region,
                cluster=cluster_arn,
            )
        except Exception as exc:
            classified = classify_botocore_error(
                exc, service=SERVICE_NAME, region=region
            )
            if isinstance(classified, AccessDeniedError):
                record_permission_error(
                    result,
                    service=SERVICE_NAME,
                    region=region,
                    operation="ecs:ListServices",
                    exc=classified,
                )
                continue
            raise classified from exc

        for batch in _chunked(service_arns, 10):
            try:
                svc_resp = call_with_retry(
                    client.describe_services,
                    cluster=cluster_arn,
                    services=batch,
                    include=["TAGS"],
                    service=SERVICE_NAME,
                    region=region,
                )
                services = svc_resp.get("services", []) or []
            except Exception as exc:
                classified = classify_botocore_error(
                    exc, service=SERVICE_NAME, region=region
                )
                if isinstance(classified, AccessDeniedError):
                    record_permission_error(
                        result,
                        service=SERVICE_NAME,
                        region=region,
                        operation="ecs:DescribeServices",
                        exc=classified,
                    )
                    continue
                raise classified from exc

            for svc in services:
                s_arn = svc.get("serviceArn", "")
                s_name = svc.get("serviceName") or s_arn.rsplit("/", 1)[-1]
                result.resources.append(
                    normalize_resource(
                        resource_id=s_arn or s_name,
                        resource_arn=s_arn or None,
                        resource_name=s_name,
                        service=SERVICE_NAME,
                        resource_type="service",
                        region=region,
                        account_id=account_id,
                        status=str(svc.get("status", "unknown")),
                        tags=tags_list_to_dict(svc.get("tags")),
                        metadata={
                            "cluster_arn": svc.get("clusterArn") or cluster_arn,
                            "task_definition": svc.get("taskDefinition"),
                            "launch_type": svc.get("launchType"),
                            "desired_count": svc.get("desiredCount"),
                            "running_count": svc.get("runningCount"),
                            "pending_count": svc.get("pendingCount"),
                        },
                    )
                )

    try:
        td_arns = paginate_boto3(
            client,
            "list_task_definitions",
            "taskDefinitionArns",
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
                operation="ecs:ListTaskDefinitions",
                exc=classified,
            )
            return result
        raise classified from exc

    for td_arn in td_arns:
        td_name = td_arn.rsplit("/", 1)[-1]
        td_detail: dict[str, Any] = {}
        td_tags: dict[str, str] = {}
        try:
            td_resp = call_with_retry(
                client.describe_task_definition,
                taskDefinition=td_arn,
                include=["TAGS"],
                service=SERVICE_NAME,
                region=region,
            )
            td_detail = td_resp.get("taskDefinition", {}) or {}
            td_tags = tags_list_to_dict(td_resp.get("tags"))
        except Exception as exc:
            classified = classify_botocore_error(
                exc, service=SERVICE_NAME, region=region
            )
            if isinstance(classified, AccessDeniedError):
                record_permission_error(
                    result,
                    service=SERVICE_NAME,
                    region=region,
                    operation="ecs:DescribeTaskDefinition",
                    exc=classified,
                )
            else:
                result.sub_operation_errors.append(
                    f"ecs:DescribeTaskDefinition({td_name}): {classified.message}"
                )

        containers = [
            {
                "name": c.get("name"),
                "image": c.get("image"),
                # Never expose environment variable values.
                "environment_variable_names": sorted(
                    str(e.get("name"))
                    for e in (c.get("environment") or [])
                    if e.get("name")
                ),
            }
            for c in (td_detail.get("containerDefinitions") or [])
        ]

        result.resources.append(
            normalize_resource(
                resource_id=td_arn,
                resource_arn=td_arn,
                resource_name=td_name,
                service=SERVICE_NAME,
                resource_type="task_definition",
                region=region,
                account_id=account_id,
                status=str(td_detail.get("status", "ACTIVE")),
                tags=td_tags,
                metadata={
                    "family": td_detail.get("family"),
                    "revision": td_detail.get("revision"),
                    "task_role_arn": td_detail.get("taskRoleArn"),
                    "execution_role_arn": td_detail.get("executionRoleArn"),
                    "network_mode": td_detail.get("networkMode"),
                    "requires_compatibilities": td_detail.get(
                        "requiresCompatibilities", []
                    ),
                    "cpu": td_detail.get("cpu"),
                    "memory": td_detail.get("memory"),
                    "containers": containers,
                },
            )
        )

    return result
