"""Amazon EKS read-only resource discovery (clusters and node groups)."""

from __future__ import annotations

from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import AccessDeniedError, classify_botocore_error
from backend.discovery.normalizer import normalize_resource, safe_iso_timestamp
from backend.discovery.pagination import call_with_retry, paginate_boto3
from backend.discovery.services.base import ServiceDiscoveryResult, record_permission_error

SERVICE_NAME = "eks"


def discover(
    session_manager: AWSSessionManager,
    region: str,
    account_id: str,
) -> ServiceDiscoveryResult:
    """Discover Amazon EKS clusters and associated node groups."""
    result = ServiceDiscoveryResult()
    client = session_manager.get_client(SERVICE_NAME, region)

    cluster_names = paginate_boto3(
        client, "list_clusters", "clusters", service=SERVICE_NAME, region=region
    )

    for cluster_name in cluster_names:
        cluster_detail: dict[str, Any] = {}
        try:
            resp = call_with_retry(
                client.describe_cluster,
                name=cluster_name,
                service=SERVICE_NAME,
                region=region,
            )
            cluster_detail = resp.get("cluster", {}) or {}
        except Exception as exc:
            classified = classify_botocore_error(
                exc, service=SERVICE_NAME, region=region
            )
            if isinstance(classified, AccessDeniedError):
                record_permission_error(
                    result,
                    service=SERVICE_NAME,
                    region=region,
                    operation="eks:DescribeCluster",
                    exc=classified,
                )
            else:
                result.sub_operation_errors.append(
                    f"eks:DescribeCluster({cluster_name}): {classified.message}"
                )

        cluster_arn = (
            cluster_detail.get("arn")
            or f"arn:aws:eks:{region}:{account_id}:cluster/{cluster_name}"
        )
        vpc_cfg = cluster_detail.get("resourcesVpcConfig") or {}

        result.resources.append(
            normalize_resource(
                resource_id=cluster_arn,
                resource_arn=cluster_arn,
                resource_name=cluster_name,
                service=SERVICE_NAME,
                resource_type="cluster",
                region=region,
                account_id=account_id,
                status=str(cluster_detail.get("status", "unknown")),
                tags=cluster_detail.get("tags") or {},
                metadata={
                    "version": cluster_detail.get("version"),
                    "platform_version": cluster_detail.get("platformVersion"),
                    "role_arn": cluster_detail.get("roleArn"),
                    "endpoint": cluster_detail.get("endpoint"),
                    "vpc_id": vpc_cfg.get("vpcId"),
                    "subnet_ids": vpc_cfg.get("subnetIds", []),
                    "created_at": safe_iso_timestamp(cluster_detail.get("createdAt")),
                },
            )
        )

        try:
            nodegroups = paginate_boto3(
                client,
                "list_nodegroups",
                "nodegroups",
                service=SERVICE_NAME,
                region=region,
                clusterName=cluster_name,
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
                    operation="eks:ListNodegroups",
                    exc=classified,
                )
                continue
            result.sub_operation_errors.append(
                f"eks:ListNodegroups({cluster_name}): {classified.message}"
            )
            continue

        for ng_name in nodegroups:
            ng_detail: dict[str, Any] = {}
            try:
                ng_resp = call_with_retry(
                    client.describe_nodegroup,
                    clusterName=cluster_name,
                    nodegroupName=ng_name,
                    service=SERVICE_NAME,
                    region=region,
                )
                ng_detail = ng_resp.get("nodegroup", {}) or {}
            except Exception as exc:
                classified = classify_botocore_error(
                    exc, service=SERVICE_NAME, region=region
                )
                if isinstance(classified, AccessDeniedError):
                    record_permission_error(
                        result,
                        service=SERVICE_NAME,
                        region=region,
                        operation="eks:DescribeNodegroup",
                        exc=classified,
                    )
                else:
                    result.sub_operation_errors.append(
                        f"eks:DescribeNodegroup({cluster_name}/{ng_name}): {classified.message}"
                    )

            ng_arn = (
                ng_detail.get("nodegroupArn")
                or f"arn:aws:eks:{region}:{account_id}:nodegroup/{cluster_name}/{ng_name}"
            )
            result.resources.append(
                normalize_resource(
                    resource_id=ng_arn,
                    resource_arn=ng_arn,
                    resource_name=ng_name,
                    service=SERVICE_NAME,
                    resource_type="nodegroup",
                    region=region,
                    account_id=account_id,
                    status=str(ng_detail.get("status", "unknown")),
                    tags=ng_detail.get("tags") or {},
                    metadata={
                        "cluster_name": cluster_name,
                        "instance_types": ng_detail.get("instanceTypes", []),
                        "ami_type": ng_detail.get("amiType"),
                        "capacity_type": ng_detail.get("capacityType"),
                        "scaling_config": ng_detail.get("scalingConfig", {}),
                        "node_role": ng_detail.get("nodeRole"),
                        "created_at": safe_iso_timestamp(ng_detail.get("createdAt")),
                    },
                )
            )

    return result
