"""Correlates normalized AWS resources into candidate workloads for AI evaluation."""

from __future__ import annotations

import hashlib

from backend.discovery.schemas.resource import NormalizedResource
from backend.intelligence.schemas.workload import WorkloadCandidate

_WORKLOAD_RESOURCE_TYPES: set[tuple[str, str]] = {
    ("lambda", "function"),
    ("ec2", "instance"),
    ("ecs", "service"),
    ("eks", "cluster"),
    ("sagemaker", "endpoint"),
    ("sagemaker", "notebook_instance"),
    ("sagemaker", "training_job"),
    ("sagemaker", "processing_job"),
    ("bedrock", "agent"),
    ("bedrock", "provisioned_throughput"),
}


def _make_workload_id(service: str, region: str, resource_id: str) -> str:
    digest = hashlib.sha256(f"{service}|{region}|{resource_id}".encode("utf-8")).hexdigest()[:12]
    return f"wl-{service}-{digest}"


class WorkloadDetector:
    """Builds correlated WorkloadCandidate records from Phase 1 NormalizedResources."""

    def detect_workloads(
        self, resources: list[NormalizedResource]
    ) -> tuple[list[WorkloadCandidate], dict[str, NormalizedResource]]:
        """Identify candidate workloads and link associated log groups and roles."""
        resources_by_id = {r.resource_id: r for r in resources}
        log_groups_by_target: dict[tuple[str, str, str], list[str]] = {}

        for res in resources:
            if res.service == "cloudwatch" and res.resource_type == "log_group":
                assoc = res.metadata.get("associated_resource")
                if isinstance(assoc, dict):
                    svc = str(assoc.get("service", ""))
                    name = str(assoc.get("resource_name", ""))
                    if svc and name:
                        log_groups_by_target.setdefault((svc, res.region, name), []).append(
                            res.resource_name
                        )

        workloads: list[WorkloadCandidate] = []
        for res in resources:
            if (res.service, res.resource_type) not in _WORKLOAD_RESOURCE_TYPES:
                continue

            associated_ids = [res.resource_id]
            linked_logs = log_groups_by_target.get(
                (res.service, res.region, res.resource_name), []
            )
            for lg_name in linked_logs:
                for candidate_lg in resources:
                    if (
                        candidate_lg.service == "cloudwatch"
                        and candidate_lg.resource_type == "log_group"
                        and candidate_lg.resource_name == lg_name
                        and candidate_lg.resource_id not in associated_ids
                    ):
                        associated_ids.append(candidate_lg.resource_id)

            role_arn = (
                res.metadata.get("execution_role_arn")
                or res.metadata.get("role_arn")
                or res.metadata.get("iam_instance_profile_arn")
            )

            workloads.append(
                WorkloadCandidate(
                    workload_id=_make_workload_id(res.service, res.region, res.resource_id),
                    workload_name=res.resource_name,
                    primary_resource_id=res.resource_id,
                    primary_service=res.service,
                    region=res.region,
                    account_id=res.account_id,
                    associated_resource_ids=associated_ids,
                    execution_role_arn=role_arn,
                    log_group_names=linked_logs,
                    metadata={
                        "resource_type": res.resource_type,
                        "status": res.status,
                        "vpc_id": res.metadata.get("vpc_id"),
                    },
                )
            )

        return workloads, resources_by_id
