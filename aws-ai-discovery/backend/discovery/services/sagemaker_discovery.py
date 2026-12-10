"""Amazon SageMaker read-only resource discovery."""

from __future__ import annotations

from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import AccessDeniedError, classify_botocore_error
from backend.discovery.normalizer import normalize_resource, safe_iso_timestamp
from backend.discovery.pagination import paginate_boto3
from backend.discovery.services.base import ServiceDiscoveryResult, record_permission_error

SERVICE_NAME = "sagemaker"


def _discover_endpoints(
    client: Any, region: str, account_id: str, result: ServiceDiscoveryResult
) -> None:
    endpoints = paginate_boto3(
        client, "list_endpoints", "Endpoints", service=SERVICE_NAME, region=region
    )
    for ep in endpoints:
        name = ep.get("EndpointName", "")
        arn = ep.get("EndpointArn")
        result.resources.append(
            normalize_resource(
                resource_id=arn or name,
                resource_arn=arn,
                resource_name=name,
                service=SERVICE_NAME,
                resource_type="endpoint",
                region=region,
                account_id=account_id,
                status=str(ep.get("EndpointStatus", "unknown")),
                metadata={
                    "creation_time": safe_iso_timestamp(ep.get("CreationTime")),
                    "last_modified_time": safe_iso_timestamp(ep.get("LastModifiedTime")),
                },
            )
        )


def _discover_endpoint_configs(
    client: Any, region: str, account_id: str, result: ServiceDiscoveryResult
) -> None:
    configs = paginate_boto3(
        client,
        "list_endpoint_configs",
        "EndpointConfigs",
        service=SERVICE_NAME,
        region=region,
    )
    for cfg in configs:
        name = cfg.get("EndpointConfigName", "")
        arn = cfg.get("EndpointConfigArn")
        result.resources.append(
            normalize_resource(
                resource_id=arn or name,
                resource_arn=arn,
                resource_name=name,
                service=SERVICE_NAME,
                resource_type="endpoint_config",
                region=region,
                account_id=account_id,
                status="active",
                metadata={
                    "creation_time": safe_iso_timestamp(cfg.get("CreationTime")),
                },
            )
        )


def _discover_models(
    client: Any, region: str, account_id: str, result: ServiceDiscoveryResult
) -> None:
    models = paginate_boto3(
        client, "list_models", "Models", service=SERVICE_NAME, region=region
    )
    for model in models:
        name = model.get("ModelName", "")
        arn = model.get("ModelArn")
        result.resources.append(
            normalize_resource(
                resource_id=arn or name,
                resource_arn=arn,
                resource_name=name,
                service=SERVICE_NAME,
                resource_type="model",
                region=region,
                account_id=account_id,
                status="active",
                metadata={
                    "creation_time": safe_iso_timestamp(model.get("CreationTime")),
                },
            )
        )


def _discover_notebook_instances(
    client: Any, region: str, account_id: str, result: ServiceDiscoveryResult
) -> None:
    notebooks = paginate_boto3(
        client,
        "list_notebook_instances",
        "NotebookInstances",
        service=SERVICE_NAME,
        region=region,
    )
    for nb in notebooks:
        name = nb.get("NotebookInstanceName", "")
        arn = nb.get("NotebookInstanceArn")
        result.resources.append(
            normalize_resource(
                resource_id=arn or name,
                resource_arn=arn,
                resource_name=name,
                service=SERVICE_NAME,
                resource_type="notebook_instance",
                region=region,
                account_id=account_id,
                status=str(nb.get("NotebookInstanceStatus", "unknown")),
                metadata={
                    "instance_type": nb.get("InstanceType"),
                    "url": nb.get("Url"),
                    "creation_time": safe_iso_timestamp(nb.get("CreationTime")),
                    "last_modified_time": safe_iso_timestamp(nb.get("LastModifiedTime")),
                },
            )
        )


def _discover_training_jobs(
    client: Any, region: str, account_id: str, result: ServiceDiscoveryResult
) -> None:
    jobs = paginate_boto3(
        client,
        "list_training_jobs",
        "TrainingJobSummaries",
        service=SERVICE_NAME,
        region=region,
    )
    for job in jobs:
        name = job.get("TrainingJobName", "")
        arn = job.get("TrainingJobArn")
        result.resources.append(
            normalize_resource(
                resource_id=arn or name,
                resource_arn=arn,
                resource_name=name,
                service=SERVICE_NAME,
                resource_type="training_job",
                region=region,
                account_id=account_id,
                status=str(job.get("TrainingJobStatus", "unknown")),
                metadata={
                    "creation_time": safe_iso_timestamp(job.get("CreationTime")),
                    "training_end_time": safe_iso_timestamp(job.get("TrainingEndTime")),
                    "last_modified_time": safe_iso_timestamp(job.get("LastModifiedTime")),
                },
            )
        )


def _discover_processing_jobs(
    client: Any, region: str, account_id: str, result: ServiceDiscoveryResult
) -> None:
    jobs = paginate_boto3(
        client,
        "list_processing_jobs",
        "ProcessingJobSummaries",
        service=SERVICE_NAME,
        region=region,
    )
    for job in jobs:
        name = job.get("ProcessingJobName", "")
        arn = job.get("ProcessingJobArn")
        result.resources.append(
            normalize_resource(
                resource_id=arn or name,
                resource_arn=arn,
                resource_name=name,
                service=SERVICE_NAME,
                resource_type="processing_job",
                region=region,
                account_id=account_id,
                status=str(job.get("ProcessingJobStatus", "unknown")),
                metadata={
                    "creation_time": safe_iso_timestamp(job.get("CreationTime")),
                    "processing_end_time": safe_iso_timestamp(
                        job.get("ProcessingEndTime")
                    ),
                    "last_modified_time": safe_iso_timestamp(job.get("LastModifiedTime")),
                },
            )
        )


def discover(
    session_manager: AWSSessionManager,
    region: str,
    account_id: str,
) -> ServiceDiscoveryResult:
    """Discover Amazon SageMaker endpoints, configs, models, notebooks, and jobs."""
    result = ServiceDiscoveryResult()
    client = session_manager.get_client(SERVICE_NAME, region)

    operations = (
        ("sagemaker:ListEndpoints", _discover_endpoints),
        ("sagemaker:ListEndpointConfigs", _discover_endpoint_configs),
        ("sagemaker:ListModels", _discover_models),
        ("sagemaker:ListNotebookInstances", _discover_notebook_instances),
        ("sagemaker:ListTrainingJobs", _discover_training_jobs),
        ("sagemaker:ListProcessingJobs", _discover_processing_jobs),
    )

    hard_failures: list[Exception] = []
    for op_name, handler in operations:
        try:
            handler(client, region, account_id, result)
        except Exception as exc:
            classified = classify_botocore_error(
                exc, service=SERVICE_NAME, region=region
            )
            if isinstance(classified, AccessDeniedError):
                record_permission_error(
                    result,
                    service=SERVICE_NAME,
                    region=region,
                    operation=op_name,
                    exc=classified,
                )
            else:
                hard_failures.append(classified)

    if hard_failures and not result.resources and not result.permission_errors:
        raise hard_failures[0]
    for err in hard_failures:
        result.sub_operation_errors.append(str(err))

    return result
