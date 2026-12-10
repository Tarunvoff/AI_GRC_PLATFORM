"""Amazon Bedrock read-only resource discovery."""

from __future__ import annotations

from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import (
    AccessDeniedError,
    UnsupportedRegionError,
    classify_botocore_error,
)
from backend.discovery.normalizer import normalize_resource, safe_iso_timestamp
from backend.discovery.pagination import call_with_retry, paginate_manual
from backend.discovery.services.base import ServiceDiscoveryResult, record_permission_error

SERVICE_NAME = "bedrock"


def _discover_foundation_models(
    client: Any, region: str, account_id: str, result: ServiceDiscoveryResult
) -> None:
    response = call_with_retry(
        client.list_foundation_models,
        service=SERVICE_NAME,
        region=region,
    )
    for model in response.get("modelSummaries", []) or []:
        model_id = model.get("modelId", "")
        model_arn = model.get("modelArn")
        lifecycle = (model.get("modelLifecycle") or {}).get("status", "ACTIVE")
        result.resources.append(
            normalize_resource(
                resource_id=model_id,
                resource_arn=model_arn,
                resource_name=model.get("modelName") or model_id,
                service=SERVICE_NAME,
                resource_type="foundation_model",
                region=region,
                account_id=account_id,
                status=str(lifecycle),
                metadata={
                    "provider_name": model.get("providerName"),
                    "input_modalities": model.get("inputModalities", []),
                    "output_modalities": model.get("outputModalities", []),
                    "response_streaming_supported": model.get(
                        "responseStreamingSupported"
                    ),
                    "customizations_supported": model.get("customizationsSupported", []),
                    "inference_types_supported": model.get("inferenceTypesSupported", []),
                },
            )
        )


def _discover_provisioned_throughputs(
    client: Any, region: str, account_id: str, result: ServiceDiscoveryResult
) -> None:
    items = paginate_manual(
        client,
        "list_provisioned_model_throughputs",
        "provisionedModelSummaries",
        token_param="nextToken",
        token_response_key="nextToken",
        service=SERVICE_NAME,
        region=region,
    )
    for item in items:
        arn = item.get("provisionedModelArn", "")
        name = item.get("provisionedModelName") or arn
        result.resources.append(
            normalize_resource(
                resource_id=arn or name,
                resource_arn=arn or None,
                resource_name=name,
                service=SERVICE_NAME,
                resource_type="provisioned_throughput",
                region=region,
                account_id=account_id,
                status=str(item.get("status", "unknown")),
                metadata={
                    "model_arn": item.get("modelArn"),
                    "desired_model_arn": item.get("desiredModelArn"),
                    "foundation_model_arn": item.get("foundationModelArn"),
                    "model_units": item.get("modelUnits"),
                    "desired_model_units": item.get("desiredModelUnits"),
                    "commitment_duration": item.get("commitmentDuration"),
                    "creation_time": safe_iso_timestamp(item.get("creationTime")),
                    "last_modified_time": safe_iso_timestamp(
                        item.get("lastModifiedTime")
                    ),
                },
            )
        )


def _discover_inference_profiles(
    client: Any, region: str, account_id: str, result: ServiceDiscoveryResult
) -> None:
    items = paginate_manual(
        client,
        "list_inference_profiles",
        "inferenceProfileSummaries",
        token_param="nextToken",
        token_response_key="nextToken",
        service=SERVICE_NAME,
        region=region,
    )
    for profile in items:
        profile_id = profile.get("inferenceProfileId", "")
        profile_arn = profile.get("inferenceProfileArn")
        result.resources.append(
            normalize_resource(
                resource_id=profile_id,
                resource_arn=profile_arn,
                resource_name=profile.get("inferenceProfileName") or profile_id,
                service=SERVICE_NAME,
                resource_type="inference_profile",
                region=region,
                account_id=account_id,
                status=str(profile.get("status", "unknown")),
                metadata={
                    "type": profile.get("type"),
                    "description": profile.get("description"),
                    "models": profile.get("models", []),
                    "created_at": safe_iso_timestamp(profile.get("createdAt")),
                    "updated_at": safe_iso_timestamp(profile.get("updatedAt")),
                },
            )
        )


def _discover_agents(
    agent_client: Any, region: str, account_id: str, result: ServiceDiscoveryResult
) -> None:
    items = paginate_manual(
        agent_client,
        "list_agents",
        "agentSummaries",
        token_param="nextToken",
        token_response_key="nextToken",
        service="bedrock-agent",
        region=region,
    )
    for agent in items:
        agent_id = agent.get("agentId", "")
        agent_name = agent.get("agentName") or agent_id
        agent_arn = f"arn:aws:bedrock:{region}:{account_id}:agent/{agent_id}"
        result.resources.append(
            normalize_resource(
                resource_id=agent_id,
                resource_arn=agent_arn,
                resource_name=agent_name,
                service=SERVICE_NAME,
                resource_type="agent",
                region=region,
                account_id=account_id,
                status=str(agent.get("agentStatus", "unknown")),
                metadata={
                    "description": agent.get("description"),
                    "latest_agent_version": agent.get("latestAgentVersion"),
                    "updated_at": safe_iso_timestamp(agent.get("updatedAt")),
                },
            )
        )


def discover(
    session_manager: AWSSessionManager,
    region: str,
    account_id: str,
) -> ServiceDiscoveryResult:
    """Discover Amazon Bedrock models, throughputs, inference profiles, and agents."""
    result = ServiceDiscoveryResult()
    bedrock_client = session_manager.get_client("bedrock", region)
    agent_client = session_manager.get_client("bedrock-agent", region)

    operations = (
        ("bedrock:ListFoundationModels", _discover_foundation_models, bedrock_client),
        (
            "bedrock:ListProvisionedModelThroughputs",
            _discover_provisioned_throughputs,
            bedrock_client,
        ),
        ("bedrock:ListInferenceProfiles", _discover_inference_profiles, bedrock_client),
        ("bedrock:ListAgents", _discover_agents, agent_client),
    )

    hard_failures: list[Exception] = []
    for op_name, handler, client in operations:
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
            elif isinstance(classified, UnsupportedRegionError):
                result.sub_operation_errors.append(f"{op_name}: {classified.message}")
            else:
                hard_failures.append(classified)

    if hard_failures and not result.resources and not result.permission_errors:
        raise hard_failures[0]
    for err in hard_failures:
        result.sub_operation_errors.append(str(err))

    return result
