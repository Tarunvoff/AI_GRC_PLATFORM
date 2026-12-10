"""Unit tests for all nine AWS service discovery modules."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock

from backend.discovery.services import (
    bedrock_discovery,
    cloudtrail_discovery,
    cloudwatch_discovery,
    ec2_discovery,
    ecs_discovery,
    eks_discovery,
    lambda_discovery,
    s3_discovery,
    sagemaker_discovery,
)
from tests.conftest import FakePaginator, FakeSessionManager, make_client_error


def test_lambda_discovery_redacts_env_values_and_paginates() -> None:
    client = MagicMock()
    client.can_paginate.return_value = True
    client.get_paginator.return_value = FakePaginator(
        [
            {
                "Functions": [
                    {
                        "FunctionName": "agent-runner",
                        "FunctionArn": "arn:aws:lambda:ap-south-1:123456789012:function:agent-runner",
                        "Runtime": "python3.12",
                        "Handler": "app.handler",
                        "MemorySize": 512,
                        "Timeout": 30,
                        "Environment": {
                            "Variables": {
                                "OPENAI_API_KEY": "sk-super-secret-value",
                                "MODEL_NAME": "gpt-4o",
                            }
                        },
                        "Role": "arn:aws:iam::123456789012:role/lambda-exec",
                        "LastModified": "2026-01-15T10:00:00.000+0000",
                        "State": "Active",
                    }
                ]
            },
            {"Functions": []},
        ]
    )
    client.list_tags.return_value = {"Tags": {"env": "dev"}}

    sm = FakeSessionManager({("lambda", "ap-south-1"): client})
    res = lambda_discovery.discover(sm, "ap-south-1", "123456789012")

    assert len(res.resources) == 1
    item = res.resources[0]
    assert item.service == "lambda"
    assert item.resource_type == "function"
    assert item.tags == {"env": "dev"}
    assert item.metadata["environment_variable_names"] == ["MODEL_NAME", "OPENAI_API_KEY"]
    assert "sk-super-secret-value" not in str(item.model_dump())


def test_bedrock_discovery_manual_pagination_and_partial_access_denied() -> None:
    bedrock_client = MagicMock()
    bedrock_client.list_foundation_models.return_value = {
        "modelSummaries": [
            {
                "modelId": "anthropic.claude-3-sonnet-20240229-v1:0",
                "modelArn": "arn:aws:bedrock:ap-south-1::foundation-model/anthropic.claude-3-sonnet-20240229-v1:0",
                "modelName": "Claude 3 Sonnet",
                "providerName": "Anthropic",
                "modelLifecycle": {"status": "ACTIVE"},
            }
        ]
    }
    bedrock_client.list_provisioned_model_throughputs.side_effect = [
        {
            "provisionedModelSummaries": [
                {
                    "provisionedModelArn": "arn:aws:bedrock:ap-south-1:123456789012:provisioned-model/pm1",
                    "provisionedModelName": "claude-pt",
                    "status": "InService",
                    "modelUnits": 2,
                }
            ],
            "nextToken": "page2",
        },
        {"provisionedModelSummaries": []},
    ]
    bedrock_client.list_inference_profiles.return_value = {
        "inferenceProfileSummaries": [
            {
                "inferenceProfileId": "apac.anthropic.claude-3-sonnet",
                "inferenceProfileArn": "arn:aws:bedrock:ap-south-1:123456789012:inference-profile/p1",
                "inferenceProfileName": "APAC Claude",
                "status": "ACTIVE",
            }
        ]
    }

    agent_client = MagicMock()
    agent_client.list_agents.side_effect = make_client_error(
        "AccessDeniedException", "Not authorized to list Bedrock agents"
    )

    sm = FakeSessionManager(
        {
            ("bedrock", "ap-south-1"): bedrock_client,
            ("bedrock-agent", "ap-south-1"): agent_client,
        }
    )
    res = bedrock_discovery.discover(sm, "ap-south-1", "123456789012")

    assert len(res.resources) == 3
    assert {r.resource_type for r in res.resources} == {
        "foundation_model",
        "provisioned_throughput",
        "inference_profile",
    }
    assert len(res.permission_errors) == 1
    assert res.permission_errors[0].operation == "bedrock:ListAgents"


def test_sagemaker_discovery_all_resource_types() -> None:
    client = MagicMock()
    client.can_paginate.return_value = True
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    paginators = {
        "list_endpoints": FakePaginator(
            [{"Endpoints": [{"EndpointName": "ep1", "EndpointArn": "arn:ep1", "EndpointStatus": "InService", "CreationTime": now}]}]
        ),
        "list_endpoint_configs": FakePaginator(
            [{"EndpointConfigs": [{"EndpointConfigName": "cfg1", "EndpointConfigArn": "arn:cfg1", "CreationTime": now}]}]
        ),
        "list_models": FakePaginator(
            [{"Models": [{"ModelName": "m1", "ModelArn": "arn:m1", "CreationTime": now}]}]
        ),
        "list_notebook_instances": FakePaginator(
            [{"NotebookInstances": [{"NotebookInstanceName": "nb1", "NotebookInstanceArn": "arn:nb1", "NotebookInstanceStatus": "InService", "InstanceType": "ml.t3.medium"}]}]
        ),
        "list_training_jobs": FakePaginator(
            [{"TrainingJobSummaries": [{"TrainingJobName": "tj1", "TrainingJobArn": "arn:tj1", "TrainingJobStatus": "Completed"}]}]
        ),
        "list_processing_jobs": FakePaginator(
            [{"ProcessingJobSummaries": [{"ProcessingJobName": "pj1", "ProcessingJobArn": "arn:pj1", "ProcessingJobStatus": "Completed"}]}]
        ),
    }
    client.get_paginator.side_effect = lambda op: paginators[op]

    sm = FakeSessionManager({("sagemaker", "ap-south-1"): client})
    res = sagemaker_discovery.discover(sm, "ap-south-1", "123456789012")

    assert len(res.resources) == 6
    assert {r.resource_type for r in res.resources} == {
        "endpoint",
        "endpoint_config",
        "model",
        "notebook_instance",
        "training_job",
        "processing_job",
    }


def test_ec2_discovery_normalizes_tags_and_vpc() -> None:
    client = MagicMock()
    client.can_paginate.return_value = True
    client.get_paginator.return_value = FakePaginator(
        [
            {
                "Reservations": [
                    {
                        "Instances": [
                            {
                                "InstanceId": "i-0abc123",
                                "InstanceType": "g5.xlarge",
                                "State": {"Name": "running"},
                                "VpcId": "vpc-111",
                                "SubnetId": "subnet-222",
                                "IamInstanceProfile": {"Arn": "arn:aws:iam::123456789012:instance-profile/gpu"},
                                "Tags": [{"Key": "Name", "Value": "vllm-node"}],
                            }
                        ]
                    }
                ]
            }
        ]
    )

    sm = FakeSessionManager({("ec2", "ap-south-1"): client})
    res = ec2_discovery.discover(sm, "ap-south-1", "123456789012")

    assert len(res.resources) == 1
    inst = res.resources[0]
    assert inst.resource_name == "vllm-node"
    assert inst.status == "running"
    assert inst.metadata["vpc_id"] == "vpc-111"
    assert inst.metadata["instance_type"] == "g5.xlarge"


def test_ecs_and_eks_discovery() -> None:
    ecs_client = MagicMock()
    ecs_client.can_paginate.return_value = True
    ecs_paginators = {
        "list_clusters": FakePaginator([{"clusterArns": ["arn:aws:ecs:ap-south-1:123456789012:cluster/ai"]}]),
        "list_services": FakePaginator([{"serviceArns": ["arn:aws:ecs:ap-south-1:123456789012:service/ai/api"]}]),
        "list_task_definitions": FakePaginator([{"taskDefinitionArns": ["arn:aws:ecs:ap-south-1:123456789012:task-definition/api:1"]}]),
    }
    ecs_client.get_paginator.side_effect = lambda op: ecs_paginators[op]
    ecs_client.describe_clusters.return_value = {"clusters": [{"clusterArn": "arn:aws:ecs:ap-south-1:123456789012:cluster/ai", "clusterName": "ai", "status": "ACTIVE"}]}
    ecs_client.describe_services.return_value = {"services": [{"serviceArn": "arn:aws:ecs:ap-south-1:123456789012:service/ai/api", "serviceName": "api", "status": "ACTIVE"}]}
    ecs_client.describe_task_definition.return_value = {
        "taskDefinition": {
            "family": "api",
            "revision": 1,
            "status": "ACTIVE",
            "containerDefinitions": [
                {
                    "name": "web",
                    "image": "nginx:latest",
                    "environment": [{"name": "API_SECRET", "value": "should-not-leak"}],
                }
            ],
        }
    }

    eks_client = MagicMock()
    eks_client.can_paginate.return_value = True
    eks_paginators = {
        "list_clusters": FakePaginator([{"clusters": ["eks-ai"]}]),
        "list_nodegroups": FakePaginator([{"nodegroups": ["ng-gpu"]}]),
    }
    eks_client.get_paginator.side_effect = lambda op: eks_paginators[op]
    eks_client.describe_cluster.return_value = {"cluster": {"arn": "arn:eks:cluster/eks-ai", "status": "ACTIVE", "version": "1.30"}}
    eks_client.describe_nodegroup.return_value = {"nodegroup": {"nodegroupArn": "arn:eks:ng/ng-gpu", "status": "ACTIVE", "instanceTypes": ["g5.2xlarge"]}}

    sm = FakeSessionManager({("ecs", "ap-south-1"): ecs_client, ("eks", "ap-south-1"): eks_client})

    ecs_res = ecs_discovery.discover(sm, "ap-south-1", "123456789012")
    assert len(ecs_res.resources) == 3
    td = [r for r in ecs_res.resources if r.resource_type == "task_definition"][0]
    assert td.metadata["containers"][0]["environment_variable_names"] == ["API_SECRET"]
    assert "should-not-leak" not in str(td.model_dump())

    eks_res = eks_discovery.discover(sm, "ap-south-1", "123456789012")
    assert len(eks_res.resources) == 2


def test_s3_discovery_no_object_access_and_handles_missing_encryption_and_tags() -> None:
    s3_client = MagicMock()
    s3_client.list_buckets.return_value = {
        "Buckets": [{"Name": "ai-datasets-bucket", "CreationDate": datetime(2026, 1, 1, tzinfo=timezone.utc)}]
    }
    s3_client.get_bucket_location.return_value = {"LocationConstraint": "ap-south-1"}
    s3_client.get_bucket_encryption.side_effect = make_client_error(
        "ServerSideEncryptionConfigurationNotFoundError", "No encryption"
    )
    s3_client.get_bucket_tagging.side_effect = make_client_error("NoSuchTagSet", "No tags")

    sm = FakeSessionManager({("s3", "ap-south-1"): s3_client})
    res = s3_discovery.discover(sm, "ap-south-1", "123456789012", target_regions={"ap-south-1"})

    assert len(res.resources) == 1
    assert res.resources[0].metadata["encryption"]["enabled"] is False
    assert res.resources[0].tags == {}
    s3_client.get_object.assert_not_called()
    s3_client.list_objects_v2.assert_not_called()


def test_cloudwatch_and_cloudtrail_discovery() -> None:
    logs_client = MagicMock()
    logs_client.can_paginate.return_value = True
    logs_client.get_paginator.return_value = FakePaginator(
        [{"logGroups": [{"logGroupName": "/aws/lambda/agent-runner", "arn": "arn:aws:logs:ap-south-1:123456789012:log-group:/aws/lambda/agent-runner:*", "retentionInDays": 30}]}]
    )
    logs_client.list_tags_for_resource.return_value = {"tags": {"team": "ai"}}

    ct_client = MagicMock()
    ct_client.describe_trails.return_value = {
        "trailList": [{"Name": "org-trail", "TrailARN": "arn:aws:cloudtrail:ap-south-1:123456789012:trail/org-trail", "HomeRegion": "ap-south-1", "IsMultiRegionTrail": True}]
    }
    ct_client.list_tags.return_value = {"ResourceTagList": [{"ResourceId": "arn:aws:cloudtrail:ap-south-1:123456789012:trail/org-trail", "TagsList": [{"Key": "env", "Value": "prod"}]}]}
    ct_client.get_trail_status.return_value = {"IsLogging": True}
    ct_client.get_event_selectors.return_value = {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "All"}]}

    sm = FakeSessionManager({("logs", "ap-south-1"): logs_client, ("cloudtrail", "ap-south-1"): ct_client})

    cw_res = cloudwatch_discovery.discover(sm, "ap-south-1", "123456789012")
    assert len(cw_res.resources) == 1
    assert cw_res.resources[0].metadata["associated_resource"] == {"service": "lambda", "resource_name": "agent-runner"}

    ct_res = cloudtrail_discovery.discover(sm, "ap-south-1", "123456789012")
    assert len(ct_res.resources) == 1
    assert ct_res.resources[0].status == "logging"
    assert ct_res.resources[0].metadata["management_events_enabled"] is True
