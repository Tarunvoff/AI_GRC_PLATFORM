"""Amazon EC2 read-only instance discovery."""

from __future__ import annotations

from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.normalizer import (
    normalize_resource,
    safe_iso_timestamp,
    tags_list_to_dict,
)
from backend.discovery.pagination import paginate_boto3
from backend.discovery.services.base import ServiceDiscoveryResult

SERVICE_NAME = "ec2"


def discover(
    session_manager: AWSSessionManager,
    region: str,
    account_id: str,
) -> ServiceDiscoveryResult:
    """Discover Amazon EC2 instances in the specified region."""
    result = ServiceDiscoveryResult()
    client = session_manager.get_client(SERVICE_NAME, region)

    reservations = paginate_boto3(
        client,
        "describe_instances",
        "Reservations",
        service=SERVICE_NAME,
        region=region,
    )

    for reservation in reservations:
        for instance in reservation.get("Instances", []) or []:
            instance_id = instance.get("InstanceId", "")
            tags = tags_list_to_dict(instance.get("Tags"))
            name = tags.get("Name") or instance_id
            state = (instance.get("State") or {}).get("Name", "unknown")
            iam_profile = instance.get("IamInstanceProfile") or {}
            arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"

            metadata: dict[str, Any] = {
                "instance_type": instance.get("InstanceType"),
                "vpc_id": instance.get("VpcId"),
                "subnet_id": instance.get("SubnetId"),
                "availability_zone": (instance.get("Placement") or {}).get(
                    "AvailabilityZone"
                ),
                "iam_instance_profile_arn": iam_profile.get("Arn"),
                "iam_instance_profile_id": iam_profile.get("Id"),
                "security_groups": [
                    {
                        "group_id": sg.get("GroupId"),
                        "group_name": sg.get("GroupName"),
                    }
                    for sg in instance.get("SecurityGroups", []) or []
                ],
                "private_ip_address": instance.get("PrivateIpAddress"),
                "public_ip_address": instance.get("PublicIpAddress"),
                "launch_time": safe_iso_timestamp(instance.get("LaunchTime")),
                "platform": instance.get("PlatformDetails"),
            }

            result.resources.append(
                normalize_resource(
                    resource_id=instance_id,
                    resource_arn=arn,
                    resource_name=name,
                    service=SERVICE_NAME,
                    resource_type="instance",
                    region=region,
                    account_id=account_id,
                    status=str(state),
                    tags=tags,
                    metadata=metadata,
                )
            )

    return result
