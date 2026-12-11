"""Read-only AWS network asset discovery and workload-to-ENI correlation."""

from __future__ import annotations

import hashlib
from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import classify_botocore_error
from backend.discovery.normalizer import utc_now_iso
from backend.discovery.pagination import paginate_boto3
from backend.intelligence.schemas.workload import WorkloadCandidate
from backend.network.schemas import NetworkAsset


def _asset_id(region: str, eni_id: str) -> str:
    digest = hashlib.sha256(f"{region}|{eni_id}".encode("utf-8")).hexdigest()[:12]
    return f"net-{digest}"


class NetworkAssetCorrelator:
    """Discovers ENIs, VPC CIDRs, route tables, NACLs and correlates them to workloads."""

    def discover_vpc_cidrs(
        self,
        session_manager: AWSSessionManager | None,
        *,
        regions: list[str],
    ) -> list[str]:
        """Discover all IPv4 CIDR blocks across VPCs in the target regions."""
        if session_manager is None:
            return []
        cidrs: list[str] = []
        for region in regions:
            ec2 = session_manager.get_client("ec2", region)
            try:
                vpcs = paginate_boto3(
                    ec2, "describe_vpcs", "Vpcs", service="ec2", region=region
                )
                for vpc in vpcs:
                    for assoc in vpc.get("CidrBlockAssociationSet") or []:
                        cidr = assoc.get("CidrBlock")
                        if cidr and cidr not in cidrs:
                            cidrs.append(str(cidr))
                    primary = vpc.get("CidrBlock")
                    if primary and primary not in cidrs:
                        cidrs.append(str(primary))
            except Exception:
                continue
        return cidrs

    def discover_and_correlate(
        self,
        session_manager: AWSSessionManager | None,
        workloads: list[WorkloadCandidate],
        *,
        regions: list[str],
    ) -> tuple[list[NetworkAsset], list[str]]:
        """Discover ENIs/routes/NACLs and correlate Workload -> ENI -> Private IP -> VPC -> Subnet."""
        assets: list[NetworkAsset] = []
        errors: list[str] = []
        if session_manager is None:
            return assets, ["No AWS session provided for ENI discovery."]

        now = utc_now_iso()
        workloads_by_instance: dict[str, WorkloadCandidate] = {}
        workloads_by_subnet_or_sg: dict[str, list[WorkloadCandidate]] = {}

        for wl in workloads:
            if wl.primary_service == "ec2":
                workloads_by_instance[wl.primary_resource_id] = wl
            vpc_id = wl.metadata.get("vpc_id")
            if vpc_id:
                workloads_by_subnet_or_sg.setdefault(str(vpc_id), []).append(wl)

        for region in regions:
            ec2 = session_manager.get_client("ec2", region)
            enis: list[dict[str, Any]] = []
            route_by_subnet: dict[str, str] = {}
            route_main_by_vpc: dict[str, str] = {}
            nacl_by_subnet: dict[str, str] = {}

            try:
                enis = paginate_boto3(
                    ec2, "describe_network_interfaces", "NetworkInterfaces", service="ec2", region=region
                )
            except Exception as exc:
                classified = classify_botocore_error(exc, service="ec2", region=region)
                errors.append(f"ec2:DescribeNetworkInterfaces({region}): {classified.message}")
                continue

            try:
                rts = paginate_boto3(
                    ec2, "describe_route_tables", "RouteTables", service="ec2", region=region
                )
                for rt in rts:
                    rt_id = rt.get("RouteTableId")
                    vpc_id = rt.get("VpcId")
                    for assoc in rt.get("Associations", []) or []:
                        if assoc.get("SubnetId") and rt_id:
                            route_by_subnet[assoc["SubnetId"]] = rt_id
                        elif assoc.get("Main") and vpc_id and rt_id:
                            route_main_by_vpc[vpc_id] = rt_id
            except Exception as exc:
                classified = classify_botocore_error(exc, service="ec2", region=region)
                errors.append(f"ec2:DescribeRouteTables({region}): {classified.message}")

            try:
                nacls = paginate_boto3(
                    ec2, "describe_network_acls", "NetworkAcls", service="ec2", region=region
                )
                for nacl in nacls:
                    nacl_id = nacl.get("NetworkAclId")
                    for assoc in nacl.get("Associations", []) or []:
                        if assoc.get("SubnetId") and nacl_id:
                            nacl_by_subnet[assoc["SubnetId"]] = nacl_id
            except Exception as exc:
                classified = classify_botocore_error(exc, service="ec2", region=region)
                errors.append(f"ec2:DescribeNetworkAcls({region}): {classified.message}")

            for eni in enis:
                eni_id = str(eni.get("NetworkInterfaceId", ""))
                vpc_id = eni.get("VpcId")
                subnet_id = eni.get("SubnetId")
                attachment = eni.get("Attachment") or {}
                instance_id = attachment.get("InstanceId")
                requester_id = str(eni.get("RequesterId") or "")
                desc = str(eni.get("Description") or "")

                workload_id: str | None = None
                workload_name: str | None = None
                resource_arn: str | None = None
                confidence = 0.0
                uncertain = False
                uncertainty_reason: str | None = None

                if instance_id and instance_id in workloads_by_instance:
                    wl = workloads_by_instance[instance_id]
                    workload_id = wl.workload_id
                    workload_name = wl.workload_name
                    resource_arn = wl.primary_resource_id
                    confidence = 0.95
                elif "AWS Lambda VPC ENI" in desc or "lambda" in requester_id.lower():
                    candidates = workloads_by_subnet_or_sg.get(str(vpc_id or ""), [])
                    lambda_cands = [c for c in candidates if c.primary_service == "lambda"]
                    if len(lambda_cands) == 1:
                        wl = lambda_cands[0]
                        workload_id = wl.workload_id
                        workload_name = wl.workload_name
                        resource_arn = wl.primary_resource_id
                        confidence = 0.70
                    elif len(lambda_cands) > 1:
                        uncertain = True
                        confidence = 0.35
                        uncertainty_reason = (
                            f"Shared Lambda VPC ENI in {vpc_id} could belong to {len(lambda_cands)} Lambda functions."
                        )
                elif eni.get("PrivateIpAddress"):
                    uncertain = True
                    confidence = 0.20
                    uncertainty_reason = "ENI has no direct EC2 instance or unique Lambda mapping."

                rt_id = route_by_subnet.get(subnet_id or "") or route_main_by_vpc.get(vpc_id or "")
                nacl_id = nacl_by_subnet.get(subnet_id or "")
                assoc_pub = (eni.get("Association") or {}).get("PublicIp")
                sgs = [str(g.get("GroupId")) for g in (eni.get("Groups") or []) if g.get("GroupId")]

                assets.append(
                    NetworkAsset(
                        asset_id=_asset_id(region, eni_id),
                        vpc_id=vpc_id,
                        subnet_id=subnet_id,
                        eni_id=eni_id,
                        private_ip=eni.get("PrivateIpAddress"),
                        public_ip=assoc_pub,
                        security_group_ids=sgs,
                        route_table_id=rt_id,
                        network_acl_id=nacl_id,
                        availability_zone=eni.get("AvailabilityZone"),
                        resource_arn=resource_arn,
                        workload_id=workload_id,
                        workload_name=workload_name,
                        mapping_confidence=confidence,
                        uncertain=uncertain,
                        uncertainty_reason=uncertainty_reason,
                        region=region,
                        source="ec2:DescribeNetworkInterfaces",
                        observed_at=now,
                    )
                )

        return assets, errors
