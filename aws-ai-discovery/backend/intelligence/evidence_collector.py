"""Independent read-only evidence collectors for config, telemetry, audit, and network."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import AccessDeniedError, classify_botocore_error
from backend.discovery.logging_config import get_logger
from backend.discovery.normalizer import safe_iso_timestamp, utc_now_iso
from backend.discovery.pagination import call_with_retry
from backend.discovery.schemas.resource import NormalizedResource
from backend.intelligence.evidence_registry import EvidenceRegistry
from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
    MissingEvidenceRecord,
    TelemetryCoverage,
)
from backend.intelligence.schemas.workload import WorkloadCandidate

logger = get_logger(__name__)

_AI_ENV_VAR_HINTS = (
    "OPENAI",
    "ANTHROPIC",
    "BEDROCK",
    "SAGEMAKER",
    "LANGCHAIN",
    "LANGGRAPH",
    "OLLAMA",
    "HUGGINGFACE",
    "MCP_",
)

_TELEMETRY_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "bedrock_invocation_log",
        re.compile(r"\b(InvokeModel|InvokeModelWithResponseStream|Converse|ConverseStream|bedrock-runtime)\b", re.I),
        "Detected Amazon Bedrock model invocation indicator in application logs.",
    ),
    (
        "sagemaker_invocation_log",
        re.compile(r"\b(InvokeEndpoint|InvokeEndpointAsync|sagemaker-runtime)\b", re.I),
        "Detected Amazon SageMaker endpoint invocation indicator in application logs.",
    ),
    (
        "ai_provider_sdk_log",
        re.compile(r"\b(openai|anthropic|ollama|cohere|mistral|groq)\b", re.I),
        "Detected third-party AI provider SDK indicator in application logs.",
    ),
    (
        "agent_framework_log",
        re.compile(r"\b(langchain|langgraph|StateGraph|AgentExecutor|crewai|autogen)\b", re.I),
        "Detected AI agent orchestration framework indicator in application logs.",
    ),
    (
        "mcp_tool_event",
        re.compile(r"\b(mcp|tools/call|tools/list|modelcontextprotocol)\b", re.I),
        "Detected MCP tool discovery or invocation event in application logs.",
    ),
    (
        "agent_tool_execution_log",
        re.compile(r"\b(tool_use|tool_calls|function_call|select_tool|tool_selected|delegate_to|agent_handoff|tool_error|tool_failed|human_approval|approval_required)\b", re.I),
        "Detected agent tool selection, invocation, failure, approval, or delegation event in application logs.",
    ),
)

_KNOWN_AI_DOMAINS = (
    "api.openai.com",
    "api.anthropic.com",
    "bedrock-runtime",
    "runtime.sagemaker",
    "api.cohere.ai",
    "generativelanguage.googleapis.com",
)


def _make_evidence_id(workload_id: str, source: EvidenceSource, signal_type: str, seed: str) -> str:
    digest = hashlib.sha256(f"{workload_id}|{source.value}|{signal_type}|{seed}".encode("utf-8")).hexdigest()[:16]
    return f"ev-{digest}"


class EvidenceCollector:
    """Runs independent read-only collectors and populates an EvidenceRegistry."""

    def __init__(
        self,
        session_manager: AWSSessionManager | None = None,
        registry: EvidenceRegistry | None = None,
    ) -> None:
        self.session_manager = session_manager
        self.registry = registry or EvidenceRegistry()

    def collect_all(
        self,
        workloads: list[WorkloadCandidate],
        resources_by_id: dict[str, NormalizedResource],
        *,
        regions: list[str] | None = None,
        lookback_hours: int = 24,
    ) -> dict[str, TelemetryCoverage]:
        """Run all four evidence collectors and return per-workload TelemetryCoverage."""
        coverage_map: dict[str, TelemetryCoverage] = {
            w.workload_id: TelemetryCoverage() for w in workloads
        }

        self.collect_config_evidence(workloads, resources_by_id, coverage_map)
        if self.session_manager is not None:
            self.collect_telemetry_evidence(
                workloads, coverage_map, lookback_hours=lookback_hours
            )
            target_regions = regions or list({w.region for w in workloads} or [self.session_manager.default_region])
            self.collect_audit_evidence(
                workloads, coverage_map, regions=target_regions, lookback_hours=lookback_hours
            )
            self.collect_network_evidence(
                workloads, coverage_map, regions=target_regions
            )
        else:
            for wl_id, cov in coverage_map.items():
                self.registry.add_missing_evidence(
                    MissingEvidenceRecord(
                        source=EvidenceSource.APPLICATION_TELEMETRY,
                        collector="telemetry_collector",
                        reason="No AWS session provided; CloudWatch log telemetry not inspected.",
                        resource_id=wl_id,
                    )
                )
                cov.partial_failures.append("No AWS session for live telemetry/audit/network.")

        return coverage_map

    def collect_config_evidence(
        self,
        workloads: list[WorkloadCandidate],
        resources_by_id: dict[str, NormalizedResource],
        coverage_map: dict[str, TelemetryCoverage],
    ) -> None:
        """Collect configuration-level AI indicators from discovered resources & IAM."""
        for wl in workloads:
            cov = coverage_map.setdefault(wl.workload_id, TelemetryCoverage())
            cov.resource_config_inspected = True
            primary = resources_by_id.get(wl.primary_resource_id)
            if primary is None:
                continue

            now = utc_now_iso()

            # 1. Service-native AI resources
            if primary.service == "sagemaker" and primary.resource_type in {
                "endpoint",
                "model",
                "notebook_instance",
                "training_job",
                "processing_job",
            }:
                self.registry.add_evidence(
                    EvidenceItem(
                        evidence_id=_make_evidence_id(
                            wl.workload_id, EvidenceSource.RESOURCE_CONFIG, "sagemaker_resource", primary.resource_id
                        ),
                        workload_id=wl.workload_id,
                        resource_id=primary.resource_id,
                        source=EvidenceSource.RESOURCE_CONFIG,
                        signal_type="sagemaker_resource",
                        strength=EvidenceStrength.STRONG,
                        summary=f"Provisioned SageMaker {primary.resource_type} '{primary.resource_name}'.",
                        observed_at=now,
                        details={"resource_type": primary.resource_type, "status": primary.status},
                    )
                )

            if primary.service == "bedrock" and primary.resource_type == "agent":
                self.registry.add_evidence(
                    EvidenceItem(
                        evidence_id=_make_evidence_id(
                            wl.workload_id, EvidenceSource.RESOURCE_CONFIG, "bedrock_agent_resource", primary.resource_id
                        ),
                        workload_id=wl.workload_id,
                        resource_id=primary.resource_id,
                        source=EvidenceSource.RESOURCE_CONFIG,
                        signal_type="bedrock_agent_resource",
                        strength=EvidenceStrength.STRONG,
                        summary=f"Amazon Bedrock Agent '{primary.resource_name}' configured.",
                        observed_at=now,
                        details=primary.metadata,
                    )
                )
                self._collect_bedrock_agent_details(wl, primary, cov)

            if primary.service == "bedrock" and primary.resource_type == "provisioned_throughput":
                self.registry.add_evidence(
                    EvidenceItem(
                        evidence_id=_make_evidence_id(
                            wl.workload_id, EvidenceSource.RESOURCE_CONFIG, "bedrock_provisioned_throughput", primary.resource_id
                        ),
                        workload_id=wl.workload_id,
                        resource_id=primary.resource_id,
                        source=EvidenceSource.RESOURCE_CONFIG,
                        signal_type="bedrock_provisioned_throughput",
                        strength=EvidenceStrength.STRONG,
                        summary=f"Bedrock provisioned throughput '{primary.resource_name}' configured.",
                        observed_at=now,
                        details=primary.metadata,
                    )
                )

            # 2. Environment variable name hints (explicitly WEAK - names alone never confirm AI)
            env_names: list[str] = list(primary.metadata.get("environment_variable_names") or [])
            for container in primary.metadata.get("containers") or []:
                env_names.extend(container.get("environment_variable_names") or [])

            matched_env = [
                name for name in env_names if any(hint in name.upper() for hint in _AI_ENV_VAR_HINTS)
            ]
            if matched_env:
                self.registry.add_evidence(
                    EvidenceItem(
                        evidence_id=_make_evidence_id(
                            wl.workload_id, EvidenceSource.RESOURCE_CONFIG, "ai_env_var_names", ",".join(sorted(matched_env))
                        ),
                        workload_id=wl.workload_id,
                        resource_id=primary.resource_id,
                        source=EvidenceSource.RESOURCE_CONFIG,
                        signal_type="ai_env_var_names",
                        strength=EvidenceStrength.WEAK,
                        summary=f"Environment variable names suggest AI configuration: {', '.join(sorted(matched_env))}.",
                        observed_at=now,
                        details={"environment_variable_names": sorted(matched_env)},
                    )
                )

            # 3. IAM execution role policy inspection
            if self.session_manager is not None and wl.execution_role_arn:
                self._collect_iam_role_evidence(wl, wl.execution_role_arn, cov)

    def _collect_bedrock_agent_details(
        self,
        wl: WorkloadCandidate,
        primary: NormalizedResource,
        cov: TelemetryCoverage,
    ) -> None:
        if self.session_manager is None:
            return
        agent_id = primary.resource_id
        client = self.session_manager.get_client("bedrock-agent", wl.region)
        try:
            aliases_resp = call_with_retry(
                client.list_agent_aliases,
                agentId=agent_id,
                service="bedrock-agent",
                region=wl.region,
            )
            aliases = aliases_resp.get("agentAliasSummaries", []) or []
            if aliases:
                self.registry.add_evidence(
                    EvidenceItem(
                        evidence_id=_make_evidence_id(
                            wl.workload_id, EvidenceSource.RESOURCE_CONFIG, "bedrock_agent_aliases", agent_id
                        ),
                        workload_id=wl.workload_id,
                        resource_id=primary.resource_id,
                        source=EvidenceSource.RESOURCE_CONFIG,
                        signal_type="bedrock_agent_aliases",
                        strength=EvidenceStrength.STRONG,
                        summary=f"Bedrock Agent has {len(aliases)} configured alias(es).",
                        observed_at=utc_now_iso(),
                        details={"alias_count": len(aliases)},
                    )
                )

            version = str(primary.metadata.get("latest_agent_version") or "DRAFT")
            ag_resp = call_with_retry(
                client.list_agent_action_groups,
                agentId=agent_id,
                agentVersion=version,
                service="bedrock-agent",
                region=wl.region,
            )
            action_groups = ag_resp.get("actionGroupSummaries", []) or []
            if action_groups:
                self.registry.add_evidence(
                    EvidenceItem(
                        evidence_id=_make_evidence_id(
                            wl.workload_id, EvidenceSource.RESOURCE_CONFIG, "bedrock_agent_action_groups", agent_id
                        ),
                        workload_id=wl.workload_id,
                        resource_id=primary.resource_id,
                        source=EvidenceSource.RESOURCE_CONFIG,
                        signal_type="bedrock_agent_action_groups",
                        strength=EvidenceStrength.STRONG,
                        summary=f"Bedrock Agent has {len(action_groups)} action group(s) for tool execution.",
                        observed_at=utc_now_iso(),
                        details={
                            "action_groups": [ag.get("actionGroupName") for ag in action_groups]
                        },
                    )
                )
        except Exception as exc:
            classified = classify_botocore_error(exc, service="bedrock-agent", region=wl.region)
            self.registry.add_missing_evidence(
                MissingEvidenceRecord(
                    source=EvidenceSource.RESOURCE_CONFIG,
                    collector="config_collector",
                    reason=classified.message,
                    resource_id=primary.resource_id,
                    operation="bedrock:ListAgentAliases/ListAgentActionGroups",
                )
            )
            cov.partial_failures.append(f"bedrock-agent details: {classified.error_code}")

    def _collect_iam_role_evidence(
        self,
        wl: WorkloadCandidate,
        role_arn: str,
        cov: TelemetryCoverage,
    ) -> None:
        if self.session_manager is None or ":role/" not in role_arn:
            return
        role_name = role_arn.rsplit("/", 1)[-1]
        iam = self.session_manager.get_client("iam", wl.region)
        try:
            attached = call_with_retry(
                iam.list_attached_role_policies,
                RoleName=role_name,
                service="iam",
                region=wl.region,
            )
            policy_names = [
                p.get("PolicyName", "") for p in attached.get("AttachedPolicies", []) or []
            ]
            ai_policies = [
                name for name in policy_names
                if any(tok in name.lower() for tok in ("bedrock", "sagemaker"))
            ]
            if ai_policies:
                self.registry.add_evidence(
                    EvidenceItem(
                        evidence_id=_make_evidence_id(
                            wl.workload_id, EvidenceSource.RESOURCE_CONFIG, "iam_ai_policy", role_arn
                        ),
                        workload_id=wl.workload_id,
                        resource_id=wl.primary_resource_id,
                        source=EvidenceSource.RESOURCE_CONFIG,
                        signal_type="iam_ai_policy",
                        strength=EvidenceStrength.MODERATE,
                        summary=f"Execution role '{role_name}' has AI-related attached policies: {', '.join(ai_policies)}.",
                        observed_at=utc_now_iso(),
                        details={"role_arn": role_arn, "policies": ai_policies},
                    )
                )
        except Exception as exc:
            classified = classify_botocore_error(exc, service="iam", region=wl.region)
            self.registry.add_missing_evidence(
                MissingEvidenceRecord(
                    source=EvidenceSource.RESOURCE_CONFIG,
                    collector="config_collector",
                    reason=classified.message,
                    resource_id=wl.primary_resource_id,
                    operation="iam:ListAttachedRolePolicies",
                )
            )
            if isinstance(classified, AccessDeniedError):
                cov.partial_failures.append("iam:ListAttachedRolePolicies AccessDenied")

    def collect_telemetry_evidence(
        self,
        workloads: list[WorkloadCandidate],
        coverage_map: dict[str, TelemetryCoverage],
        *,
        lookback_hours: int = 24,
        max_events_per_log_group: int = 100,
    ) -> None:
        """Scan associated CloudWatch log groups for AI SDK, Bedrock, SageMaker, and agent signals."""
        if self.session_manager is None:
            return

        start_ms = int((datetime.now(timezone.utc) - timedelta(hours=lookback_hours)).timestamp() * 1000)

        for wl in workloads:
            cov = coverage_map.setdefault(wl.workload_id, TelemetryCoverage())
            if not wl.log_group_names:
                self.registry.add_missing_evidence(
                    MissingEvidenceRecord(
                        source=EvidenceSource.APPLICATION_TELEMETRY,
                        collector="telemetry_collector",
                        reason="No CloudWatch log group associated with workload.",
                        resource_id=wl.primary_resource_id,
                    )
                )
                continue

            logs_client = self.session_manager.get_client("logs", wl.region)
            for lg_name in wl.log_group_names:
                try:
                    resp = call_with_retry(
                        logs_client.filter_log_events,
                        logGroupName=lg_name,
                        startTime=start_ms,
                        limit=max_events_per_log_group,
                        service="cloudwatch",
                        region=wl.region,
                    )
                    cov.application_telemetry_inspected = True
                    events = resp.get("events", []) or []
                    for event in events:
                        msg = str(event.get("message", ""))
                        ts_ms = event.get("timestamp")
                        observed_at = (
                            datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).isoformat()
                            if isinstance(ts_ms, (int, float))
                            else utc_now_iso()
                        )
                        for signal_type, pattern, summary in _TELEMETRY_PATTERNS:
                            match = pattern.search(msg)
                            if match:
                                self.registry.add_evidence(
                                    EvidenceItem(
                                        evidence_id=_make_evidence_id(
                                            wl.workload_id,
                                            EvidenceSource.APPLICATION_TELEMETRY,
                                            signal_type,
                                            f"{lg_name}:{ts_ms}:{match.group(0)}",
                                        ),
                                        workload_id=wl.workload_id,
                                        resource_id=wl.primary_resource_id,
                                        source=EvidenceSource.APPLICATION_TELEMETRY,
                                        signal_type=signal_type,
                                        strength=EvidenceStrength.STRONG,
                                        summary=summary,
                                        observed_at=observed_at,
                                        details={
                                            "log_group": lg_name,
                                            "matched_indicator": match.group(0),
                                        },
                                    )
                                )
                except Exception as exc:
                    classified = classify_botocore_error(
                        exc, service="cloudwatch", region=wl.region
                    )
                    self.registry.add_missing_evidence(
                        MissingEvidenceRecord(
                            source=EvidenceSource.APPLICATION_TELEMETRY,
                            collector="telemetry_collector",
                            reason=classified.message,
                            resource_id=wl.primary_resource_id,
                            operation="logs:FilterLogEvents",
                        )
                    )
                    cov.partial_failures.append(
                        f"logs:FilterLogEvents({lg_name}): {classified.error_code}"
                    )

    def collect_audit_evidence(
        self,
        workloads: list[WorkloadCandidate],
        coverage_map: dict[str, TelemetryCoverage],
        *,
        regions: list[str],
        lookback_hours: int = 24,
    ) -> None:
        """Inspect CloudTrail LookupEvents for Bedrock and SageMaker invocations."""
        if self.session_manager is None:
            return

        start_time = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
        role_to_workloads: dict[str, list[WorkloadCandidate]] = {}
        for wl in workloads:
            if wl.execution_role_arn:
                role_to_workloads.setdefault(wl.execution_role_arn, []).append(wl)

        for region in regions:
            ct = self.session_manager.get_client("cloudtrail", region)
            try:
                resp = call_with_retry(
                    ct.lookup_events,
                    StartTime=start_time,
                    MaxResults=50,
                    service="cloudtrail",
                    region=region,
                )
                for wl in workloads:
                    if wl.region == region:
                        coverage_map[wl.workload_id].aws_audit_inspected = True

                for ev in resp.get("Events", []) or []:
                    event_name = str(ev.get("EventName", ""))
                    event_source = str(ev.get("EventSource", ""))
                    is_bedrock = "bedrock" in event_source and event_name in {
                        "InvokeModel",
                        "InvokeModelWithResponseStream",
                        "Converse",
                        "ConverseStream",
                        "InvokeAgent",
                    }
                    is_sagemaker = "sagemaker" in event_source and event_name in {
                        "InvokeEndpoint",
                        "InvokeEndpointAsync",
                    }
                    if not (is_bedrock or is_sagemaker):
                        continue

                    event_ts = safe_iso_timestamp(ev.get("EventTime")) or utc_now_iso()
                    signal = "cloudtrail_bedrock_invoke" if is_bedrock else "cloudtrail_sagemaker_invoke"
                    matched_workloads = [w for w in workloads if w.region == region]
                    for wl in matched_workloads:
                        self.registry.add_evidence(
                            EvidenceItem(
                                evidence_id=_make_evidence_id(
                                    wl.workload_id,
                                    EvidenceSource.AWS_AUDIT,
                                    signal,
                                    str(ev.get("EventId") or event_ts),
                                ),
                                workload_id=wl.workload_id,
                                resource_id=wl.primary_resource_id,
                                source=EvidenceSource.AWS_AUDIT,
                                signal_type=signal,
                                strength=EvidenceStrength.STRONG,
                                summary=f"CloudTrail recorded {event_source}:{event_name}.",
                                observed_at=event_ts,
                                details={
                                    "event_name": event_name,
                                    "event_source": event_source,
                                    "username": ev.get("Username"),
                                },
                            )
                        )
            except Exception as exc:
                classified = classify_botocore_error(
                    exc, service="cloudtrail", region=region
                )
                self.registry.add_missing_evidence(
                    MissingEvidenceRecord(
                        source=EvidenceSource.AWS_AUDIT,
                        collector="audit_collector",
                        reason=classified.message,
                        operation="cloudtrail:LookupEvents",
                    )
                )
                for wl in workloads:
                    if wl.region == region:
                        coverage_map[wl.workload_id].partial_failures.append(
                            f"cloudtrail:LookupEvents: {classified.error_code}"
                        )

    def collect_network_evidence(
        self,
        workloads: list[WorkloadCandidate],
        coverage_map: dict[str, TelemetryCoverage],
        *,
        regions: list[str],
    ) -> None:
        """Discover VPC Flow Logs, Route 53 Resolver query logs, and Network Firewall logging."""
        if self.session_manager is None:
            return

        for region in regions:
            regional_workloads = [w for w in workloads if w.region == region]
            if not regional_workloads:
                continue

            # 1. VPC Flow Logs
            ec2 = self.session_manager.get_client("ec2", region)
            try:
                flow_resp = call_with_retry(
                    ec2.describe_flow_logs,
                    service="ec2",
                    region=region,
                )
                flow_logs = flow_resp.get("FlowLogs", []) or []
                for wl in regional_workloads:
                    coverage_map[wl.workload_id].network_metadata_inspected = True
                    vpc_id = wl.metadata.get("vpc_id")
                    matching = (
                        [fl for fl in flow_logs if fl.get("ResourceId") == vpc_id]
                        if vpc_id
                        else []
                    )
                    if matching:
                        self.registry.add_evidence(
                            EvidenceItem(
                                evidence_id=_make_evidence_id(
                                    wl.workload_id,
                                    EvidenceSource.NETWORK_METADATA,
                                    "vpc_flow_logs_configured",
                                    region,
                                ),
                                workload_id=wl.workload_id,
                                resource_id=wl.primary_resource_id,
                                source=EvidenceSource.NETWORK_METADATA,
                                signal_type="vpc_flow_logs_configured",
                                strength=EvidenceStrength.WEAK,
                                summary="VPC Flow Logs are configured; encrypted traffic metadata alone cannot confirm AI payloads.",
                                observed_at=utc_now_iso(),
                                details={"flow_log_count": len(matching)},
                            )
                        )
            except Exception as exc:
                classified = classify_botocore_error(exc, service="ec2", region=region)
                self.registry.add_missing_evidence(
                    MissingEvidenceRecord(
                        source=EvidenceSource.NETWORK_METADATA,
                        collector="network_collector",
                        reason=classified.message,
                        operation="ec2:DescribeFlowLogs",
                    )
                )

            # 2. Route 53 Resolver Query Logging
            r53r = self.session_manager.get_client("route53resolver", region)
            try:
                qlog_resp = call_with_retry(
                    r53r.list_resolver_query_log_configs,
                    service="route53resolver",
                    region=region,
                )
                configs = qlog_resp.get("ResolverQueryLogConfigs", []) or []
                for wl in regional_workloads:
                    coverage_map[wl.workload_id].network_metadata_inspected = True
                    if configs:
                        self.registry.add_evidence(
                            EvidenceItem(
                                evidence_id=_make_evidence_id(
                                    wl.workload_id,
                                    EvidenceSource.NETWORK_METADATA,
                                    "route53_resolver_query_logging",
                                    region,
                                ),
                                workload_id=wl.workload_id,
                                resource_id=wl.primary_resource_id,
                                source=EvidenceSource.NETWORK_METADATA,
                                signal_type="route53_resolver_query_logging",
                                strength=EvidenceStrength.WEAK,
                                summary=f"Found {len(configs)} Route 53 Resolver query log config(s) for DNS metadata inspection.",
                                observed_at=utc_now_iso(),
                                details={"config_names": [c.get("Name") for c in configs]},
                            )
                        )
            except Exception as exc:
                classified = classify_botocore_error(
                    exc, service="route53resolver", region=region
                )
                self.registry.add_missing_evidence(
                    MissingEvidenceRecord(
                        source=EvidenceSource.NETWORK_METADATA,
                        collector="network_collector",
                        reason=classified.message,
                        operation="route53resolver:ListResolverQueryLogConfigs",
                    )
                )

            # 3. AWS Network Firewall Logging
            nfw = self.session_manager.get_client("network-firewall", region)
            try:
                fw_resp = call_with_retry(
                    nfw.list_firewalls,
                    service="network-firewall",
                    region=region,
                )
                firewalls = fw_resp.get("Firewalls", []) or []
                for fw in firewalls:
                    fw_arn = fw.get("FirewallArn")
                    if not fw_arn:
                        continue
                    log_cfg = call_with_retry(
                        nfw.describe_logging_configuration,
                        FirewallArn=fw_arn,
                        service="network-firewall",
                        region=region,
                    )
                    dests = (log_cfg.get("LoggingConfiguration") or {}).get(
                        "LogDestinationConfigs", []
                    )
                    if dests:
                        for wl in regional_workloads:
                            self.registry.add_evidence(
                                EvidenceItem(
                                    evidence_id=_make_evidence_id(
                                        wl.workload_id,
                                        EvidenceSource.NETWORK_METADATA,
                                        "network_firewall_logging",
                                        fw_arn,
                                    ),
                                    workload_id=wl.workload_id,
                                    resource_id=wl.primary_resource_id,
                                    source=EvidenceSource.NETWORK_METADATA,
                                    signal_type="network_firewall_logging",
                                    strength=EvidenceStrength.WEAK,
                                    summary="AWS Network Firewall logging is enabled; DNS/SNI metadata alone is insufficient to confirm AI usage.",
                                    observed_at=utc_now_iso(),
                                    details={"firewall_name": fw.get("FirewallName")},
                                )
                            )
            except Exception as exc:
                classified = classify_botocore_error(
                    exc, service="network-firewall", region=region
                )
                self.registry.add_missing_evidence(
                    MissingEvidenceRecord(
                        source=EvidenceSource.NETWORK_METADATA,
                        collector="network_collector",
                        reason=classified.message,
                        operation="network-firewall:ListFirewalls",
                    )
                )
