"""Evidence-backed governance and security posture evaluation engine."""

from __future__ import annotations

import hashlib
from collections import Counter

from backend.discovery.normalizer import utc_now_iso
from backend.discovery.schemas.resource import NormalizedResource
from backend.governance.schemas import (
    GovernanceFinding,
    GovernanceSummaryResponse,
    RiskSeverity,
)
from backend.intelligence.schemas.classification import (
    ClassifiedWorkload,
    WorkloadClassification,
)
from backend.intelligence.schemas.workload import AgentBehaviourType


def _finding_id(rule_id: str, resource_id: str) -> str:
    digest = hashlib.sha256(f"{rule_id}|{resource_id}".encode("utf-8")).hexdigest()[:14]
    return f"gov-{digest}"


class GovernanceRiskEngine:
    """Evaluates discovered AWS resources and classified AI workloads for posture risks."""

    def evaluate(
        self,
        resources: list[NormalizedResource],
        workloads: list[ClassifiedWorkload] | None = None,
    ) -> GovernanceSummaryResponse:
        """Run deterministic governance checks and return a GovernanceSummaryResponse."""
        now = utc_now_iso()
        findings: list[GovernanceFinding] = []

        for res in resources:
            if res.service == "s3" and res.resource_type == "bucket":
                enc = res.metadata.get("encryption") or {}
                if enc.get("enabled") is False:
                    findings.append(
                        GovernanceFinding(
                            finding_id=_finding_id("S3_UNENCRYPTED", res.resource_id),
                            rule_id="S3_UNENCRYPTED",
                            severity=RiskSeverity.HIGH,
                            title="S3 bucket lacks server-side encryption configuration",
                            description=f"Bucket '{res.resource_name}' does not have default SSE configured.",
                            service="s3",
                            region=res.region,
                            resource_id=res.resource_id,
                            recommendation="Enable default SSE-S3 or SSE-KMS encryption on the bucket.",
                            detected_at=now,
                        )
                    )

            if res.service == "cloudwatch" and res.resource_type == "log_group":
                if res.metadata.get("retention_in_days") is None:
                    findings.append(
                        GovernanceFinding(
                            finding_id=_finding_id("CW_NO_RETENTION", res.resource_id),
                            rule_id="CW_NO_RETENTION",
                            severity=RiskSeverity.LOW,
                            title="CloudWatch log group has no retention policy (Never Expire)",
                            description=f"Log group '{res.resource_name}' retains logs indefinitely.",
                            service="cloudwatch",
                            region=res.region,
                            resource_id=res.resource_id,
                            recommendation="Set an explicit retention policy (e.g., 30-90 days) to control cost and data lifecycle.",
                            detected_at=now,
                        )
                    )

            if res.service == "cloudtrail" and res.resource_type == "trail":
                if res.metadata.get("is_logging") is False:
                    findings.append(
                        GovernanceFinding(
                            finding_id=_finding_id("CT_NOT_LOGGING", res.resource_id),
                            rule_id="CT_NOT_LOGGING",
                            severity=RiskSeverity.CRITICAL,
                            title="CloudTrail trail logging is disabled",
                            description=f"Trail '{res.resource_name}' is not actively recording events.",
                            service="cloudtrail",
                            region=res.region,
                            resource_id=res.resource_id,
                            recommendation="Enable logging on the CloudTrail trail to preserve audit evidence.",
                            detected_at=now,
                        )
                    )
                if res.metadata.get("log_file_validation_enabled") is False:
                    findings.append(
                        GovernanceFinding(
                            finding_id=_finding_id("CT_NO_LOG_VALIDATION", res.resource_id),
                            rule_id="CT_NO_LOG_VALIDATION",
                            severity=RiskSeverity.MEDIUM,
                            title="CloudTrail log file integrity validation is disabled",
                            description=f"Trail '{res.resource_name}' does not have log file validation enabled.",
                            service="cloudtrail",
                            region=res.region,
                            resource_id=res.resource_id,
                            recommendation="Enable CloudTrail log file validation to detect log tampering.",
                            detected_at=now,
                        )
                    )

        for wl in workloads or []:
            if wl.classification in {
                WorkloadClassification.CONFIRMED_AI_AGENT,
                WorkloadClassification.SUSPECTED_AI_AGENT,
            }:
                behaviours = {b.behaviour for b in wl.observed_behaviours}
                if AgentBehaviourType.EXTERNAL_SYSTEM_MODIFICATION in behaviours:
                    findings.append(
                        GovernanceFinding(
                            finding_id=_finding_id("AI_AGENT_EXTERNAL_MUTATION", wl.workload_id),
                            rule_id="AI_AGENT_EXTERNAL_MUTATION",
                            severity=RiskSeverity.HIGH,
                            title="AI Agent has external system modification capability",
                            description=(
                                f"Agent '{wl.workload_name}' exhibited tool/action-group calls "
                                "capable of modifying external systems."
                            ),
                            service=wl.primary_service,
                            region=wl.region,
                            resource_id=wl.associated_aws_resources[0]
                            if wl.associated_aws_resources
                            else wl.workload_id,
                            workload_id=wl.workload_id,
                            recommendation="Enforce least-privilege IAM permissions, human-in-the-loop approval for destructive actions, and audit logging.",
                            detected_at=now,
                        )
                    )

            if wl.classification == WorkloadClassification.UNKNOWN and wl.missing_evidence:
                findings.append(
                    GovernanceFinding(
                        finding_id=_finding_id("WORKLOAD_BLIND_SPOT", wl.workload_id),
                        rule_id="WORKLOAD_BLIND_SPOT",
                        severity=RiskSeverity.MEDIUM,
                        title="Workload cannot be classified due to missing telemetry",
                        description=(
                            f"Workload '{wl.workload_name}' has incomplete telemetry/audit coverage "
                            f"({len(wl.missing_evidence)} gap(s))."
                        ),
                        service=wl.primary_service,
                        region=wl.region,
                        resource_id=wl.associated_aws_resources[0]
                        if wl.associated_aws_resources
                        else wl.workload_id,
                        workload_id=wl.workload_id,
                        recommendation="Enable CloudWatch Logs / CloudTrail inspection permissions for full AI governance visibility.",
                        detected_at=now,
                    )
                )

            for ev in wl.supporting_evidence:
                if ev.signal_type == "iam_ai_policy":
                    policies = ev.details.get("policies") or []
                    if any("FullAccess" in str(p) for p in policies):
                        findings.append(
                            GovernanceFinding(
                                finding_id=_finding_id("AI_IAM_FULL_ACCESS", wl.workload_id),
                                rule_id="AI_IAM_FULL_ACCESS",
                                severity=RiskSeverity.HIGH,
                                title="Workload role has broad FullAccess AI policy attached",
                                description=f"Workload '{wl.workload_name}' execution role has broad policy: {', '.join(policies)}.",
                                service=wl.primary_service,
                                region=wl.region,
                                resource_id=ev.resource_id,
                                workload_id=wl.workload_id,
                                recommendation="Scope IAM policies to specific Bedrock models/SageMaker endpoints rather than FullAccess.",
                                detected_at=now,
                            )
                        )

        by_severity = dict(Counter(f.severity.value for f in findings))
        by_service = dict(Counter(f.service for f in findings))
        return GovernanceSummaryResponse(
            total_findings=len(findings),
            counts_by_severity=by_severity,
            counts_by_service=by_service,
            findings=findings,
        )
