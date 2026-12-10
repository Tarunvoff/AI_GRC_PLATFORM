"""Read-only Remediation Advisory Agent generating least-privilege and CLI patches."""

from __future__ import annotations

from backend.agents.schemas import RemediationPlan
from backend.governance.schemas import GovernanceFinding


class RemediationAdvisoryAgent:
    """Generates human-reviewable remediation plans without modifying AWS state."""

    def generate_plans(
        self, findings: list[GovernanceFinding]
    ) -> list[RemediationPlan]:
        """Convert GovernanceFindings into actionable, read-only RemediationPlans."""
        return [self._plan_for_finding(f) for f in findings]

    def _plan_for_finding(self, finding: GovernanceFinding) -> RemediationPlan:
        rule = finding.rule_id
        rid = finding.resource_id

        if rule == "S3_UNENCRYPTED":
            return RemediationPlan(
                finding_id=finding.finding_id,
                rule_id=rule,
                severity=finding.severity.value,
                resource_id=rid,
                summary=f"Enable default AES256 encryption on S3 bucket '{rid}'.",
                aws_cli_command=(
                    f"aws s3api put-bucket-encryption --bucket {rid} "
                    "--server-side-encryption-configuration "
                    '\'{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}\''
                ),
                guidance=finding.recommendation,
            )

        if rule == "CW_NO_RETENTION":
            lg_name = rid.split(":log-group:")[-1].rstrip(":*")
            return RemediationPlan(
                finding_id=finding.finding_id,
                rule_id=rule,
                severity=finding.severity.value,
                resource_id=rid,
                summary=f"Set a 30-day retention policy on CloudWatch log group '{lg_name}'.",
                aws_cli_command=(
                    f"aws logs put-retention-policy --log-group-name \"{lg_name}\" "
                    f"--retention-in-days 30 --region {finding.region}"
                ),
                guidance=finding.recommendation,
            )

        if rule == "CT_NO_LOG_VALIDATION":
            trail_name = rid.rsplit("/", 1)[-1]
            return RemediationPlan(
                finding_id=finding.finding_id,
                rule_id=rule,
                severity=finding.severity.value,
                resource_id=rid,
                summary=f"Enable log file integrity validation on CloudTrail '{trail_name}'.",
                aws_cli_command=(
                    f"aws cloudtrail update-trail --name {trail_name} "
                    f"--enable-log-file-validation --region {finding.region}"
                ),
                guidance=finding.recommendation,
            )

        if rule == "CT_NOT_LOGGING":
            trail_name = rid.rsplit("/", 1)[-1]
            return RemediationPlan(
                finding_id=finding.finding_id,
                rule_id=rule,
                severity=finding.severity.value,
                resource_id=rid,
                summary=f"Start logging on CloudTrail '{trail_name}'.",
                aws_cli_command=(
                    f"aws cloudtrail start-logging --name {trail_name} --region {finding.region}"
                ),
                guidance=finding.recommendation,
            )

        if rule == "AI_IAM_FULL_ACCESS":
            return RemediationPlan(
                finding_id=finding.finding_id,
                rule_id=rule,
                severity=finding.severity.value,
                resource_id=rid,
                summary="Replace FullAccess AI policy with least-privilege model-invocation policy.",
                iam_policy_snippet={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "bedrock:InvokeModel",
                                "bedrock:InvokeModelWithResponseStream",
                                "bedrock:Converse",
                            ],
                            "Resource": f"arn:aws:bedrock:{finding.region}::foundation-model/*",
                        }
                    ],
                },
                guidance=finding.recommendation,
            )

        if rule == "WORKLOAD_BLIND_SPOT":
            return RemediationPlan(
                finding_id=finding.finding_id,
                rule_id=rule,
                severity=finding.severity.value,
                resource_id=rid,
                summary="Grant read-only CloudWatch Logs & CloudTrail LookupEvents to discovery role.",
                iam_policy_snippet={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "logs:FilterLogEvents",
                                "cloudtrail:LookupEvents",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
                guidance=finding.recommendation,
            )

        return RemediationPlan(
            finding_id=finding.finding_id,
            rule_id=rule,
            severity=finding.severity.value,
            resource_id=rid,
            summary=finding.title,
            guidance=finding.recommendation,
        )
