"""Security pattern analyzer for observable agent execution telemetry."""

from __future__ import annotations

import hashlib

from backend.discovery.normalizer import utc_now_iso
from backend.observability.schemas import (
    AgentPolicyProfile,
    CorrelatedExecution,
    ExecutionEventType,
    ExecutionSecurityFinding,
)

_PRIV_ESC_ACTIONS = frozenset(
    {
        "iam:PassRole",
        "iam:AttachRolePolicy",
        "iam:PutRolePolicy",
        "iam:CreatePolicyVersion",
        "sts:AssumeRole",
    }
)


def _sec_id(execution_id: str, pattern: str, seed: str) -> str:
    digest = hashlib.sha256(f"{execution_id}|{pattern}|{seed}".encode("utf-8")).hexdigest()[:14]
    return f"sec-{digest}"


class ExecutionSecurityAnalyzer:
    """Detects observable security patterns with separated evidence, confidence, and rationale."""

    def analyze(
        self,
        execution: CorrelatedExecution,
        policy: AgentPolicyProfile | None = None,
    ) -> list[ExecutionSecurityFinding]:
        """Analyze a correlated execution for observable security patterns."""
        now = utc_now_iso()
        findings: list[ExecutionSecurityFinding] = []
        policy = policy or AgentPolicyProfile(agent_id=execution.agent_id)

        auth_failures = [
            ev
            for ev in execution.events
            if (ev.policy_decision and ev.policy_decision.lower() == "deny")
            or ev.outcome.lower() in {"denied", "access_denied", "unauthorized"}
        ]
        if len(auth_failures) >= 2:
            findings.append(
                ExecutionSecurityFinding(
                    finding_id=_sec_id(execution.execution_id, "repeated_failed_authorization", str(len(auth_failures))),
                    execution_id=execution.execution_id,
                    agent_id=execution.agent_id,
                    workload_id=execution.workload_id,
                    pattern="repeated_failed_authorization",
                    severity="high",
                    confidence=0.88,
                    impact="Repeated authorization denials may indicate misconfigured permissions or probing.",
                    rationale=[
                        f"Observed {len(auth_failures)} denied/unauthorized events within execution '{execution.execution_id}'."
                    ],
                    evidence_ids=[e.event_id for e in auth_failures],
                    detected_at=now,
                )
            )

        approved_tools: set[str] = set()
        for ev in execution.events:
            if ev.event_type == ExecutionEventType.HUMAN_APPROVAL_GRANTED and ev.tool_name:
                approved_tools.add(ev.tool_name)

            if (
                ev.event_type == ExecutionEventType.TOOL_INVOKED
                and ev.tool_name
                and policy.allowed_tools
                and ev.tool_name not in policy.allowed_tools
            ):
                findings.append(
                    ExecutionSecurityFinding(
                        finding_id=_sec_id(execution.execution_id, "unexpected_tool_invocation", ev.event_id),
                        execution_id=execution.execution_id,
                        agent_id=execution.agent_id,
                        workload_id=execution.workload_id,
                        pattern="unexpected_tool_invocation",
                        severity="medium",
                        confidence=0.82,
                        impact=f"Tool '{ev.tool_name}' is outside the agent's allowlisted tool set.",
                        rationale=[
                            f"Observed tool_invoked for '{ev.tool_name}', not in allowed_tools={sorted(policy.allowed_tools)}."
                        ],
                        evidence_ids=[ev.event_id],
                        detected_at=now,
                    )
                )

            if (
                ev.event_type == ExecutionEventType.TOOL_INVOKED
                and ev.tool_name
                and ev.tool_name in policy.approval_required_tools
                and ev.tool_name not in approved_tools
            ):
                findings.append(
                    ExecutionSecurityFinding(
                        finding_id=_sec_id(execution.execution_id, "unapproved_tool_execution", ev.event_id),
                        execution_id=execution.execution_id,
                        agent_id=execution.agent_id,
                        workload_id=execution.workload_id,
                        pattern="unapproved_tool_execution",
                        severity="high",
                        confidence=0.90,
                        impact=f"Sensitive tool '{ev.tool_name}' executed without observed human approval.",
                        rationale=[
                            f"Tool '{ev.tool_name}' requires approval, but no human_approval_granted preceded invocation."
                        ],
                        evidence_ids=[ev.event_id],
                        detected_at=now,
                    )
                )

            if ev.target_resource:
                if policy.allowed_resources and ev.target_resource not in policy.allowed_resources:
                    findings.append(
                        ExecutionSecurityFinding(
                            finding_id=_sec_id(execution.execution_id, "out_of_scope_resource_access", ev.event_id),
                            execution_id=execution.execution_id,
                            agent_id=execution.agent_id,
                            workload_id=execution.workload_id,
                            pattern="out_of_scope_resource_access",
                            severity="high",
                            confidence=0.85,
                            impact=f"Accessed resource '{ev.target_resource}' outside configured scope.",
                            rationale=[
                                f"Target resource '{ev.target_resource}' is not in allowed_resources."
                            ],
                            evidence_ids=[ev.event_id],
                            detected_at=now,
                        )
                    )

                if any(
                    ev.target_resource.startswith(prefix)
                    for prefix in policy.sensitive_resource_prefixes
                ):
                    findings.append(
                        ExecutionSecurityFinding(
                            finding_id=_sec_id(execution.execution_id, "sensitive_resource_access", ev.event_id),
                            execution_id=execution.execution_id,
                            agent_id=execution.agent_id,
                            workload_id=execution.workload_id,
                            pattern="sensitive_resource_access",
                            severity="medium",
                            confidence=0.80,
                            impact=f"Agent interacted with sensitive resource '{ev.target_resource}'.",
                            rationale=[
                                f"Target resource '{ev.target_resource}' matches sensitive AWS ARN prefix."
                            ],
                            evidence_ids=[ev.event_id],
                            detected_at=now,
                        )
                    )

            if ev.event_type == ExecutionEventType.EXTERNAL_API_CALLED:
                findings.append(
                    ExecutionSecurityFinding(
                        finding_id=_sec_id(execution.execution_id, "external_communication", ev.event_id),
                        execution_id=execution.execution_id,
                        agent_id=execution.agent_id,
                        workload_id=execution.workload_id,
                        pattern="external_communication",
                        severity="low",
                        confidence=0.85,
                        impact="Agent initiated outbound communication to an external API endpoint.",
                        rationale=[
                            f"Observed external_api_called targeting '{ev.target_resource or ev.action or 'external'}'."
                        ],
                        evidence_ids=[ev.event_id],
                        detected_at=now,
                    )
                )

            if ev.action and ev.action in _PRIV_ESC_ACTIONS:
                findings.append(
                    ExecutionSecurityFinding(
                        finding_id=_sec_id(execution.execution_id, "privilege_escalation_indicator", ev.event_id),
                        execution_id=execution.execution_id,
                        agent_id=execution.agent_id,
                        workload_id=execution.workload_id,
                        pattern="privilege_escalation_indicator",
                        severity="high",
                        confidence=0.78,
                        impact=f"IAM/STS action '{ev.action}' can alter or expand execution privileges.",
                        rationale=[
                            f"Observed IAM/STS action '{ev.action}' in execution '{execution.execution_id}'."
                        ],
                        evidence_ids=[ev.event_id],
                        detected_at=now,
                    )
                )

            if ev.event_type == ExecutionEventType.AGENT_DELEGATED:
                delegate_id = str(ev.tool_output_metadata.get("delegate_agent_id", ""))
                if (
                    delegate_id
                    and policy.allowed_delegate_agents
                    and delegate_id not in policy.allowed_delegate_agents
                ):
                    findings.append(
                        ExecutionSecurityFinding(
                            finding_id=_sec_id(execution.execution_id, "out_of_boundary_delegation", ev.event_id),
                            execution_id=execution.execution_id,
                            agent_id=execution.agent_id,
                            workload_id=execution.workload_id,
                            pattern="out_of_boundary_delegation",
                            severity="high",
                            confidence=0.86,
                            impact=f"Delegated task to agent '{delegate_id}' outside configured delegation boundary.",
                            rationale=[
                                f"Delegate '{delegate_id}' not in allowed_delegate_agents={sorted(policy.allowed_delegate_agents)}."
                            ],
                            evidence_ids=[ev.event_id],
                            detected_at=now,
                        )
                    )

        return findings
