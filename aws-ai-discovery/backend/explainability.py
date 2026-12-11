"""Deterministic, evidence-backed Explainability Engine for the AI Security Control Room."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class SecurityInterpretation(BaseModel):
    normal: str = ""
    risky: str = ""
    confirmed: str = ""
    unknown: str = ""
    inferred: str = ""


class RelationshipLink(BaseModel):
    label: str
    target_type: str
    target_id: str
    page: str | None = None


class ExplanationRecord(BaseModel):
    """Normalized 9-section explainability payload for any Control Room object."""

    object_type: str
    object_id: str
    title: str
    status: str = "observed"
    severity: str | None = None
    summary: str
    description: str
    why_it_matters: str
    source: str
    observed_at: str | None = None
    confidence: str | float | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    relationships: list[RelationshipLink] = Field(default_factory=list)
    security_interpretation: SecurityInterpretation = Field(default_factory=SecurityInterpretation)
    limitations: list[str] = Field(default_factory=list)
    recommended_investigation: list[str] = Field(default_factory=list)
    technical_details: dict[str, Any] = Field(default_factory=dict)


def build_kpi_explanation(kpi_id: str, value: Any, context: dict[str, Any]) -> ExplanationRecord:
    """Deterministic explanation for Overview KPIs."""
    now = datetime.now(timezone.utc).isoformat()
    defs = {
        "resources": (
            "Total Discovered AWS Resources",
            "Count of normalized AWS resources inventoried across Lambda, Bedrock, SageMaker, EC2, ECS, EKS, S3, CloudWatch, and CloudTrail.",
            "Establishes the complete cloud asset boundary before classifying AI workloads or evaluating posture.",
            "POST /api/v1/platform/run -> DiscoveryScanner.scan()",
            ["Verify any recently deployed services appear in AI Inventory.", "Check failed_services in scan summary for permission gaps."],
        ),
        "apps": (
            "Confirmed AI Applications",
            "Workloads with direct application-level or audit evidence of LLM/ML model invocation without autonomous tool orchestration.",
            "Separates fixed-workflow LLM apps from autonomous agents so controls match actual autonomy risk.",
            "IntelligencePipeline -> AIClassifier",
            ["Inspect supporting CloudWatch/CloudTrail evidence in AI Inventory.", "Verify model endpoints and input sanitization."],
        ),
        "agents": (
            "Confirmed AI Agents",
            "Workloads with observed multi-step orchestration, tool selection, tool invocation, or delegation.",
            "Autonomous agents can invoke tools and access AWS resources dynamically, requiring ActShield enforcement.",
            "IntelligencePipeline -> AgentDetector",
            ["Review execution timelines in Agent Activity.", "Verify ActShield rules cover all approved tools."],
        ),
        "suspected": (
            "Suspected AI Workloads",
            "Workloads with partial AI indicators (such as SDK/endpoint references or incomplete telemetry) lacking confirmed runtime proof.",
            "Prevents blind spots: missing telemetry must never be treated as proof that a workload is non-AI.",
            "IntelligencePipeline -> ConfidenceEngine",
            ["Enable CloudWatch/CloudTrail logging for suspected workloads to confirm or rule out AI usage."],
        ),
        "executions": (
            "Correlated Agent Executions",
            "Distinct agent runs reconstructed from execution_id, trace_id, and parent-child event relationships.",
            "Provides step-by-step auditability from model invocation to tool execution and AWS resource access.",
            "ExecutionCorrelator -> observability_store",
            ["Open Execution Explorer to inspect observed vs. missing-telemetry edges."],
        ),
        "findings": (
            "Governance & Posture Findings",
            "Configuration observations (e.g., CloudTrail log validation, CloudWatch log retention, workload blind spots).",
            "Identifies hygiene and visibility gaps that weaken forensic auditability.",
            "GovernanceRiskEngine.evaluate()",
            ["Review each finding in Governance & Drift to distinguish hygiene recommendations from active risks."],
        ),
        "blocked": (
            "ActShield Blocked Actions",
            "Model-proposed tool calls or requests denied by ActShield before reaching AWS resource execution.",
            "Demonstrates deterministic policy enforcement independent of LLM behavior.",
            "ActShieldEvaluator -> lab_routes / observability_store",
            ["Inspect blocked attempts in Security Events to verify whether a rule triggered before tool execution."],
        ),
        "anomalies": (
            "Network Anomalies",
            "Statistically explainable outbound deviations (unusual destination, volume, rejected connections, or evaluated ports).",
            "Surfaces unexpected egress or AI provider communication without claiming encrypted payload inspection.",
            "NetworkBehaviourAnalyzer -> NetworkRiskEngine",
            ["Inspect ENI and DNS context in Network Intelligence."],
        ),
    }
    title, desc, why, src, recs = defs.get(
        kpi_id,
        (kpi_id, "Platform metric.", "Tracks operational state.", "Control Room API", ["Inspect related view."]),
    )
    return ExplanationRecord(
        object_type="kpi",
        object_id=kpi_id,
        title=title,
        status=str(value),
        summary=f"Current value: {value}. Derived directly from {src}.",
        description=desc,
        why_it_matters=why,
        source=src,
        observed_at=now,
        confidence="deterministic",
        security_interpretation=SecurityInterpretation(
            confirmed=f"Value ({value}) is computed from current backend state without fabricated trends.",
            unknown="Unavailable metrics indicate the corresponding scan or collector has not been executed.",
        ),
        recommended_investigation=recs,
        technical_details={"kpi_id": kpi_id, "value": value, **context},
    )


def explain_object(app_state: Any, object_type: str, object_id: str) -> ExplanationRecord | None:
    """Resolve and explain any backend-stored object by type and ID."""
    if object_type == "workload":
        w = next((x for x in app_state.evidence_registry.list_workloads() if x.workload_id == object_id), None)
        if not w:
            return None
        return ExplanationRecord(
            object_type="workload",
            object_id=w.workload_id,
            title=w.workload_name,
            status=w.classification.value if hasattr(w.classification, "value") else str(w.classification),
            summary=w.classification_rationale,
            description=f"AWS {w.primary_service} workload in {w.region} classified as {w.classification.value if hasattr(w.classification, 'value') else w.classification}.",
            why_it_matters="Accurate workload classification ensures autonomous agents and LLM apps receive appropriate runtime guardrails and telemetry.",
            source="IntelligencePipeline / EvidenceRegistry",
            confidence=w.confidence_score,
            evidence_refs=[e.summary for e in w.supporting_evidence],
            relationships=[RelationshipLink(label="View Agent Activity", target_type="agent", target_id=w.workload_name, page="activity")],
            security_interpretation=SecurityInterpretation(
                confirmed=f"Observed {len(w.supporting_evidence)} supporting evidence item(s).",
                unknown=", ".join(w.missing_evidence) if w.missing_evidence else "No missing evidence gaps reported.",
                inferred="Environment variable names alone never confirm AI usage.",
            ),
            limitations=list(w.missing_evidence),
            recommended_investigation=[
                "Inspect supporting evidence items and enable missing CloudWatch/CloudTrail telemetry if confidence < 0.7.",
            ],
            technical_details=w.model_dump(mode="json"),
        )

    if object_type == "governance_finding":
        gov = getattr(app_state, "latest_governance_summary", None)
        if not gov:
            return None
        f = next((x for x in gov.findings if x.finding_id == object_id), None)
        if not f:
            return None
        return ExplanationRecord(
            object_type="governance_finding",
            object_id=f.finding_id,
            title=f.title,
            status="configuration_observation",
            severity=f.severity.value if hasattr(f.severity, "value") else str(f.severity),
            summary=f.title,
            description=f.description if hasattr(f, "description") else f.title,
            why_it_matters="Configuration posture gaps reduce auditability or increase blast radius if a workload is compromised.",
            source=f"GovernanceRiskEngine ({f.rule_id})",
            confidence="deterministic",
            evidence_refs=[f"rule:{f.rule_id}", f"resource:{getattr(f, 'resource_id', f.service)}"],
            security_interpretation=SecurityInterpretation(
                confirmed=f"Observed configuration state for {f.service}.",
                risky="This is a configuration observation/recommendation, not proof of an active security incident.",
            ),
            recommended_investigation=[f.recommendation, "Evaluate impact before applying changes; remediation is advisory only."],
            technical_details=f.model_dump(mode="json"),
        )

    return None
