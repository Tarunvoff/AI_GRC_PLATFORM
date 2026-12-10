"""Evidence-driven AI workload and agent classifier."""

from __future__ import annotations

from backend.intelligence.agent_detector import AgentDetector
from backend.intelligence.confidence_engine import ConfidenceEngine
from backend.intelligence.evidence_registry import EvidenceRegistry
from backend.intelligence.schemas.classification import (
    ClassifiedWorkload,
    WorkloadClassification,
)
from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceStrength,
    MissingEvidenceRecord,
    TelemetryCoverage,
)
from backend.intelligence.schemas.workload import ObservedBehaviour, WorkloadCandidate


class AIClassifier:
    """Classifies workloads strictly from collected evidence and telemetry coverage."""

    def __init__(
        self,
        registry: EvidenceRegistry,
        *,
        agent_detector: AgentDetector | None = None,
        confidence_engine: ConfidenceEngine | None = None,
    ) -> None:
        self.registry = registry
        self.agent_detector = agent_detector or AgentDetector()
        self.confidence_engine = confidence_engine or ConfidenceEngine()

    def classify_workload(
        self,
        workload: WorkloadCandidate,
        coverage: TelemetryCoverage,
        missing_records: list[MissingEvidenceRecord] | None = None,
    ) -> ClassifiedWorkload:
        """Evaluate evidence for a WorkloadCandidate and persist its classification."""
        evidence = self.registry.get_evidence_for_workload(workload.workload_id)
        behaviours = self.agent_detector.detect_behaviours(evidence)
        confidence, score_rationale = self.confidence_engine.score(evidence)

        classification, class_rationale = self._decide_classification(
            evidence=evidence,
            behaviours=behaviours,
            confidence=confidence,
            coverage=coverage,
        )

        timestamps = [e.observed_at for e in evidence if e.observed_at]
        first_seen = min(timestamps) if timestamps else None
        last_seen = max(timestamps) if timestamps else None

        sources = sorted({e.source for e in evidence}, key=lambda s: s.value)
        wl_missing = [
            m
            for m in (missing_records or [])
            if m.resource_id in {None, workload.workload_id, workload.primary_resource_id}
        ]

        classified = ClassifiedWorkload(
            workload_id=workload.workload_id,
            workload_name=workload.workload_name,
            primary_service=workload.primary_service,
            region=workload.region,
            account_id=workload.account_id,
            associated_aws_resources=workload.associated_resource_ids,
            classification=classification,
            confidence_score=confidence,
            supporting_evidence=evidence,
            evidence_sources=sources,
            observed_behaviours=behaviours,
            first_seen=first_seen,
            last_seen=last_seen,
            telemetry_coverage=coverage,
            missing_evidence=wl_missing,
            classification_rationale=class_rationale + score_rationale,
        )
        self.registry.save_workload(classified)
        return classified

    def _decide_classification(
        self,
        *,
        evidence: list[EvidenceItem],
        behaviours: list[ObservedBehaviour],
        confidence: float,
        coverage: TelemetryCoverage,
    ) -> tuple[WorkloadClassification, list[str]]:
        if not evidence:
            # Never treat missing evidence as evidence of safety (non_ai).
            full_telemetry = (
                coverage.resource_config_inspected
                and coverage.application_telemetry_inspected
                and coverage.aws_audit_inspected
            )
            if full_telemetry and not coverage.partial_failures:
                return (
                    WorkloadClassification.NON_AI,
                    [
                        "No AI indicators found across inspected config, application telemetry, and audit logs."
                    ],
                )
            return (
                WorkloadClassification.UNKNOWN,
                [
                    "No AI evidence observed, and telemetry/audit coverage is incomplete; cannot classify as non_ai."
                ],
            )

        has_strong = any(e.strength == EvidenceStrength.STRONG for e in evidence)
        has_agentic = self.agent_detector.has_agentic_evidence(behaviours)

        if has_agentic:
            if has_strong and confidence >= 0.70:
                return (
                    WorkloadClassification.CONFIRMED_AI_AGENT,
                    [
                        "Confirmed AI agent based on strong evidence and observable agentic behaviour (tool/state/orchestration)."
                    ],
                )
            return (
                WorkloadClassification.SUSPECTED_AI_AGENT,
                [
                    "Suspected AI agent based on agentic indicators without full strong confirmation."
                ],
            )

        if has_strong and confidence >= 0.70:
            return (
                WorkloadClassification.CONFIRMED_AI_APPLICATION,
                [
                    "Confirmed AI application based on strong model/endpoint evidence; no agentic tool/state behaviour observed."
                ],
            )

        return (
            WorkloadClassification.SUSPECTED_AI_APPLICATION,
            [
                "Suspected AI application based on weak or moderate indicators; runtime AI invocation not yet confirmed."
            ],
        )
