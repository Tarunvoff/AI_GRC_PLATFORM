"""Calibrated confidence scoring for AI workload classification."""

from __future__ import annotations

from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceSource,
    EvidenceStrength,
)

_STRENGTH_WEIGHTS: dict[EvidenceStrength, float] = {
    EvidenceStrength.STRONG: 0.68,
    EvidenceStrength.MODERATE: 0.35,
    EvidenceStrength.WEAK: 0.15,
}


class ConfidenceEngine:
    """Computes bounded, explainable confidence scores from collected evidence."""

    def score(self, evidence_items: list[EvidenceItem]) -> tuple[float, list[str]]:
        """Return (confidence_score, rationale_notes) for a workload's evidence."""
        if not evidence_items:
            return 0.0, ["No AI-related evidence observed."]

        strong_count = sum(
            1 for e in evidence_items if e.strength == EvidenceStrength.STRONG
        )
        moderate_count = sum(
            1 for e in evidence_items if e.strength == EvidenceStrength.MODERATE
        )
        weak_count = sum(
            1 for e in evidence_items if e.strength == EvidenceStrength.WEAK
        )

        unique_sources = {e.source for e in evidence_items}
        rationale: list[str] = []

        if strong_count > 0:
            base = _STRENGTH_WEIGHTS[EvidenceStrength.STRONG]
            corroboration_bonus = min(0.20, 0.07 * max(0, len(unique_sources) - 1))
            extra_strong_bonus = min(0.12, 0.04 * max(0, strong_count - 1))
            moderate_bonus = min(0.05, 0.03 * moderate_count)
            raw = min(0.98, base + corroboration_bonus + extra_strong_bonus + moderate_bonus)
            rationale.append(
                f"{strong_count} strong signal(s) across {len(unique_sources)} source(s)."
            )
            return round(raw, 2), rationale

        if moderate_count > 0:
            raw = min(
                0.65,
                _STRENGTH_WEIGHTS[EvidenceStrength.MODERATE]
                + 0.10 * max(0, moderate_count - 1)
                + 0.05 * min(2, weak_count),
            )
            rationale.append(
                f"{moderate_count} moderate signal(s) without confirmed runtime invocation."
            )
            return round(raw, 2), rationale

        # Weak evidence (e.g. env var names or network metadata alone) is strictly capped.
        raw = min(0.35, _STRENGTH_WEIGHTS[EvidenceStrength.WEAK] + 0.05 * max(0, weak_count - 1))
        if all(e.source == EvidenceSource.NETWORK_METADATA for e in evidence_items):
            rationale.append(
                "Only network metadata observed; encrypted traffic cannot confirm AI payloads."
            )
        else:
            rationale.append(
                "Only weak configuration/naming hints observed; insufficient for high confidence."
            )
        return round(raw, 2), rationale
