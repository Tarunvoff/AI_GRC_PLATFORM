"""Thread-safe registry separating raw evidence from workload classifications."""

from __future__ import annotations

import threading
from collections import Counter

from backend.intelligence.schemas.classification import ClassifiedWorkload
from backend.intelligence.schemas.evidence import (
    EvidenceItem,
    EvidenceSummaryResponse,
    MissingEvidenceRecord,
)


class EvidenceRegistry:
    """Stores collected evidence items, missing-telemetry records, and classifications."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._evidence_by_id: dict[str, EvidenceItem] = {}
        self._evidence_by_workload: dict[str, list[str]] = {}
        self._missing_evidence: list[MissingEvidenceRecord] = []
        self._workloads: dict[str, ClassifiedWorkload] = {}

    def clear(self) -> None:
        """Reset all stored evidence and classifications."""
        with self._lock:
            self._evidence_by_id.clear()
            self._evidence_by_workload.clear()
            self._missing_evidence.clear()
            self._workloads.clear()

    def add_evidence(self, item: EvidenceItem) -> None:
        """Register an evidence item idempotently by evidence_id."""
        with self._lock:
            is_new = item.evidence_id not in self._evidence_by_id
            self._evidence_by_id[item.evidence_id] = item
            if is_new:
                self._evidence_by_workload.setdefault(item.workload_id, []).append(
                    item.evidence_id
                )

    def add_missing_evidence(self, record: MissingEvidenceRecord) -> None:
        """Record a telemetry or permission gap."""
        with self._lock:
            self._missing_evidence.append(record)

    def get_evidence_for_workload(self, workload_id: str) -> list[EvidenceItem]:
        """Return all evidence items linked to a workload."""
        with self._lock:
            ids = self._evidence_by_workload.get(workload_id, [])
            return [self._evidence_by_id[eid] for eid in ids if eid in self._evidence_by_id]

    def save_workload(self, workload: ClassifiedWorkload) -> None:
        """Store or update a classified workload."""
        with self._lock:
            self._workloads[workload.workload_id] = workload

    def get_workload(self, workload_id: str) -> ClassifiedWorkload | None:
        """Return a classified workload by ID."""
        with self._lock:
            return self._workloads.get(workload_id)

    def list_workloads(
        self,
        *,
        classification: str | None = None,
        service: str | None = None,
        region: str | None = None,
    ) -> list[ClassifiedWorkload]:
        """List classified workloads with optional filters."""
        with self._lock:
            items = list(self._workloads.values())
        if classification:
            items = [w for w in items if w.classification.value == classification]
        if service:
            svc = service.strip().lower()
            items = [w for w in items if w.primary_service.lower() == svc]
        if region:
            reg = region.strip().lower()
            items = [w for w in items if w.region.lower() == reg]
        return sorted(items, key=lambda w: (-w.confidence_score, w.workload_id))

    def list_agents(self) -> list[ClassifiedWorkload]:
        """Return all workloads classified as confirmed or suspected AI agents."""
        with self._lock:
            return sorted(
                [
                    w
                    for w in self._workloads.values()
                    if w.classification.value in {"confirmed_ai_agent", "suspected_ai_agent"}
                ],
                key=lambda w: (-w.confidence_score, w.workload_id),
            )

    def get_evidence_summary(self) -> EvidenceSummaryResponse:
        """Return an aggregated summary of collected evidence and coverage gaps."""
        with self._lock:
            all_evidence = list(self._evidence_by_id.values())
            missing = list(self._missing_evidence)
            workloads_count = len(self._workloads)

        by_source = dict(Counter(e.source.value for e in all_evidence))
        by_strength = dict(Counter(e.strength.value for e in all_evidence))

        return EvidenceSummaryResponse(
            total_evidence_items=len(all_evidence),
            counts_by_source=by_source,
            counts_by_strength=by_strength,
            missing_evidence_count=len(missing),
            missing_evidence=missing,
            workloads_evaluated=workloads_count,
        )
