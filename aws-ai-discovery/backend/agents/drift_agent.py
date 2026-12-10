"""Drift & Shadow-AI Monitoring Agent comparing discovery and workload snapshots."""

from __future__ import annotations

import hashlib
from collections import Counter

from backend.agents.schemas import DriftEvent, DriftReport, DriftType
from backend.discovery.normalizer import utc_now_iso
from backend.discovery.schemas.resource import DiscoveryReport
from backend.intelligence.schemas.classification import (
    ClassifiedWorkload,
    WorkloadClassification,
)


def _drift_id(drift_type: DriftType, resource_id: str) -> str:
    digest = hashlib.sha256(f"{drift_type.value}|{resource_id}".encode("utf-8")).hexdigest()[:12]
    return f"drift-{digest}"


class DriftMonitoringAgent:
    """Detects resource additions/removals, shadow AI, and new AI agents across scans."""

    def compare(
        self,
        *,
        baseline_report: DiscoveryReport,
        current_report: DiscoveryReport,
        baseline_workloads: list[ClassifiedWorkload] | None = None,
        current_workloads: list[ClassifiedWorkload] | None = None,
    ) -> DriftReport:
        """Compare baseline and current snapshots and emit structured DriftEvents."""
        now = utc_now_iso()
        events: list[DriftEvent] = []

        base_res = {
            (r.service, r.region, r.resource_id): r for r in baseline_report.resources
        }
        curr_res = {
            (r.service, r.region, r.resource_id): r for r in current_report.resources
        }

        for key, res in curr_res.items():
            if key not in base_res:
                events.append(
                    DriftEvent(
                        drift_id=_drift_id(DriftType.RESOURCE_ADDED, res.resource_id),
                        drift_type=DriftType.RESOURCE_ADDED,
                        severity="low",
                        service=res.service,
                        region=res.region,
                        resource_id=res.resource_id,
                        resource_name=res.resource_name,
                        summary=f"New {res.service} {res.resource_type} '{res.resource_name}' discovered.",
                        current_value=res.status,
                        detected_at=now,
                    )
                )

        for key, res in base_res.items():
            if key not in curr_res:
                events.append(
                    DriftEvent(
                        drift_id=_drift_id(DriftType.RESOURCE_REMOVED, res.resource_id),
                        drift_type=DriftType.RESOURCE_REMOVED,
                        severity="info",
                        service=res.service,
                        region=res.region,
                        resource_id=res.resource_id,
                        resource_name=res.resource_name,
                        summary=f"Previously observed {res.service} {res.resource_type} '{res.resource_name}' is no longer present.",
                        previous_value=res.status,
                        detected_at=now,
                    )
                )

        base_wl = {w.workload_id: w for w in (baseline_workloads or [])}
        curr_wl = {w.workload_id: w for w in (current_workloads or [])}

        ai_app_classes = {
            WorkloadClassification.CONFIRMED_AI_APPLICATION,
            WorkloadClassification.SUSPECTED_AI_APPLICATION,
        }
        ai_agent_classes = {
            WorkloadClassification.CONFIRMED_AI_AGENT,
            WorkloadClassification.SUSPECTED_AI_AGENT,
        }

        for wl_id, wl in curr_wl.items():
            prev = base_wl.get(wl_id)
            prev_cls = prev.classification if prev else None

            if wl.classification in ai_agent_classes and (
                prev_cls is None or prev_cls not in ai_agent_classes
            ):
                events.append(
                    DriftEvent(
                        drift_id=_drift_id(DriftType.NEW_AI_AGENT, wl_id),
                        drift_type=DriftType.NEW_AI_AGENT,
                        severity="high",
                        service=wl.primary_service,
                        region=wl.region,
                        resource_id=wl_id,
                        resource_name=wl.workload_name,
                        summary=f"Workload '{wl.workload_name}' newly classified as {wl.classification.value}.",
                        previous_value=prev_cls.value if prev_cls else None,
                        current_value=wl.classification.value,
                        detected_at=now,
                    )
                )
            elif wl.classification in ai_app_classes and (
                prev_cls is None or prev_cls not in (ai_app_classes | ai_agent_classes)
            ):
                events.append(
                    DriftEvent(
                        drift_id=_drift_id(DriftType.SHADOW_AI_DETECTED, wl_id),
                        drift_type=DriftType.SHADOW_AI_DETECTED,
                        severity="medium",
                        service=wl.primary_service,
                        region=wl.region,
                        resource_id=wl_id,
                        resource_name=wl.workload_name,
                        summary=f"Workload '{wl.workload_name}' newly detected as {wl.classification.value}.",
                        previous_value=prev_cls.value if prev_cls else None,
                        current_value=wl.classification.value,
                        detected_at=now,
                    )
                )
            elif prev_cls is not None and prev_cls != wl.classification:
                events.append(
                    DriftEvent(
                        drift_id=_drift_id(DriftType.CLASSIFICATION_CHANGED, wl_id),
                        drift_type=DriftType.CLASSIFICATION_CHANGED,
                        severity="info",
                        service=wl.primary_service,
                        region=wl.region,
                        resource_id=wl_id,
                        resource_name=wl.workload_name,
                        summary=f"Workload '{wl.workload_name}' classification changed from {prev_cls.value} to {wl.classification.value}.",
                        previous_value=prev_cls.value,
                        current_value=wl.classification.value,
                        detected_at=now,
                    )
                )

        counts = dict(Counter(e.drift_type.value for e in events))
        return DriftReport(
            baseline_scan_id=baseline_report.scan_id,
            current_scan_id=current_report.scan_id,
            total_drift_events=len(events),
            counts_by_type=counts,
            events=events,
        )
