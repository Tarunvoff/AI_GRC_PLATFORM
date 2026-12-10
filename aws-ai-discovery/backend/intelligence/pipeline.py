"""End-to-end runner for Phase 2 AI Workload Discovery and Classification."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.schemas.resource import DiscoveryReport
from backend.intelligence.ai_classifier import AIClassifier
from backend.intelligence.evidence_collector import EvidenceCollector
from backend.intelligence.evidence_registry import EvidenceRegistry
from backend.intelligence.schemas.classification import ClassifiedWorkload
from backend.intelligence.workload_detector import WorkloadDetector


class IntelligencePipeline:
    """Runs workload correlation, evidence collection, and AI classification."""

    def __init__(
        self,
        *,
        session_manager: AWSSessionManager | None = None,
        registry: EvidenceRegistry | None = None,
    ) -> None:
        self.session_manager = session_manager
        self.registry = registry or EvidenceRegistry()
        self.workload_detector = WorkloadDetector()
        self.evidence_collector = EvidenceCollector(
            session_manager=session_manager,
            registry=self.registry,
        )
        self.classifier = AIClassifier(self.registry)

    def run_on_report(
        self,
        report: DiscoveryReport,
        *,
        lookback_hours: int = 24,
        save_path: Path | str | None = "reports/latest_workloads.json",
    ) -> list[ClassifiedWorkload]:
        """Analyze all candidate workloads from a Phase 1 DiscoveryReport."""
        self.registry.clear()
        workloads, resources_by_id = self.workload_detector.detect_workloads(
            report.resources
        )
        coverage_map = self.evidence_collector.collect_all(
            workloads,
            resources_by_id,
            regions=report.regions,
            lookback_hours=lookback_hours,
        )
        missing_all = self.registry.get_evidence_summary().missing_evidence

        classified: list[ClassifiedWorkload] = []
        for wl in workloads:
            cov = coverage_map[wl.workload_id]
            classified.append(
                self.classifier.classify_workload(wl, cov, missing_all)
            )

        if save_path is not None:
            out = Path(save_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            payload: dict[str, Any] = {
                "scan_id": report.scan_id,
                "account_id": report.account_id,
                "regions": report.regions,
                "workloads_evaluated": len(classified),
                "evidence_summary": self.registry.get_evidence_summary().model_dump(
                    mode="json"
                ),
                "workloads": [w.model_dump(mode="json") for w in classified],
            }
            out.write_text(json.dumps(payload, indent=2), encoding="utf-8")

        return classified


def main(argv: list[str] | None = None) -> int:
    """Run Phase 2 AI workload classification against a saved Phase 1 JSON report."""
    parser = argparse.ArgumentParser(
        description="Run Phase 2 AI Workload Discovery & Classification on a discovery report."
    )
    parser.add_argument(
        "--report",
        default="reports/latest_report.json",
        help="Path to Phase 1 DiscoveryReport JSON (default: reports/latest_report.json).",
    )
    parser.add_argument(
        "--profile",
        default="ai-discovery-dev",
        help="AWS CLI profile for live telemetry/audit/network evidence collection.",
    )
    parser.add_argument(
        "--lookback-hours",
        type=int,
        default=24,
        help="Hours of CloudWatch/CloudTrail history to inspect (default: 24).",
    )
    parser.add_argument(
        "--output",
        default="reports/latest_workloads.json",
        help="Output path for classified workloads JSON.",
    )
    args = parser.parse_args(argv)

    report_path = Path(args.report)
    if not report_path.exists():
        print(f"Report not found: {report_path}", file=sys.stderr)
        return 1

    report = DiscoveryReport.model_validate_json(
        report_path.read_text(encoding="utf-8")
    )
    session_manager = AWSSessionManager(
        profile_name=args.profile,
        default_region=report.regions[0] if report.regions else "ap-south-1",
    )
    pipeline = IntelligencePipeline(session_manager=session_manager)
    results = pipeline.run_on_report(
        report, lookback_hours=args.lookback_hours, save_path=args.output
    )

    counts: dict[str, int] = {}
    for w in results:
        counts[w.classification.value] = counts.get(w.classification.value, 0) + 1

    print(
        f"Evaluated {len(results)} workload(s) from {report.scan_id} | "
        f"Classifications: {counts}"
    )
    print(f"Output saved to: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
