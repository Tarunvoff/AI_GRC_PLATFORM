"""Thread-safe in-memory store for discovery scan reports and resource queries."""

from __future__ import annotations

import threading

from backend.discovery.schemas.resource import (
    DiscoveryReport,
    NormalizedResource,
    ScanSummaryResponse,
)


class InMemoryScanStore:
    """Stores completed discovery reports for FastAPI retrieval and filtering."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._scans: dict[str, DiscoveryReport] = {}
        self._latest_scan_id: str | None = None

    def save(self, report: DiscoveryReport) -> None:
        """Persist a DiscoveryReport in memory and mark it as the latest scan."""
        with self._lock:
            self._scans[report.scan_id] = report
            self._latest_scan_id = report.scan_id

    def get_scan(self, scan_id: str) -> DiscoveryReport | None:
        """Return a specific scan report by ID, or None if not found."""
        with self._lock:
            return self._scans.get(scan_id)

    def get_latest_scan(self) -> DiscoveryReport | None:
        """Return the most recent scan report, or None if no scans have run."""
        with self._lock:
            if self._latest_scan_id is None:
                return None
            return self._scans.get(self._latest_scan_id)

    def get_resources(
        self,
        *,
        scan_id: str | None = None,
        service: str | None = None,
        region: str | None = None,
        resource_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[NormalizedResource], int]:
        """Filter and paginate discovered resources from a scan (defaults to latest)."""
        report = self.get_scan(scan_id) if scan_id else self.get_latest_scan()
        if report is None:
            return [], 0

        filtered = report.resources
        if service:
            svc = service.strip().lower()
            filtered = [r for r in filtered if r.service == svc]
        if region:
            reg = region.strip().lower()
            filtered = [r for r in filtered if r.region.lower() == reg]
        if resource_type:
            rtype = resource_type.strip().lower()
            filtered = [r for r in filtered if r.resource_type.lower() == rtype]

        total = len(filtered)
        return filtered[offset : offset + limit], total

    def get_summary(self, scan_id: str | None = None) -> ScanSummaryResponse | None:
        """Return a lightweight summary for a scan (defaults to latest)."""
        report = self.get_scan(scan_id) if scan_id else self.get_latest_scan()
        if report is None:
            return None

        return ScanSummaryResponse(
            scan_id=report.scan_id,
            account_id=report.account_id,
            regions=report.regions,
            started_at=report.started_at,
            completed_at=report.completed_at,
            duration_seconds=report.duration_seconds,
            total_resources=report.total_resources,
            counts_by_service=report.counts_by_service,
            counts_by_region=report.counts_by_region,
            successful_services=report.successful_services,
            failed_services=report.failed_services,
            permission_errors_count=len(report.permission_errors),
            report_path=report.report_path,
        )
