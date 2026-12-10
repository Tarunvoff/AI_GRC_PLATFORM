"""Orchestrator for multi-region, multi-service read-only AWS resource discovery."""

from __future__ import annotations

import json
import time
import uuid
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import (
    AccessDeniedError,
    DiscoveryError,
    classify_botocore_error,
)
from backend.discovery.logging_config import get_logger
from backend.discovery.schemas.resource import (
    DiscoveryReport,
    NormalizedResource,
    PermissionErrorRecord,
    ServiceScanOutcome,
    ServiceScanStatus,
)
from backend.discovery.services import (
    bedrock_discovery,
    cloudtrail_discovery,
    cloudwatch_discovery,
    ec2_discovery,
    ecs_discovery,
    eks_discovery,
    lambda_discovery,
    s3_discovery,
    sagemaker_discovery,
)
from backend.discovery.services.base import ServiceDiscoveryResult

logger = get_logger(__name__)

ServiceDiscoverFn = Callable[[AWSSessionManager, str, str], ServiceDiscoveryResult]

SERVICE_REGISTRY: dict[str, ServiceDiscoverFn] = {
    "lambda": lambda_discovery.discover,
    "bedrock": bedrock_discovery.discover,
    "sagemaker": sagemaker_discovery.discover,
    "ec2": ec2_discovery.discover,
    "ecs": ecs_discovery.discover,
    "eks": eks_discovery.discover,
    "s3": s3_discovery.discover,
    "cloudwatch": cloudwatch_discovery.discover,
    "cloudtrail": cloudtrail_discovery.discover,
}

SUPPORTED_SERVICES: tuple[str, ...] = tuple(SERVICE_REGISTRY.keys())


class DiscoveryScanner:
    """Runs idempotent, fault-isolated read-only discovery across AWS services and regions."""

    def __init__(
        self,
        session_manager: AWSSessionManager | None = None,
        *,
        reports_dir: Path | str = "reports",
        service_registry: dict[str, ServiceDiscoverFn] | None = None,
    ) -> None:
        self.session_manager = session_manager or AWSSessionManager()
        self.reports_dir = Path(reports_dir)
        self.service_registry = service_registry or SERVICE_REGISTRY

    def validate_services(self, services: list[str] | None) -> list[str]:
        """Validate and normalize requested service names."""
        if not services:
            return list(self.service_registry.keys())
        normalized = [s.strip().lower() for s in services if s and s.strip()]
        unknown = [s for s in normalized if s not in self.service_registry]
        if unknown:
            raise ValueError(
                f"Unsupported service(s): {', '.join(unknown)}. "
                f"Supported: {', '.join(self.service_registry.keys())}"
            )
        return list(dict.fromkeys(normalized))

    def scan(
        self,
        *,
        regions: list[str] | None = None,
        services: list[str] | None = None,
        save_report: bool = True,
    ) -> DiscoveryReport:
        """Execute a full discovery scan and return a normalized DiscoveryReport."""
        target_regions = list(dict.fromkeys(regions or [self.session_manager.default_region]))
        target_services = self.validate_services(services)

        scan_id = f"scan-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
        started_dt = datetime.now(timezone.utc)
        scan_start_perf = time.perf_counter()

        account_id = self.session_manager.get_account_id()

        logger.info(
            "Starting AWS resource discovery scan",
            extra={
                "extra_fields": {
                    "scan_id": scan_id,
                    "account_id": account_id,
                    "regions": target_regions,
                    "services": target_services,
                }
            },
        )

        all_resources: dict[tuple[str, str, str], NormalizedResource] = {}
        service_statuses: list[ServiceScanStatus] = []
        permission_errors: list[PermissionErrorRecord] = []

        for service_name in target_services:
            if service_name == "s3":
                # S3 list_buckets is global; execute once and scope to target_regions.
                status_rec, svc_resources = self._run_s3_discovery(
                    account_id=account_id,
                    primary_region=target_regions[0],
                    target_regions=set(target_regions),
                )
                service_statuses.append(status_rec)
                permission_errors.extend(status_rec.permission_errors)
                for res in svc_resources:
                    all_resources[(res.service, res.region, res.resource_id)] = res
                continue

            for region in target_regions:
                status_rec, svc_resources = self._run_regional_service(
                    service_name=service_name,
                    region=region,
                    account_id=account_id,
                )
                service_statuses.append(status_rec)
                permission_errors.extend(status_rec.permission_errors)
                for res in svc_resources:
                    all_resources[(res.service, res.region, res.resource_id)] = res

        completed_dt = datetime.now(timezone.utc)
        duration_seconds = round(time.perf_counter() - scan_start_perf, 4)

        resources_list = sorted(
            all_resources.values(),
            key=lambda r: (r.service, r.region, r.resource_type, r.resource_id),
        )

        counts_by_service = dict(Counter(r.service for r in resources_list))
        counts_by_region = dict(Counter(r.region for r in resources_list))

        failed_services_set = {
            st.service
            for st in service_statuses
            if st.status == ServiceScanOutcome.FAILED
        }
        successful_services = [
            svc for svc in target_services if svc not in failed_services_set
        ]
        failed_services = [svc for svc in target_services if svc in failed_services_set]

        report = DiscoveryReport(
            scan_id=scan_id,
            account_id=account_id,
            regions=target_regions,
            started_at=started_dt.isoformat(),
            completed_at=completed_dt.isoformat(),
            duration_seconds=duration_seconds,
            total_resources=len(resources_list),
            counts_by_service=counts_by_service,
            counts_by_region=counts_by_region,
            successful_services=successful_services,
            failed_services=failed_services,
            service_statuses=service_statuses,
            permission_errors=permission_errors,
            resources=resources_list,
        )

        if save_report:
            report_path = self._save_report(report)
            report.report_path = str(report_path)

        logger.info(
            "Completed AWS resource discovery scan",
            extra={
                "extra_fields": {
                    "scan_id": scan_id,
                    "total_resources": report.total_resources,
                    "duration_seconds": duration_seconds,
                    "failed_services": failed_services,
                }
            },
        )

        return report

    def _run_s3_discovery(
        self,
        *,
        account_id: str,
        primary_region: str,
        target_regions: set[str],
    ) -> tuple[ServiceScanStatus, list[NormalizedResource]]:
        start = time.perf_counter()
        try:
            discover_fn: Any = self.service_registry["s3"]
            svc_result: ServiceDiscoveryResult = discover_fn(
                self.session_manager,
                primary_region,
                account_id,
                target_regions=target_regions,
            )
            return self._build_success_status(
                service_name="s3",
                region="global",
                svc_result=svc_result,
                duration=round(time.perf_counter() - start, 4),
            ), svc_result.resources
        except Exception as exc:
            return self._build_failure_status(
                service_name="s3",
                region="global",
                exc=exc,
                duration=round(time.perf_counter() - start, 4),
            ), []

    def _run_regional_service(
        self,
        *,
        service_name: str,
        region: str,
        account_id: str,
    ) -> tuple[ServiceScanStatus, list[NormalizedResource]]:
        start = time.perf_counter()
        try:
            discover_fn = self.service_registry[service_name]
            svc_result = discover_fn(self.session_manager, region, account_id)
            return self._build_success_status(
                service_name=service_name,
                region=region,
                svc_result=svc_result,
                duration=round(time.perf_counter() - start, 4),
            ), svc_result.resources
        except Exception as exc:
            return self._build_failure_status(
                service_name=service_name,
                region=region,
                exc=exc,
                duration=round(time.perf_counter() - start, 4),
            ), []

    def _build_success_status(
        self,
        *,
        service_name: str,
        region: str,
        svc_result: ServiceDiscoveryResult,
        duration: float,
    ) -> ServiceScanStatus:
        count = len(svc_result.resources)
        if svc_result.permission_errors or svc_result.sub_operation_errors:
            outcome = ServiceScanOutcome.PARTIAL if count > 0 else ServiceScanOutcome.FAILED
        elif count == 0:
            outcome = ServiceScanOutcome.EMPTY
        else:
            outcome = ServiceScanOutcome.SUCCESS

        error_msg = None
        if svc_result.sub_operation_errors:
            error_msg = "; ".join(svc_result.sub_operation_errors)
        elif svc_result.permission_errors and count == 0:
            error_msg = svc_result.permission_errors[0].message

        return ServiceScanStatus(
            service=service_name,
            region=region,
            status=outcome,
            resource_count=count,
            duration_seconds=duration,
            error_type="PartialAccessDenied" if outcome == ServiceScanOutcome.PARTIAL else None,
            error_message=error_msg,
            permission_errors=svc_result.permission_errors,
        )

    def _build_failure_status(
        self,
        *,
        service_name: str,
        region: str,
        exc: BaseException,
        duration: float,
    ) -> ServiceScanStatus:
        classified: DiscoveryError = classify_botocore_error(
            exc, service=service_name, region=region
        )
        perm_errors: list[PermissionErrorRecord] = []
        if isinstance(classified, AccessDeniedError):
            perm_errors.append(
                PermissionErrorRecord(
                    service=service_name,
                    region=region,
                    operation=f"{service_name}:*",
                    error_code=classified.error_code or "AccessDenied",
                    message=classified.message,
                )
            )
        logger.error(
            "Service discovery failed",
            extra={
                "extra_fields": {
                    "service": service_name,
                    "region": region,
                    "error_type": type(classified).__name__,
                    "error_code": classified.error_code,
                    "message": classified.message,
                }
            },
        )
        return ServiceScanStatus(
            service=service_name,
            region=region,
            status=ServiceScanOutcome.FAILED,
            resource_count=0,
            duration_seconds=duration,
            error_type=type(classified).__name__,
            error_message=classified.message,
            permission_errors=perm_errors,
        )

    def _save_report(self, report: DiscoveryReport) -> Path:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        report_file = self.reports_dir / f"discovery_report_{report.scan_id}.json"
        latest_file = self.reports_dir / "latest_report.json"

        payload = report.model_dump(mode="json")
        payload["report_path"] = str(report_file)

        serialized = json.dumps(payload, indent=2)
        report_file.write_text(serialized, encoding="utf-8")
        latest_file.write_text(serialized, encoding="utf-8")
        return report_file
