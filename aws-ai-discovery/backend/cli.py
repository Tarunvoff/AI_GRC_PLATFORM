"""CLI entrypoint for running the AWS AI Resource Discovery Engine locally."""

from __future__ import annotations

import argparse
import sys

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import DiscoveryError
from backend.discovery.scanner import SUPPORTED_SERVICES, DiscoveryScanner


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Run a read-only AWS AI resource discovery scan."
    )
    parser.add_argument(
        "--profile",
        default="ai-discovery-dev",
        help="AWS CLI profile name (default: ai-discovery-dev).",
    )
    parser.add_argument(
        "--regions",
        nargs="+",
        default=["ap-south-1"],
        help="One or more AWS regions to scan (default: ap-south-1).",
    )
    parser.add_argument(
        "--services",
        nargs="+",
        default=None,
        choices=SUPPORTED_SERVICES,
        help="Optional subset of AWS services to scan.",
    )
    parser.add_argument(
        "--role-arn",
        default=None,
        help="Optional cross-account IAM Role ARN to assume via STS.",
    )
    parser.add_argument(
        "--external-id",
        default=None,
        help="Optional STS ExternalId for cross-account AssumeRole.",
    )
    parser.add_argument(
        "--reports-dir",
        default="reports",
        help="Directory to write JSON discovery reports (default: reports).",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Do not write a JSON report file to disk.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the discovery scan from CLI arguments."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        session_manager = AWSSessionManager(
            profile_name=args.profile,
            default_region=args.regions[0],
            role_arn=args.role_arn,
            external_id=args.external_id,
        )
        scanner = DiscoveryScanner(
            session_manager=session_manager,
            reports_dir=args.reports_dir,
        )
        report = scanner.scan(
            regions=args.regions,
            services=args.services,
            save_report=not args.no_save,
        )
    except (DiscoveryError, ValueError) as exc:
        print(f"Discovery failed: {exc}", file=sys.stderr)
        return 1

    print(
        f"Scan {report.scan_id} complete | Account: {report.account_id} | "
        f"Total resources: {report.total_resources} | Duration: {report.duration_seconds}s"
    )
    print(f"Counts by service: {report.counts_by_service}")
    print(f"Counts by region: {report.counts_by_region}")
    print(f"Successful services: {report.successful_services}")
    print(f"Failed services: {report.failed_services}")
    if report.report_path:
        print(f"Report saved to: {report.report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
