"""Bounded, checkpointed CloudWatch collector for real Flow Logs & Route 53 DNS."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from backend.discovery.aws_session import AWSSessionManager
from backend.discovery.exceptions import classify_botocore_error
from backend.discovery.logging_config import get_logger
from backend.discovery.normalizer import utc_now_iso
from backend.discovery.pagination import call_with_retry
from backend.network.schemas import NetworkAsset, NetworkObservation
from backend.network.telemetry_ingestor import NetworkTelemetryIngestor

if TYPE_CHECKING:
    from backend.storage.repository import DiscoveryRepository

logger = get_logger(__name__)


class CloudWatchNetworkCollector:
    """Reads real VPC Flow Logs and Route 53 Resolver Query Logs with persistent checkpoints."""

    def __init__(
        self,
        repository: DiscoveryRepository | None = None,
        *,
        account_id: str = "default",
    ) -> None:
        self.ingestor = NetworkTelemetryIngestor()
        self.repository = repository
        self.account_id = account_id
        self._checkpoints_ms: dict[tuple[str, str, str, str], int] = {}

    def _get_start_ms(
        self,
        *,
        account_id: str,
        region: str,
        log_group_name: str,
        source_type: str,
        default_start_ms: int,
    ) -> int:
        key = (account_id, region, log_group_name, source_type)
        if key in self._checkpoints_ms:
            return self._checkpoints_ms[key]
        if self.repository is not None:
            rec = self.repository.get_checkpoint(
                account_id=account_id,
                region=region,
                log_group_name=log_group_name,
                source_type=source_type,
            )
            if rec is not None:
                self._checkpoints_ms[key] = rec.last_event_timestamp_ms
                return rec.last_event_timestamp_ms
        return default_start_ms

    def _persist_and_advance_checkpoint(
        self,
        *,
        account_id: str,
        region: str,
        log_group_name: str,
        source_type: str,
        observations: list[NetworkObservation],
        next_start_ms: int,
    ) -> None:
        key = (account_id, region, log_group_name, source_type)
        if self.repository is not None:
            self.repository.save_observations_and_checkpoint(
                account_id=account_id,
                region=region,
                log_group_name=log_group_name,
                source_type=source_type,
                observations=observations,
                last_event_timestamp_ms=next_start_ms,
                next_token=None,
                updated_at=utc_now_iso(),
            )
        self._checkpoints_ms[key] = next_start_ms

    def collect(
        self,
        session_manager: AWSSessionManager | None,
        *,
        regions: list[str],
        assets: list[NetworkAsset] | None = None,
        account_id: str | None = None,
        lookback_minutes: int = 15,
        max_events_per_group: int = 200,
    ) -> tuple[list[NetworkObservation], list[str]]:
        """Collect bounded, deduplicated real network observations from CloudWatch Logs."""
        if session_manager is None:
            return [], []

        acct = account_id or self.account_id
        if acct == "default":
            try:
                acct = session_manager.get_account_id()
            except Exception:
                acct = "default"

        observations: list[NetworkObservation] = []
        errors: list[str] = []

        eni_to_wl = {a.eni_id: a.workload_id for a in (assets or []) if a.eni_id and a.workload_id}
        ip_to_wl = {
            a.private_ip: a.workload_id
            for a in (assets or [])
            if a.private_ip and a.workload_id and not a.uncertain
        }
        inst_to_wl = {
            a.resource_arn: a.workload_id
            for a in (assets or [])
            if a.resource_arn and a.workload_id
        }

        default_start_ms = int(
            (datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)).timestamp() * 1000
        )

        for region in regions:
            flow_groups, flow_err = self._discover_flow_log_groups(session_manager, region)
            errors.extend(flow_err)
            for lg_name in flow_groups:
                start_ms = self._get_start_ms(
                    account_id=acct,
                    region=region,
                    log_group_name=lg_name,
                    source_type="vpc_flow_logs",
                    default_start_ms=default_start_ms,
                )
                raw_events, next_ms, err = self._fetch_log_events(
                    session_manager,
                    region,
                    lg_name,
                    start_ms=start_ms,
                    max_events=max_events_per_group,
                )
                if err:
                    errors.append(err)
                    continue
                lines = [str(ev.get("message", "")) for ev in raw_events if ev.get("message")]
                parsed = self.ingestor.parse_vpc_flow_logs(lines, is_synthetic=False)
                for obs in parsed:
                    obs.workload_id = (
                        eni_to_wl.get(obs.interface_id or "")
                        or ip_to_wl.get(obs.src_ip or "")
                        or ip_to_wl.get(obs.dst_ip or "")
                    )
                if raw_events:
                    try:
                        self._persist_and_advance_checkpoint(
                            account_id=acct,
                            region=region,
                            log_group_name=lg_name,
                            source_type="vpc_flow_logs",
                            observations=parsed,
                            next_start_ms=next_ms,
                        )
                    except Exception as exc:
                        errors.append(f"checkpoint_persist({lg_name}): {exc}")
                        continue
                observations.extend(parsed)

            dns_groups, dns_err = self._discover_resolver_log_groups(session_manager, region)
            errors.extend(dns_err)
            for lg_name in dns_groups:
                start_ms = self._get_start_ms(
                    account_id=acct,
                    region=region,
                    log_group_name=lg_name,
                    source_type="route53_resolver",
                    default_start_ms=default_start_ms,
                )
                raw_events, next_ms, err = self._fetch_log_events(
                    session_manager,
                    region,
                    lg_name,
                    start_ms=start_ms,
                    max_events=max_events_per_group,
                )
                if err:
                    errors.append(err)
                    continue
                json_records: list[dict[str, Any]] = []
                for ev in raw_events:
                    msg = ev.get("message")
                    if not isinstance(msg, str):
                        continue
                    try:
                        rec = json.loads(msg)
                    except json.JSONDecodeError:
                        continue
                    srcids = rec.get("srcids") or {}
                    inst_id = srcids.get("instance")
                    src_ip = rec.get("srcaddr")
                    rec["workload_id"] = inst_to_wl.get(inst_id or "") or ip_to_wl.get(src_ip or "")
                    json_records.append(rec)
                parsed_dns = self.ingestor.parse_route53_query_logs(
                    json_records, is_synthetic=False
                )
                if raw_events:
                    try:
                        self._persist_and_advance_checkpoint(
                            account_id=acct,
                            region=region,
                            log_group_name=lg_name,
                            source_type="route53_resolver",
                            observations=parsed_dns,
                            next_start_ms=next_ms,
                        )
                    except Exception as exc:
                        errors.append(f"checkpoint_persist({lg_name}): {exc}")
                        continue
                observations.extend(parsed_dns)

            # 3. Network Firewall logs
            nfw_groups, nfw_err = self._discover_network_firewall_log_groups(session_manager, region)
            errors.extend(nfw_err)
            for lg_name in nfw_groups:
                start_ms = self._get_checkpoint_ms(
                    account_id=acct,
                    region=region,
                    log_group_name=lg_name,
                    source_type="network_firewall",
                )
                raw_events, next_ms, lg_errs = self._fetch_log_events(
                    logs_client, lg_name, start_ms
                )
                errors.extend(lg_errs)
                nfw_records: list[dict[str, Any]] = []
                for ev in raw_events:
                    msg = str(ev.get("message") or "").strip()
                    if not msg:
                        continue
                    try:
                        parsed_json = json.loads(msg)
                        if isinstance(parsed_json, dict):
                            nfw_records.append(parsed_json)
                    except json.JSONDecodeError:
                        continue
                parsed_nfw = self.ingestor.parse_network_firewall_logs(
                    nfw_records, is_synthetic=False
                )
                if raw_events:
                    try:
                        self._persist_and_advance_checkpoint(
                            account_id=acct,
                            region=region,
                            log_group_name=lg_name,
                            source_type="network_firewall",
                            observations=parsed_nfw,
                            next_start_ms=next_ms,
                        )
                    except Exception as exc:
                        errors.append(f"checkpoint_persist({lg_name}): {exc}")
                        continue
                observations.extend(parsed_nfw)

        deduped = {o.observation_id: o for o in observations}
        return list(deduped.values()), errors

    def _discover_flow_log_groups(
        self, sm: AWSSessionManager, region: str
    ) -> tuple[list[str], list[str]]:
        ec2 = sm.get_client("ec2", region)
        try:
            resp = call_with_retry(ec2.describe_flow_logs, service="ec2", region=region)
            groups = sorted(
                {
                    str(fl["LogGroupName"])
                    for fl in (resp.get("FlowLogs") or [])
                    if fl.get("LogDestinationType") == "cloud-watch-logs"
                    and fl.get("LogGroupName")
                    and fl.get("DeliverLogsStatus") == "SUCCESS"
                }
            )
            return groups, []
        except Exception as exc:
            classified = classify_botocore_error(exc, service="ec2", region=region)
            return [], [f"ec2:DescribeFlowLogs({region}): {classified.message}"]

    def _discover_resolver_log_groups(
        self, sm: AWSSessionManager, region: str
    ) -> tuple[list[str], list[str]]:
        r53 = sm.get_client("route53resolver", region)
        try:
            resp = call_with_retry(
                r53.list_resolver_query_log_configs,
                service="route53resolver",
                region=region,
            )
            groups: set[str] = set()
            for cfg in resp.get("ResolverQueryLogConfigs") or []:
                dest = str(cfg.get("DestinationArn") or "")
                if ":log-group:" in dest:
                    lg = dest.split(":log-group:", 1)[1].rstrip(":*")
                    if lg:
                        groups.add(lg)
            return sorted(groups), []
        except Exception as exc:
            classified = classify_botocore_error(exc, service="route53resolver", region=region)
            return [], [f"route53resolver:ListResolverQueryLogConfigs({region}): {classified.message}"]

    def _discover_network_firewall_log_groups(
        self, sm: AWSSessionManager, region: str
    ) -> tuple[list[str], list[str]]:
        try:
            nfw = sm.get_client("network-firewall", region)
            resp = call_with_retry(nfw.list_firewalls, service="network-firewall", region=region)
            groups: set[str] = set()
            for fw in resp.get("Firewalls") or []:
                fw_arn = fw.get("FirewallArn")
                if not fw_arn:
                    continue
                log_cfg = call_with_retry(
                    nfw.describe_logging_configuration,
                    service="network-firewall",
                    region=region,
                    FirewallArn=fw_arn,
                )
                for dest_cfg in (log_cfg.get("LoggingConfiguration") or {}).get("LogDestinationConfigs") or []:
                    if dest_cfg.get("LogDestinationType") == "CloudWatchLogs":
                        lg = (dest_cfg.get("LogDestination") or {}).get("logGroup")
                        if lg:
                            groups.add(str(lg))
            return sorted(groups), []
        except Exception as exc:
            classified = classify_botocore_error(exc, service="network-firewall", region=region)
            return [], [f"network-firewall:ListFirewalls({region}): {classified.message}"]

    def _fetch_log_events(
        self,
        sm: AWSSessionManager,
        region: str,
        log_group_name: str,
        *,
        start_ms: int,
        max_events: int,
    ) -> tuple[list[dict[str, Any]], int, str | None]:
        logs = sm.get_client("logs", region)
        collected: list[dict[str, Any]] = []
        next_token: str | None = None
        max_ts = start_ms

        try:
            while len(collected) < max_events:
                kwargs: dict[str, Any] = {
                    "logGroupName": log_group_name,
                    "startTime": start_ms,
                    "limit": min(100, max_events - len(collected)),
                }
                if next_token:
                    kwargs["nextToken"] = next_token

                resp = call_with_retry(
                    logs.filter_log_events,
                    service="cloudwatch",
                    region=region,
                    **kwargs,
                )
                batch = resp.get("events") or []
                for ev in batch:
                    ts = ev.get("timestamp")
                    if isinstance(ts, int) and ts >= max_ts:
                        max_ts = ts + 1
                collected.extend(batch)
                next_token = resp.get("nextToken")
                if not next_token or not batch:
                    break

            return collected, max_ts, None
        except Exception as exc:
            classified = classify_botocore_error(exc, service="cloudwatch", region=region)
            return [], start_ms, f"logs:FilterLogEvents({log_group_name}): {classified.message}"
