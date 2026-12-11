"""Standalone AWS AI Security Connector SDK."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError


class ConnectorError(RuntimeError):
    """Raised when connector configuration, AWS auth, or Control Room sync fails."""


def _is_throttled(exc: Exception) -> bool:
    if isinstance(exc, ClientError):
        code = str(exc.response.get("Error", {}).get("Code") or "")
        return any(k in code for k in ("Throttl", "TooManyRequests", "RequestLimitExceeded"))
    return False


def _retry(fn, *args, max_attempts: int = 3, **kwargs) -> Any:
    delay = 0.25
    for attempt in range(1, max_attempts + 1):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            if attempt >= max_attempts or not _is_throttled(exc):
                raise
            time.sleep(delay)
            delay *= 2


class AISecurityConnector:
    """Reusable, read-only AWS connector for the AI Security Control Room."""

    def __init__(
        self,
        *,
        control_room_url: str = "http://127.0.0.1:8000",
        aws_profile: str | None = None,
        region: str = "ap-south-1",
        role_arn: str | None = None,
        external_id: str | None = None,
        connector_token: str | None = None,
        connector_id: str | None = None,
        tenant_id: str = "default",
        state_dir: str | Path | None = None,
        boto_session: boto3.Session | None = None,
    ) -> None:
        self.control_room_url = control_room_url.rstrip("/")
        self.aws_profile = aws_profile
        self.region = region
        self.role_arn = role_arn
        self.external_id = external_id
        self.connector_token = connector_token or os.getenv("AI_SEC_CONNECTOR_TOKEN")
        self.connector_id = connector_id
        self.tenant_id = tenant_id
        self.state_dir = Path(state_dir) if state_dir else Path.home() / ".ai-sec-connector"
        self._explicit_session = boto_session
        self._session: boto3.Session | None = boto_session
        self.account_id: str | None = None
        self.caller_arn: str | None = None
        self.last_discovery: dict[str, Any] | None = None

    def _state_file(self) -> Path:
        return self.state_dir / "state.json"

    def _load_state(self) -> dict[str, Any]:
        sf = self._state_file()
        if sf.exists():
            try:
                return json.loads(sf.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def _save_state(self, data: dict[str, Any]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._state_file().write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")

    def _http_json(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.control_room_url}{path}"
        headers = {"Content-Type": "application/json"}
        if self.connector_token:
            headers["Authorization"] = f"Bearer {self.connector_token}"
        body = json.dumps(payload, default=str).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        is_local = "127.0.0.1" in url or "localhost" in url
        is_unpatched = getattr(urllib.request.urlopen, "__module__", "") == "urllib.request"
        try:
            if is_local and is_unpatched:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                ctx = opener.open(req, timeout=15)
            else:
                ctx = urllib.request.urlopen(req, timeout=15)
            with ctx as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="ignore")
            raise ConnectorError(f"Control Room HTTP {exc.code} on {path}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise ConnectorError(f"Control Room connection failed ({url}): {exc.reason}") from exc

    def _build_aws_session(self) -> boto3.Session:
        if self._explicit_session is not None:
            return self._explicit_session
        base = boto3.Session(profile_name=self.aws_profile, region_name=self.region)
        if not self.role_arn:
            return base
        if not self.external_id or len(self.external_id) < 8:
            raise ConnectorError("ExternalId (min 8 chars) is required when using STS AssumeRole.")
        sts = base.client("sts", region_name=self.region)
        creds = sts.assume_role(
            RoleArn=self.role_arn,
            RoleSessionName="ai-sec-connector-readonly",
            ExternalId=self.external_id,
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=self.region,
        )

    def connect(self, *, register_with_control_room: bool = True) -> dict[str, Any]:
        """Verify AWS identity via STS GetCallerIdentity and register/bind with Control Room."""
        self._session = self._build_aws_session()
        try:
            sts = self._session.client("sts", region_name=self.region)
            ident = _retry(sts.get_caller_identity)
        except (ClientError, BotoCoreError) as exc:
            raise ConnectorError(f"AWS identity verification failed: {exc}") from exc

        self.account_id = str(ident["Account"])
        self.caller_arn = str(ident["Arn"])

        reg_info: dict[str, Any] = {}
        if register_with_control_room and not self.connector_token:
            reg_info = self._http_json(
                "POST",
                "/api/v1/connectors/register",
                {
                    "name": f"aws-{self.account_id}-{self.region}",
                    "tenant_id": self.tenant_id,
                    "account_id": self.account_id,
                    "regions": [self.region],
                    "auth_mode": "sts_assume_role" if self.role_arn else "aws_profile",
                    "role_arn": self.role_arn,
                    "external_id": self.external_id,
                },
            )
            self.connector_id = reg_info.get("connector_id")
            self.connector_token = reg_info.get("token")
            if not self.external_id:
                self.external_id = reg_info.get("external_id")

        st = self._load_state()
        st.update(
            {
                "control_room_url": self.control_room_url,
                "account_id": self.account_id,
                "region": self.region,
                "aws_profile": self.aws_profile,
                "role_arn": self.role_arn,
                "external_id": self.external_id,
                "connector_id": self.connector_id,
                "connector_token": self.connector_token,
                "tenant_id": self.tenant_id,
                "connected_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        self._save_state(st)
        return {
            "status": "connected",
            "account_id": self.account_id,
            "caller_arn": self.caller_arn,
            "region": self.region,
            "connector_id": self.connector_id,
        }

    def discover(self) -> dict[str, Any]:
        """Run read-only paginated AWS resource discovery without reading secrets or S3 objects."""
        if self._session is None:
            self.connect(register_with_control_room=False)
        assert self._session is not None
        if not self.account_id:
            ident = _retry(self._session.client("sts", region_name=self.region).get_caller_identity)
            self.account_id = str(ident["Account"])

        resources: list[dict[str, Any]] = []
        errors: list[str] = []
        now = datetime.now(timezone.utc).isoformat()

        def add_res(rid: str, rname: str, svc: str, rtype: str, arn: str | None = None, meta: dict[str, Any] | None = None, status: str = "active") -> None:
            resources.append(
                {
                    "resource_id": rid,
                    "resource_arn": arn,
                    "resource_name": rname,
                    "service": svc,
                    "resource_type": rtype,
                    "region": self.region,
                    "account_id": self.account_id,
                    "status": status,
                    "tags": {},
                    "metadata": meta or {},
                    "discovered_at": now,
                }
            )

        # Lambda (env var names only, never secret values)
        try:
            lam = self._session.client("lambda", region_name=self.region)
            for page in lam.get_paginator("list_functions").paginate():
                for fn in page.get("Functions") or []:
                    env_names = sorted(((fn.get("Environment") or {}).get("Variables") or {}).keys())
                    add_res(
                        fn["FunctionName"],
                        fn["FunctionName"],
                        "lambda",
                        "function",
                        fn.get("FunctionArn"),
                        {"runtime": fn.get("Runtime"), "env_var_names": env_names, "vpc_config": fn.get("VpcConfig")},
                    )
        except Exception as exc:
            errors.append(f"lambda: {exc}")

        # S3 (metadata only, never object contents)
        try:
            s3 = self._session.client("s3", region_name=self.region)
            for b in _retry(s3.list_buckets).get("Buckets") or []:
                add_res(b["Name"], b["Name"], "s3", "bucket", f"arn:aws:s3:::{b['Name']}")
        except Exception as exc:
            errors.append(f"s3: {exc}")

        # EC2 instances
        try:
            ec2 = self._session.client("ec2", region_name=self.region)
            for page in ec2.get_paginator("describe_instances").paginate():
                for resv in page.get("Reservations") or []:
                    for inst in resv.get("Instances") or []:
                        add_res(
                            inst["InstanceId"],
                            inst["InstanceId"],
                            "ec2",
                            "instance",
                            None,
                            {"instance_type": inst.get("InstanceType"), "vpc_id": inst.get("VpcId")},
                            status=str((inst.get("State") or {}).get("Name") or "unknown"),
                        )
        except Exception as exc:
            errors.append(f"ec2: {exc}")

        # CloudWatch Log Groups
        try:
            logs = self._session.client("logs", region_name=self.region)
            for page in logs.get_paginator("describe_log_groups").paginate():
                for lg in page.get("logGroups") or []:
                    add_res(
                        lg["logGroupName"],
                        lg["logGroupName"],
                        "cloudwatch",
                        "log_group",
                        lg.get("arn"),
                        {"retention_in_days": lg.get("retentionInDays")},
                    )
        except Exception as exc:
            errors.append(f"cloudwatch: {exc}")

        # CloudTrail
        try:
            ct = self._session.client("cloudtrail", region_name=self.region)
            for tr in _retry(ct.describe_trails).get("trailList") or []:
                add_res(tr["Name"], tr["Name"], "cloudtrail", "trail", tr.get("TrailARN"))
        except Exception as exc:
            errors.append(f"cloudtrail: {exc}")

        # Bedrock, SageMaker, ECS, EKS (read-only)
        for svc, fn_call in (
            ("bedrock", lambda: [add_res(m["modelId"], m.get("modelName", m["modelId"]), "bedrock", "foundation_model", m.get("modelArn")) for m in (_retry(self._session.client("bedrock", region_name=self.region).list_foundation_models).get("modelSummaries") or [])]),
            ("sagemaker", lambda: [add_res(ep["EndpointName"], ep["EndpointName"], "sagemaker", "endpoint", ep.get("EndpointArn")) for ep in (_retry(self._session.client("sagemaker", region_name=self.region).list_endpoints).get("Endpoints") or [])]),
            ("ecs", lambda: [add_res(c, c.split("/")[-1], "ecs", "cluster", c) for c in (_retry(self._session.client("ecs", region_name=self.region).list_clusters).get("clusterArns") or [])]),
            ("eks", lambda: [add_res(c, c, "eks", "cluster") for c in (_retry(self._session.client("eks", region_name=self.region).list_clusters).get("clusters") or [])]),
        ):
            try:
                fn_call()
            except Exception as exc:
                errors.append(f"{svc}: {exc}")

        self.last_discovery = {
            "account_id": self.account_id,
            "region": self.region,
            "total_resources": len(resources),
            "resources": resources,
            "errors": errors,
            "discovered_at": now,
        }
        return self.last_discovery

    def sync(self) -> dict[str, Any]:
        """Push discovered inventory to the authenticated Control Room ingestion API."""
        if not self.connector_token:
            st = self._load_state()
            self.connector_token = st.get("connector_token")
            self.connector_id = self.connector_id or st.get("connector_id")
        if not self.connector_token:
            raise ConnectorError("Not connected. Run connector.connect() or `ai-sec connect aws` first.")
        if self.last_discovery is None:
            self.discover()
        resp = self._http_json("POST", "/api/v1/connectors/ingest/discovery", self.last_discovery)
        st = self._load_state()
        st["last_sync_at"] = datetime.now(timezone.utc).isoformat()
        st["last_sync_count"] = resp.get("ingested_resources", 0)
        self._save_state(st)
        return resp

    def emit_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Send a normalized agent execution event to the Control Room."""
        if not self.connector_token:
            st = self._load_state()
            self.connector_token = st.get("connector_token")
        if not self.connector_token:
            raise ConnectorError("Not connected. Connector token is required.")
        return self._http_json("POST", "/api/v1/connectors/ingest/events", {"events": [event]})

    def status(self) -> dict[str, Any]:
        st = self._load_state()
        return {
            "connected": bool(st.get("connector_token")),
            "control_room_url": st.get("control_room_url", self.control_room_url),
            "connector_id": st.get("connector_id", self.connector_id),
            "account_id": st.get("account_id", self.account_id),
            "region": st.get("region", self.region),
            "last_sync_at": st.get("last_sync_at"),
            "last_sync_count": st.get("last_sync_count"),
        }

    def doctor(self) -> dict[str, Any]:
        checks: dict[str, str] = {}
        try:
            self._session = self._build_aws_session()
            ident = self._session.client("sts", region_name=self.region).get_caller_identity()
            checks["aws_sts"] = f"ok ({ident['Account']})"
        except Exception as exc:
            checks["aws_sts"] = f"failed ({exc})"
        try:
            h = self._http_json("GET", "/health")
            checks["control_room_health"] = f"ok ({h.get('status')})"
        except Exception as exc:
            checks["control_room_health"] = f"failed ({exc})"
        return {"healthy": all(v.startswith("ok") for v in checks.values()), "checks": checks}

    def disconnect(self) -> dict[str, Any]:
        st = self._load_state()
        cid = self.connector_id or st.get("connector_id")
        self.connector_token = self.connector_token or st.get("connector_token")
        revoked = False
        if cid and self.connector_token:
            try:
                self._http_json("POST", f"/api/v1/connectors/{cid}/revoke", {})
                revoked = True
            except ConnectorError:
                pass
        if self._state_file().exists():
            self._state_file().unlink()
        self.connector_token = None
        return {"disconnected": True, "connector_id": cid, "revoked_on_server": revoked}
