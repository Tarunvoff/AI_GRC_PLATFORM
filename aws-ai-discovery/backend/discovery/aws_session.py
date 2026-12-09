"""AWS session management supporting local profiles and cross-account AssumeRole."""

from __future__ import annotations

import threading
from typing import Any

import boto3
from botocore.config import Config

from backend.discovery.exceptions import (
    AssumeRoleError,
    SessionCreationError,
    classify_botocore_error,
)
from backend.discovery.logging_config import get_logger

logger = get_logger(__name__)

DEFAULT_BOTO_CONFIG = Config(
    retries={"total_max_attempts": 3, "mode": "adaptive"},
    connect_timeout=5,
    read_timeout=15,
    max_pool_connections=50,
)


class AWSSessionManager:
    """Manages read-only boto3 sessions, STS AssumeRole, and cached service clients."""

    def __init__(
        self,
        *,
        profile_name: str | None = "ai-discovery-dev",
        default_region: str = "ap-south-1",
        role_arn: str | None = None,
        external_id: str | None = None,
        role_session_name: str = "aws-ai-discovery-readonly",
        boto_config: Config | None = None,
        base_session: boto3.Session | None = None,
    ) -> None:
        self.profile_name = profile_name
        self.default_region = default_region
        self.role_arn = role_arn
        self.external_id = external_id
        self.role_session_name = role_session_name
        self.boto_config = boto_config or DEFAULT_BOTO_CONFIG

        self._lock = threading.RLock()
        self._clients: dict[tuple[str, str], Any] = {}
        self._account_id: str | None = None
        self._session: boto3.Session = base_session or self._build_session()

    def _build_session(self) -> boto3.Session:
        """Create a boto3 Session using profile or STS AssumeRole temporary credentials."""
        try:
            session_kwargs: dict[str, Any] = {"region_name": self.default_region}
            if self.profile_name:
                session_kwargs["profile_name"] = self.profile_name
            root_session = boto3.Session(**session_kwargs)
        except Exception as exc:
            raise SessionCreationError(
                f"Failed to initialize boto3 session: {exc}",
                region=self.default_region,
                error_code=type(exc).__name__,
            ) from exc

        if not self.role_arn:
            return root_session

        return self._assume_role_session(root_session)

    def _assume_role_session(self, root_session: boto3.Session) -> boto3.Session:
        """Assume a cross-account IAM role via STS using temporary credentials."""
        try:
            sts_client = root_session.client(
                "sts", region_name=self.default_region, config=self.boto_config
            )
            assume_kwargs: dict[str, Any] = {
                "RoleArn": self.role_arn,
                "RoleSessionName": self.role_session_name,
                "DurationSeconds": 3600,
            }
            if self.external_id:
                assume_kwargs["ExternalId"] = self.external_id

            response = sts_client.assume_role(**assume_kwargs)
            creds = response["Credentials"]
            logger.info(
                "Assumed cross-account IAM role via STS",
                extra={
                    "extra_fields": {
                        "role_arn": self.role_arn,
                        "region": self.default_region,
                    }
                },
            )
            return boto3.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                region_name=self.default_region,
            )
        except Exception as exc:
            classified = classify_botocore_error(
                exc, service="sts", region=self.default_region
            )
            raise AssumeRoleError(
                f"STS AssumeRole failed for '{self.role_arn}': {classified.message}",
                service="sts",
                region=self.default_region,
                error_code=classified.error_code,
            ) from exc

    def get_account_id(self) -> str:
        """Resolve and cache the active AWS account ID via STS GetCallerIdentity."""
        if self._account_id is not None:
            return self._account_id

        with self._lock:
            if self._account_id is not None:
                return self._account_id
            try:
                sts = self.get_client("sts", self.default_region)
                identity = sts.get_caller_identity()
                self._account_id = str(identity["Account"])
                return self._account_id
            except Exception as exc:
                raise classify_botocore_error(
                    exc, service="sts", region=self.default_region
                ) from exc

    def get_client(self, service_name: str, region_name: str | None = None) -> Any:
        """Return a cached, thread-safe boto3 client for the given service and region."""
        target_region = region_name or self.default_region
        cache_key = (service_name, target_region)
        with self._lock:
            if cache_key not in self._clients:
                self._clients[cache_key] = self._session.client(
                    service_name,
                    region_name=target_region,
                    config=self.boto_config,
                )
            return self._clients[cache_key]
