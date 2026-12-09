"""Custom exceptions and AWS error classification for the discovery engine."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
)

THROTTLING_ERROR_CODES = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "ThrottledException",
        "TooManyRequestsException",
        "RequestLimitExceeded",
        "ProvisionedThroughputExceededException",
        "BandwidthLimitExceeded",
        "EC2ThrottledException",
    }
)

ACCESS_DENIED_ERROR_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "AuthorizationError",
        "Client.UnauthorizedOperation",
    }
)

EXPIRED_CREDENTIAL_ERROR_CODES = frozenset(
    {
        "ExpiredToken",
        "ExpiredTokenException",
        "RequestExpired",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
    }
)

UNSUPPORTED_REGION_ERROR_CODES = frozenset(
    {
        "OptInRequired",
        "InvalidAction",
        "UnknownOperationException",
        "InvalidRegion",
    }
)


class DiscoveryError(Exception):
    """Base exception for all AWS discovery engine errors."""

    def __init__(
        self,
        message: str,
        *,
        service: str | None = None,
        region: str | None = None,
        error_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.service = service
        self.region = region
        self.error_code = error_code


class SessionCreationError(DiscoveryError):
    """Raised when an AWS boto3 session cannot be created or authenticated."""


class AssumeRoleError(SessionCreationError):
    """Raised when STS AssumeRole fails."""


class AccessDeniedError(DiscoveryError):
    """Raised when IAM permissions are insufficient for an operation."""


class ThrottlingError(DiscoveryError):
    """Raised when AWS API rate limits are exceeded after retries."""


class ExpiredCredentialsError(DiscoveryError):
    """Raised when AWS credentials or STS session tokens have expired."""


class UnsupportedRegionError(DiscoveryError):
    """Raised when a service or operation is not supported in a region."""


class ServiceDiscoveryError(DiscoveryError):
    """Raised for unexpected service-level discovery failures."""


def extract_error_code(exc: BaseException) -> str:
    """Extract the AWS error code from a botocore ClientError or DiscoveryError."""
    if isinstance(exc, DiscoveryError) and exc.error_code:
        return exc.error_code
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code", "ClientError"))
    return type(exc).__name__


def extract_error_message(exc: BaseException) -> str:
    """Extract a clean, credential-safe error message from an exception."""
    if isinstance(exc, ClientError):
        err: dict[str, Any] = exc.response.get("Error", {})
        return str(err.get("Message", str(exc)))
    return str(exc)


def classify_botocore_error(
    exc: BaseException,
    *,
    service: str | None = None,
    region: str | None = None,
) -> DiscoveryError:
    """Map botocore/boto3 exceptions into typed DiscoveryError subclasses."""
    if isinstance(exc, DiscoveryError):
        return exc

    if isinstance(exc, (NoCredentialsError, PartialCredentialsError, ProfileNotFound)):
        return SessionCreationError(
            extract_error_message(exc),
            service=service,
            region=region,
            error_code=type(exc).__name__,
        )

    if isinstance(exc, EndpointConnectionError):
        return UnsupportedRegionError(
            f"Endpoint unreachable for service '{service}' in region '{region}': {exc}",
            service=service,
            region=region,
            error_code="EndpointConnectionError",
        )

    if isinstance(exc, ClientError):
        code = extract_error_code(exc)
        msg = extract_error_message(exc)
        if code in THROTTLING_ERROR_CODES:
            return ThrottlingError(msg, service=service, region=region, error_code=code)
        if code in ACCESS_DENIED_ERROR_CODES:
            return AccessDeniedError(msg, service=service, region=region, error_code=code)
        if code in EXPIRED_CREDENTIAL_ERROR_CODES:
            return ExpiredCredentialsError(msg, service=service, region=region, error_code=code)
        if code in UNSUPPORTED_REGION_ERROR_CODES or "not available in region" in msg.lower():
            return UnsupportedRegionError(msg, service=service, region=region, error_code=code)
        return ServiceDiscoveryError(msg, service=service, region=region, error_code=code)

    if isinstance(exc, BotoCoreError):
        return ServiceDiscoveryError(
            str(exc),
            service=service,
            region=region,
            error_code=type(exc).__name__,
        )

    return ServiceDiscoveryError(
        str(exc),
        service=service,
        region=region,
        error_code=type(exc).__name__,
    )
