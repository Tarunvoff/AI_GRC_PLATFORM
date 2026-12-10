"""Shared fixtures and mocked boto3 helpers for unit tests."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

from botocore.exceptions import ClientError


def make_client_error(code: str, message: str = "Mocked AWS error") -> ClientError:
    """Create a botocore ClientError with the given AWS error code."""
    return ClientError(
        error_response={"Error": {"Code": code, "Message": message}},
        operation_name="MockOperation",
    )


class FakePaginator:
    """Simple paginator returning a list of page dicts."""

    def __init__(self, pages: list[dict[str, Any]]) -> None:
        self._pages = pages

    def paginate(self, **_kwargs: Any) -> list[dict[str, Any]]:
        return self._pages


class FakeSessionManager:
    """In-memory fake AWSSessionManager returning preconfigured mock clients."""

    def __init__(
        self,
        clients_by_key: dict[tuple[str, str], Any] | None = None,
        account_id: str = "123456789012",
        default_region: str = "ap-south-1",
    ) -> None:
        self._clients = clients_by_key or {}
        self._account_id = account_id
        self.default_region = default_region

    def get_account_id(self) -> str:
        return self._account_id

    def get_client(self, service_name: str, region_name: str | None = None) -> Any:
        region = region_name or self.default_region
        if (service_name, region) in self._clients:
            return self._clients[(service_name, region)]
        if (service_name, "*") in self._clients:
            return self._clients[(service_name, "*")]
        return MagicMock()
