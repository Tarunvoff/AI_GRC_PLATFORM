"""Pagination and exponential-backoff retry utilities for AWS API calls."""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from typing import Any, TypeVar

from backend.discovery.exceptions import (
    ThrottlingError,
    classify_botocore_error,
    extract_error_code,
)
from backend.discovery.logging_config import get_logger

logger = get_logger(__name__)

T = TypeVar("T")


def call_with_retry(
    func: Callable[..., T],
    *args: Any,
    max_attempts: int = 4,
    base_delay: float = 0.5,
    max_delay: float = 8.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    service: str | None = None,
    region: str | None = None,
    **kwargs: Any,
) -> T:
    """Execute a callable with exponential backoff on AWS throttling errors."""
    last_exc: BaseException | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            return func(*args, **kwargs)
        except Exception as exc:
            classified = classify_botocore_error(exc, service=service, region=region)
            if isinstance(classified, ThrottlingError) and attempt < max_attempts:
                jitter = random.uniform(0.0, 0.25 * base_delay)
                delay = min(max_delay, base_delay * (2 ** (attempt - 1)) + jitter)
                logger.warning(
                    "Throttled by AWS API; retrying",
                    extra={
                        "extra_fields": {
                            "service": service,
                            "region": region,
                            "attempt": attempt,
                            "max_attempts": max_attempts,
                            "delay_seconds": round(delay, 3),
                            "error_code": extract_error_code(exc),
                        }
                    },
                )
                sleep_fn(delay)
                last_exc = classified
                continue
            raise classified from exc

    if last_exc is not None:
        raise last_exc
    raise ThrottlingError(
        "Exhausted retry attempts.", service=service, region=region, error_code="Throttling"
    )


def paginate_boto3(
    client: Any,
    operation_name: str,
    result_key: str,
    *,
    service: str | None = None,
    region: str | None = None,
    max_attempts: int = 4,
    base_delay: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
    **kwargs: Any,
) -> list[Any]:
    """Iterate a boto3 paginator and collect items from result_key with retry."""
    if hasattr(client, "can_paginate") and not client.can_paginate(operation_name):
        return paginate_manual(
            client,
            operation_name,
            result_key,
            service=service,
            region=region,
            max_attempts=max_attempts,
            base_delay=base_delay,
            sleep_fn=sleep_fn,
            **kwargs,
        )

    items: list[Any] = []
    paginator = client.get_paginator(operation_name)
    page_iterator = paginator.paginate(**kwargs)

    def _consume_pages() -> list[Any]:
        collected: list[Any] = []
        for page in page_iterator:
            collected.extend(page.get(result_key, []) or [])
        return collected

    items = call_with_retry(
        _consume_pages,
        max_attempts=max_attempts,
        base_delay=base_delay,
        sleep_fn=sleep_fn,
        service=service,
        region=region,
    )
    return items


def paginate_manual(
    client: Any,
    method_name: str,
    result_key: str,
    *,
    token_param: str = "NextToken",
    token_response_key: str = "NextToken",
    service: str | None = None,
    region: str | None = None,
    max_attempts: int = 4,
    base_delay: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
    **kwargs: Any,
) -> list[Any]:
    """Manually paginate AWS APIs that do not expose boto3 paginators."""
    method = getattr(client, method_name)
    items: list[Any] = []
    next_token: str | None = None

    while True:
        call_kwargs = dict(kwargs)
        if next_token is not None:
            call_kwargs[token_param] = next_token

        response = call_with_retry(
            method,
            max_attempts=max_attempts,
            base_delay=base_delay,
            sleep_fn=sleep_fn,
            service=service,
            region=region,
            **call_kwargs,
        )
        items.extend(response.get(result_key, []) or [])
        next_token = response.get(token_response_key)
        if not next_token:
            break

    return items
