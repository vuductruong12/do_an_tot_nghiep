from __future__ import annotations

import base64
from datetime import date, datetime, timezone
from decimal import Decimal
from enum import Enum
from typing import Any

from core.aws_client import create_read_client
from core.runtime import ScanContext, ScanIssue, issue_from_exception


def json_safe(value):
    """Convert common Botocore response values into deterministic JSON values."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {
            str(key): json_safe(item)
            for key, item in value.items()
            if key != "ResponseMetadata"
        }
    if isinstance(value, (list, tuple, set)):
        return [json_safe(item) for item in value]
    return value


class CollectorBase:
    name = "base"

    def __init__(self, session, context: ScanContext):
        self.session = session
        self.context = context

    def client(self, service_name: str):
        return create_read_client(self.session, service_name)

    def paginated(
        self,
        client,
        operation: str,
        result_key: str,
        *,
        service: str,
        **kwargs,
    ) -> tuple[list[Any], ScanIssue | None]:
        try:
            paginator = client.get_paginator(operation)
            items = []
            for page in paginator.paginate(**kwargs):
                page_items = page.get(result_key, [])
                if not isinstance(page_items, list):
                    raise TypeError(f"{service}.{operation} response field {result_key} must be a list")
                items.extend(page_items)
            return items, None
        except Exception as exc:
            return [], issue_from_exception(
                exc,
                stage="collection",
                plugin=self.name,
                service=service,
                operation=operation,
            )

    def call(
        self,
        client,
        operation: str,
        *,
        service: str,
        **kwargs,
    ) -> tuple[dict[str, Any] | None, ScanIssue | None]:
        try:
            response = getattr(client, operation)(**kwargs)
            if not isinstance(response, dict):
                raise TypeError(f"{service}.{operation} response must be an object")
            return response, None
        except Exception as exc:
            return None, issue_from_exception(
                exc,
                stage="collection",
                plugin=self.name,
                service=service,
                operation=operation,
            )
