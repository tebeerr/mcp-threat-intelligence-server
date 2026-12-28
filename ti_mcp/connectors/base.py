"""Shared connector helpers."""

from datetime import datetime

from ti_mcp.domain.models import ErrorCode, SourceResult, SourceStatus


def error_result(
    name: str,
    retrieved_at: datetime,
    code: ErrorCode,
    retry_after_seconds: int | None = None,
) -> SourceResult:
    return SourceResult(
        name=name,
        status=SourceStatus.ERROR,
        retrieved_at=retrieved_at,
        error_code=code,
        retry_after_seconds=retry_after_seconds,
    )
