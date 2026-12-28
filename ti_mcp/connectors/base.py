"""Shared connector helpers."""

from datetime import datetime

from ti_mcp.domain.models import ErrorCode, SourceResult, SourceStatus


def error_result(name: str, retrieved_at: datetime, code: ErrorCode) -> SourceResult:
    return SourceResult(
        name=name,
        status=SourceStatus.ERROR,
        retrieved_at=retrieved_at,
        error_code=code,
    )
