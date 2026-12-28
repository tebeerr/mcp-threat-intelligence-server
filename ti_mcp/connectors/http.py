"""Shared HTTP handling: one place maps transport failures to error codes."""

from typing import Any

import httpx

from ti_mcp.domain.models import ErrorCode


class SourceError(Exception):
    def __init__(self, code: ErrorCode, retry_after_seconds: int | None = None) -> None:
        super().__init__(code.value)
        self.code = code
        self.retry_after_seconds = retry_after_seconds


def _retry_after(response: httpx.Response) -> int | None:
    """Read the delay form of Retry-After; the HTTP date form is ignored."""
    value = response.headers.get("Retry-After", "").strip()
    return int(value) if value.isascii() and value.isdigit() and len(value) <= 6 else None


async def _request(
    client: httpx.AsyncClient, method: str, url: str, **kwargs: Any
) -> httpx.Response | None:
    """Return a successful response, or None on 404. Raise SourceError otherwise."""
    try:
        response = await client.request(method, url, **kwargs)
        if response.status_code == 404:
            return None
        if response.status_code == 429:
            raise SourceError(ErrorCode.SOURCE_RATE_LIMITED, _retry_after(response))
        if response.status_code in (401, 403):
            raise SourceError(ErrorCode.SOURCE_AUTH_FAILED)
        response.raise_for_status()
    except httpx.TimeoutException as exc:
        raise SourceError(ErrorCode.SOURCE_TIMEOUT) from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise SourceError(ErrorCode.SOURCE_UNAVAILABLE) from exc
    return response


async def request_json(
    client: httpx.AsyncClient, method: str, url: str, **kwargs: Any
) -> dict[str, Any] | None:
    """Return the JSON object, or None on 404. Raise SourceError otherwise."""
    response = await _request(client, method, url, **kwargs)
    if response is None:
        return None
    try:
        payload = response.json()
    except ValueError as exc:
        raise SourceError(ErrorCode.SOURCE_UNAVAILABLE) from exc
    if not isinstance(payload, dict):
        raise SourceError(ErrorCode.SOURCE_UNAVAILABLE)
    return payload


async def request_text(client: httpx.AsyncClient, url: str, **kwargs: Any) -> str:
    """Return the body of a GET as text. Raise SourceError on any failure, 404 included."""
    response = await _request(client, "GET", url, **kwargs)
    if response is None:
        raise SourceError(ErrorCode.SOURCE_UNAVAILABLE)
    return response.text
