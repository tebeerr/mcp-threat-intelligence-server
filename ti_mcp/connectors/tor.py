"""Tor exit check against the Tor Project's bulk exit list.

The whole list is downloaded and searched here, so the indicator itself is
never sent anywhere. Being an exit is context, not a malicious verdict.
"""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import time

import httpx

from ti_mcp.config import TorSettings
from ti_mcp.connectors.base import error_result
from ti_mcp.connectors.http import SourceError, request_text
from ti_mcp.domain.models import (
    ErrorCode,
    HostFacts,
    Indicator,
    IndicatorType,
    SourceResult,
    SourceStatus,
)

_FAILURE_PAUSE_SECONDS = 60.0


@dataclass(frozen=True)
class _ExitList:
    addresses: frozenset[str]
    retrieved_at: datetime
    expires_at: float


@dataclass(frozen=True)
class _Failure:
    code: ErrorCode
    expires_at: float


class TorExitConnector:
    name = "tor_exit_list"

    def __init__(
        self,
        settings: TorSettings,
        client: httpx.AsyncClient,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings
        self._client = client
        self._clock = clock
        self._state: _ExitList | _Failure | None = None
        self._lock = asyncio.Lock()

    async def lookup(self, indicator: Indicator) -> SourceResult:
        async with self._lock:
            from_cache = self._state is not None and self._clock() < self._state.expires_at
            if self._state is None or not from_cache:
                self._state = await self._download()
            state = self._state
        if isinstance(state, _Failure):
            return error_result(self.name, datetime.now(timezone.utc), state.code)

        listed = indicator.value in state.addresses
        if not listed and indicator.type != IndicatorType.IPV4:
            # The list may not cover IPv6: absence says nothing.
            facts, note = None, "The exit list has no entry for this IPv6 address: no answer"
        else:
            facts = HostFacts(tor_exit=listed)
            note = "Current Tor exit" if listed else "Not a Tor exit at the time of the list"
        return SourceResult(
            name=self.name,
            status=SourceStatus.OK,
            source_reference=self._settings.list_url,
            retrieved_at=state.retrieved_at,
            facts=facts,
            note=note,
            from_cache=from_cache,
        )

    async def _download(self) -> _ExitList | _Failure:
        try:
            text = await request_text(
                self._client,
                self._settings.list_url,
                timeout=self._settings.timeout_seconds,
            )
        except SourceError as exc:
            return self._failure(exc.code)
        addresses = frozenset(
            address for line in text.splitlines() if (address := _address(line.strip()))
        )
        # An empty list is a broken download: it must not read as "not a Tor exit".
        if not addresses:
            return self._failure(ErrorCode.SOURCE_UNAVAILABLE)
        return _ExitList(
            addresses, datetime.now(timezone.utc), self._clock() + self._settings.ttl_seconds
        )

    def _failure(self, code: ErrorCode) -> _Failure:
        return _Failure(code, self._clock() + _FAILURE_PAUSE_SECONDS)


def _address(line: str) -> str | None:
    try:
        return str(ipaddress.ip_address(line))
    except ValueError:
        return None
