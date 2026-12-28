"""Shodan InternetDB: exposed ports and known CVEs of an IP address, without a key.

This is context, never a verdict. Shodan scanned the address earlier: a lookup
reads that record and does not make anyone contact the address.
"""

from datetime import datetime, timezone
import re
from typing import Any

import httpx

from ti_mcp.config import InternetDBSettings
from ti_mcp.connectors.base import error_result
from ti_mcp.connectors.http import SourceError, request_json
from ti_mcp.domain.models import (
    ErrorCode,
    HostFacts,
    Indicator,
    IndicatorType,
    SourceResult,
    SourceStatus,
)

_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_HOSTNAME = re.compile(r"[A-Za-z0-9*._-]{1,253}")
_MAX_PORTS = 100
_MAX_CVES = 50
_MAX_HOSTNAMES = 20


class InternetDBConnector:
    name = "shodan_internetdb"

    def __init__(self, settings: InternetDBSettings, client: httpx.AsyncClient) -> None:
        self._settings = settings
        self._client = client

    async def lookup(self, indicator: Indicator) -> SourceResult:
        retrieved_at = datetime.now(timezone.utc)
        if indicator.type != IndicatorType.IPV4:
            return self._result(retrieved_at, "InternetDB is only queried for IPv4 addresses")
        try:
            payload = await request_json(
                self._client,
                "GET",
                f"{self._settings.base_url}/{indicator.value}",
                timeout=self._settings.timeout_seconds,
            )
        except SourceError as exc:
            return error_result(self.name, retrieved_at, exc.code, exc.retry_after_seconds)
        if payload is None:
            return self._result(retrieved_at, "No InternetDB record for this address")
        if payload.get("ip") != indicator.value:
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_UNAVAILABLE)
        return self._map_response(payload, retrieved_at)

    def _map_response(self, payload: dict[str, Any], retrieved_at: datetime) -> SourceResult:
        ports = sorted({
            port for port in _items(payload, "ports")
            if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536
        })
        cves = sorted(set(_matching(payload, "vulns", _CVE)), reverse=True)
        # Reverse DNS belongs to the owner of the address: only hostname characters pass.
        hostnames = sorted(set(_matching(payload, "hostnames", _HOSTNAME)))
        return SourceResult(
            name=self.name,
            status=SourceStatus.OK,
            source_reference=f"{self._settings.base_url}/{payload['ip']}",
            retrieved_at=retrieved_at,
            tags=[tag for tag in _items(payload, "tags") if isinstance(tag, str)],
            facts=HostFacts(
                open_ports=ports[:_MAX_PORTS],
                vulnerabilities=cves[:_MAX_CVES],
                hostnames=hostnames[:_MAX_HOSTNAMES],
            ),
            note=(
                f"{len(ports)} open port(s), {len(cves)} possible CVE(s) and {len(hostnames)} "
                "hostname(s) in total. CVEs can be inferred from versions, not verified"
            ),
        )

    def _result(self, retrieved_at: datetime, note: str) -> SourceResult:
        return SourceResult(
            name=self.name, status=SourceStatus.OK, retrieved_at=retrieved_at, note=note
        )


def _items(payload: dict[str, Any], key: str) -> list[Any]:
    value = payload.get(key)
    return value if isinstance(value, list) else []


def _matching(payload: dict[str, Any], key: str, pattern: re.Pattern[str]) -> list[str]:
    return [
        item for item in _items(payload, key)
        if isinstance(item, str) and pattern.fullmatch(item)
    ]
