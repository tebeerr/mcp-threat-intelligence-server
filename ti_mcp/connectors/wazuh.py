"""Read-only access to Wazuh alerts through the Wazuh indexer search API.

Alerts live in the indexer (port 9200), not in the Wazuh server API (55000).
Only `_search` is ever called; pair it with an account limited to read access
on the alert indices (see docs/wazuh-lab.md).
"""

import ssl
from typing import Any
from urllib.parse import quote

import httpx

from ti_mcp.config import WazuhSettings
from ti_mcp.domain.errors import ServiceError
from ti_mcp.domain.extraction import (
    EVIDENCE_FIELDS,
    FREE_TEXT_FIELDS,
    STRUCTURED_FIELDS,
    SYSMON_HASHES_FIELD,
)
from ti_mcp.domain.models import ErrorCode, Indicator, IndicatorType

# Listing never needs raw logs: they stay out of the response, and out of the LLM.
_SUMMARY_FIELDS = ["id", "timestamp", "rule", "agent.id", "agent.name"]


_NEWEST_FIRST: dict[str, Any] = {"timestamp": {"order": "desc"}}


def _recent(min_level: int, since_hours: int) -> list[dict[str, Any]]:
    return [
        {"range": {"rule.level": {"gte": min_level}}},
        {"range": {"timestamp": {"gte": f"now-{since_hours}h"}}},
    ]


def _indicator_clauses(indicator: Indicator) -> list[dict[str, Any]]:
    """Broad match: Wazuh maps every string to `keyword`, except the `full_log` text."""
    value = indicator.value
    escaped = "".join(f"\\{char}" if char in "\\*?" else char for char in value)
    clauses: list[dict[str, Any]] = []
    for field in STRUCTURED_FIELDS:
        if indicator.type in (IndicatorType.IPV4, IndicatorType.IPV6):
            clauses.append({"term": {field: {"value": value}}})
        elif indicator.type == IndicatorType.URL:
            # A stored URL can carry a query string, which extraction removes.
            clauses.append({"prefix": {field: {"value": value, "case_insensitive": True}}})
        else:
            clauses.append({"term": {field: {"value": value, "case_insensitive": True}}})
    for field in (SYSMON_HASHES_FIELD, *FREE_TEXT_FIELDS):
        if field == "full_log":
            clauses.append({"match_phrase": {field: value}})
        else:
            clauses.append(
                {"wildcard": {field: {"value": f"*{escaped}*", "case_insensitive": True}}}
            )
    return clauses


class WazuhIndexerConnector:
    name = "wazuh_indexer"

    def __init__(self, settings: WazuhSettings, client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._client = client

    async def list_alerts(
        self, limit: int, min_level: int, since_hours: int
    ) -> list[dict[str, Any]]:
        return await self._search({
            "size": limit,
            "sort": [_NEWEST_FIRST],
            "_source": _SUMMARY_FIELDS,
            "query": {"bool": {"filter": _recent(min_level, since_hours)}},
        })

    async def recent_evidence(
        self, limit: int, min_level: int, since_hours: int, most_severe_first: bool = False
    ) -> list[dict[str, Any]]:
        severity: list[dict[str, Any]] = (
            [{"rule.level": {"order": "desc"}}] if most_severe_first else []
        )
        return await self._search({
            "size": limit,
            "sort": [*severity, _NEWEST_FIRST],
            "_source": [*_SUMMARY_FIELDS, *EVIDENCE_FIELDS],
            "query": {"bool": {"filter": _recent(min_level, since_hours)}},
        })

    async def search_indicator(
        self, indicator: Indicator, limit: int, since_hours: int
    ) -> list[dict[str, Any]]:
        return await self._search({
            "size": limit,
            "sort": [_NEWEST_FIRST],
            "_source": [*_SUMMARY_FIELDS, *EVIDENCE_FIELDS],
            "query": {
                "bool": {
                    "filter": _recent(0, since_hours),
                    "should": _indicator_clauses(indicator),
                    "minimum_should_match": 1,
                }
            },
        })

    async def get_alert(self, alert_id: str) -> dict[str, Any]:
        hits = await self._search({"size": 1, "query": {"term": {"id": alert_id}}})
        if not hits:
            raise ServiceError(ErrorCode.ALERT_NOT_FOUND, "No Wazuh alert has this id")
        return hits[0]

    async def _search(self, body: dict[str, Any]) -> list[dict[str, Any]]:
        settings = self._settings
        if not (settings.indexer_url and settings.username and settings.password):
            raise ServiceError(
                ErrorCode.SOURCE_UNAVAILABLE,
                "Wazuh is not configured: set WAZUH_INDEXER_URL, WAZUH_USERNAME, WAZUH_PASSWORD",
            )

        client = self._client or self._new_client()
        should_close = self._client is None
        url = f"{settings.indexer_url}/{quote(settings.alert_index, safe='*-,')}/_search"
        try:
            response = await client.post(
                url,
                json=body,
                auth=(settings.username, settings.password),
            )
            if response.status_code in (401, 403):
                raise ServiceError(
                    ErrorCode.SOURCE_UNAVAILABLE, "Wazuh indexer rejected the credentials"
                )
            if response.status_code == 429:
                raise ServiceError(ErrorCode.SOURCE_RATE_LIMITED, "Wazuh indexer is rate limiting")
            response.raise_for_status()
            payload = response.json()
        except httpx.TimeoutException as exc:
            raise ServiceError(ErrorCode.SOURCE_TIMEOUT, "Wazuh indexer timed out") from exc
        except (httpx.HTTPError, ValueError, ssl.SSLError) as exc:
            raise ServiceError(
                ErrorCode.SOURCE_UNAVAILABLE, "Wazuh indexer is unavailable"
            ) from exc
        finally:
            if should_close:
                await client.aclose()

        hits = payload.get("hits") if isinstance(payload, dict) else None
        hits = hits.get("hits") if isinstance(hits, dict) else None
        if not isinstance(hits, list):
            raise ServiceError(ErrorCode.SOURCE_UNAVAILABLE, "Unexpected Wazuh indexer response")
        return [
            hit["_source"]
            for hit in hits
            if isinstance(hit, dict) and isinstance(hit.get("_source"), dict)
        ]

    def _new_client(self) -> httpx.AsyncClient:
        settings = self._settings
        try:
            # Lab indexers use a private CA: trust it explicitly, never disable TLS checks.
            verify: ssl.SSLContext | bool = (
                ssl.create_default_context(cafile=settings.ca_bundle)
                if settings.ca_bundle
                else True
            )
        except (OSError, ssl.SSLError) as exc:
            raise ServiceError(
                ErrorCode.SOURCE_UNAVAILABLE, "WAZUH_CA_BUNDLE could not be loaded"
            ) from exc
        return httpx.AsyncClient(
            timeout=settings.timeout_seconds,
            follow_redirects=False,
            verify=verify,
        )
