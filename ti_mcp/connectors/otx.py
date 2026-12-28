"""AlienVault OTX passive indicator lookup connector."""

from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx

from ti_mcp.config import OTXSettings
from ti_mcp.connectors.base import error_result
from ti_mcp.connectors.http import SourceError, request_json
from ti_mcp.domain.models import ErrorCode, Indicator, IndicatorType, SourceResult, SourceStatus
from ti_mcp.domain.timestamps import parse_timestamp

_BENIGN_VALIDATION_SOURCES = {"whitelist", "false_positive"}


class OTXConnector:
    name = "alienvault_otx"

    def __init__(self, settings: OTXSettings, client: httpx.AsyncClient) -> None:
        self._settings = settings
        self._client = client

    async def lookup(self, indicator: Indicator) -> SourceResult:
        retrieved_at = datetime.now(timezone.utc)
        if not self._settings.api_key:
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_UNAVAILABLE)

        type_path = {
            IndicatorType.IPV4: "IPv4",
            IndicatorType.IPV6: "IPv6",
            IndicatorType.DOMAIN: "domain",
            IndicatorType.URL: "url",
            IndicatorType.SHA256: "file",
        }[indicator.type]
        endpoint = (
            f"{self._settings.base_url}/indicators/{type_path}/"
            f"{quote(indicator.value, safe='')}/general"
        )
        try:
            payload = await request_json(
                self._client,
                "GET",
                endpoint,
                headers={"X-OTX-API-KEY": self._settings.api_key},
                timeout=self._settings.timeout_seconds,
            )
        except SourceError as exc:
            return error_result(self.name, retrieved_at, exc.code, exc.retry_after_seconds)
        if payload is None:
            return SourceResult(
                name=self.name,
                status=SourceStatus.OK,
                retrieved_at=retrieved_at,
                note="Indicator unknown to OTX",
            )
        return self._map_response(payload, retrieved_at)

    def _map_response(self, payload: dict[str, Any], retrieved_at: datetime) -> SourceResult:
        pulse_info = payload.get("pulse_info")
        if not isinstance(pulse_info, dict):
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_UNAVAILABLE)
        pulses = pulse_info.get("pulses", [])
        if not isinstance(pulses, list):
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_UNAVAILABLE)

        tags: set[str] = set()
        references: list[str] = []
        first_seen: list[datetime] = []
        last_seen: list[datetime] = []
        for pulse in pulses:
            if not isinstance(pulse, dict):
                continue
            pulse_id = pulse.get("id")
            if isinstance(pulse_id, str) and pulse_id:
                references.append(pulse_id)
            pulse_tags = pulse.get("tags", [])
            if isinstance(pulse_tags, list):
                tags.update(tag for tag in pulse_tags if isinstance(tag, str))
            for field, values in (("created", first_seen), ("modified", last_seen)):
                parsed = parse_timestamp(pulse.get(field))
                if parsed is not None:
                    values.append(parsed)

        # Popular benign infrastructure often appears in pulses as context, and
        # OTX flags it explicitly: a pulse there is not evidence of malice.
        whitelisted = self._is_whitelisted(payload)
        return SourceResult(
            name=self.name,
            status=SourceStatus.OK,
            source_reference=references[0] if references else None,
            first_seen=min(first_seen) if first_seen else None,
            last_seen=max(last_seen) if last_seen else None,
            retrieved_at=retrieved_at,
            tags=sorted(tags),
            is_malicious=False if whitelisted else (True if pulses else None),
            note="OTX marks this indicator as whitelisted or a known false positive"
            if whitelisted
            else None,
        )

    @staticmethod
    def _is_whitelisted(payload: dict[str, Any]) -> bool:
        validation = payload.get("validation")
        if not isinstance(validation, list):
            return False
        return any(
            isinstance(entry, dict) and entry.get("source") in _BENIGN_VALIDATION_SOURCES
            for entry in validation
        )
