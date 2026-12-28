"""VirusTotal passive reputation connector (API v3).

Only the read endpoints are used: GET reports that already exist. The connector
never submits a URL for scanning and never uploads a file, so querying an IOC
does not make VirusTotal contact it or share it as a new submission.
"""

import base64
from collections import deque
from collections.abc import Callable
from datetime import datetime, timezone
import math
import re
import time
from typing import Any

import httpx

from ti_mcp.config import VirusTotalSettings
from ti_mcp.connectors.base import error_result
from ti_mcp.connectors.http import SourceError, request_json
from ti_mcp.domain.models import ErrorCode, Indicator, IndicatorType, SourceResult, SourceStatus

_GUI_BASE_URL = "https://www.virustotal.com/gui"
# Object ids are hashes, IPs or domains: anything else is not trusted as a reference.
_SAFE_OBJECT_ID = re.compile(r"^[A-Za-z0-9.:\-]{1,255}$")
_MAX_TAGS = 25
_MAX_TEXT = 100
# Engine outcomes that count as a verdict; "timeout", "failure" and "type-unsupported" do not.
_VERDICT_KEYS = ("malicious", "suspicious", "undetected", "harmless")


class _SlidingWindowLimiter:
    """Refuse a request instead of queuing it once the per-minute quota is spent.

    Waiting would usually exceed the per-source time limit anyway, and a refused
    request keeps the daily quota for indicators that are actually looked up.
    """

    def __init__(self, per_minute: int, clock: Callable[[], float] = time.monotonic) -> None:
        self._per_minute = per_minute
        self._clock = clock
        self._sent: deque[float] = deque()

    def try_acquire(self) -> int | None:
        """Take a slot and return None, or return the seconds until one is free."""
        if self._per_minute == 0:
            return None
        now = self._clock()
        while self._sent and now - self._sent[0] >= 60:
            self._sent.popleft()
        if len(self._sent) >= self._per_minute:
            return math.ceil(60 - (now - self._sent[0]))
        self._sent.append(now)
        return None


class VirusTotalConnector:
    name = "virustotal"

    def __init__(
        self,
        settings: VirusTotalSettings,
        client: httpx.AsyncClient,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings
        self._client = client
        self.cache_key = f"{self.name}:t{settings.malicious_threshold}"
        self._limiter = _SlidingWindowLimiter(settings.requests_per_minute, clock)

    async def lookup(self, indicator: Indicator) -> SourceResult:
        retrieved_at = datetime.now(timezone.utc)
        if not self._settings.api_key:
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_UNAVAILABLE)
        wait = self._limiter.try_acquire()
        if wait is not None:
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_RATE_LIMITED, wait)

        collection, gui_kind = _COLLECTIONS[indicator.type]
        endpoint = f"{self._settings.base_url}/{collection}/{_object_id(indicator)}"
        try:
            payload = await request_json(
                self._client,
                "GET",
                endpoint,
                headers={"x-apikey": self._settings.api_key},
                timeout=self._settings.timeout_seconds,
            )
        except SourceError as exc:
            return error_result(self.name, retrieved_at, exc.code, exc.retry_after_seconds)
        if payload is None:
            return SourceResult(
                name=self.name,
                status=SourceStatus.OK,
                retrieved_at=retrieved_at,
                note="Indicator unknown to VirusTotal",
            )
        return self._map_response(payload, gui_kind, indicator.type, retrieved_at)

    def _map_response(
        self,
        payload: dict[str, Any],
        gui_kind: str,
        indicator_type: IndicatorType,
        retrieved_at: datetime,
    ) -> SourceResult:
        data = payload.get("data")
        data = data if isinstance(data, dict) else {}
        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_UNAVAILABLE)

        stats = attributes.get("last_analysis_stats")
        stats = stats if isinstance(stats, dict) else {}
        counts = {key: _count(stats.get(key)) for key in _VERDICT_KEYS}
        engines = sum(counts.values())
        malicious, suspicious = counts["malicious"], counts["suspicious"]
        threshold = self._settings.malicious_threshold

        if engines == 0:
            is_malicious, verdict = None, "no engine verdict available"
        elif malicious >= threshold:
            is_malicious, verdict = True, "malicious"
        elif malicious == 0 and suspicious == 0:
            is_malicious, verdict = False, "no engine flags it"
        else:
            # A few detections are a weak signal, often false positives: no verdict either way.
            is_malicious, verdict = None, f"below the threshold of {threshold} malicious engine(s)"

        object_id = data.get("id")
        reference = (
            f"{_GUI_BASE_URL}/{gui_kind}/{object_id}"
            if isinstance(object_id, str) and _SAFE_OBJECT_ID.match(object_id)
            else None
        )
        return SourceResult(
            name=self.name,
            status=SourceStatus.OK,
            source_reference=reference,
            first_seen=_unix_time(attributes.get("first_submission_date")),
            last_seen=_unix_time(attributes.get("last_analysis_date")),
            retrieved_at=retrieved_at,
            source_confidence=round(malicious / engines, 3) if engines else None,
            tags=_tags(attributes),
            is_malicious=is_malicious,
            suspicious=is_malicious is None and engines > 0,
            note=_note(attributes, counts, engines, verdict, indicator_type),
        )


_COLLECTIONS: dict[IndicatorType, tuple[str, str]] = {
    IndicatorType.IPV4: ("ip_addresses", "ip-address"),
    IndicatorType.IPV6: ("ip_addresses", "ip-address"),
    IndicatorType.DOMAIN: ("domains", "domain"),
    IndicatorType.URL: ("urls", "url"),
    IndicatorType.SHA256: ("files", "file"),
}


def _object_id(indicator: Indicator) -> str:
    if indicator.type == IndicatorType.URL:
        # VirusTotal identifies a URL by its unpadded URL-safe base64 form.
        return base64.urlsafe_b64encode(indicator.value.encode()).decode().rstrip("=")
    return indicator.value


def _count(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _unix_time(value: object) -> datetime | None:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _tags(attributes: dict[str, Any]) -> list[str]:
    tags: set[str] = set(_strings(attributes.get("tags")))
    classification = attributes.get("popular_threat_classification")
    if isinstance(classification, dict):
        tags.update(_strings([classification.get("suggested_threat_label")]))
        for key in ("popular_threat_category", "popular_threat_name"):
            entries = classification.get(key)
            if isinstance(entries, list):
                tags.update(
                    _strings([entry.get("value") for entry in entries if isinstance(entry, dict)])
                )
    return sorted(tags)[:_MAX_TAGS]


def _note(
    attributes: dict[str, Any],
    counts: dict[str, int],
    engines: int,
    verdict: str,
    indicator_type: IndicatorType,
) -> str:
    parts = [
        f"{counts['malicious']}/{engines} engine(s) malicious, "
        f"{counts['suspicious']} suspicious: {verdict}"
    ]
    reputation = attributes.get("reputation")
    if isinstance(reputation, int) and not isinstance(reputation, bool):
        parts.append(f"community reputation {reputation}")
    if indicator_type in (IndicatorType.IPV4, IndicatorType.IPV6):
        owner, country = _short(attributes.get("as_owner")), _short(attributes.get("country"))
        if owner:
            parts.append(f"AS owner {owner}")
        if country:
            parts.append(f"country {country}")
    return "; ".join(parts)


def _strings(values: object) -> list[str]:
    if not isinstance(values, list):
        return []
    return [value[:_MAX_TEXT] for value in values if isinstance(value, str) and value.strip()]


def _short(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()[:_MAX_TEXT]
