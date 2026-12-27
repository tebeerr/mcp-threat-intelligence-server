"""VirusTotal passive reputation connector (API v3).

Only the read endpoints are used: GET reports that already exist. The connector
never submits a URL for scanning and never uploads a file, so querying an IOC
does not make VirusTotal contact it or share it as a new submission.
"""

import base64
from collections import deque
from datetime import datetime, timezone
import re
import time
from typing import Any, Callable

import httpx

from ti_mcp.config import Settings
from ti_mcp.connectors.base import error_result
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

    def try_acquire(self) -> bool:
        if self._per_minute == 0:
            return True
        now = self._clock()
        while self._sent and now - self._sent[0] >= 60:
            self._sent.popleft()
        if len(self._sent) >= self._per_minute:
            return False
        self._sent.append(now)
        return True


class VirusTotalConnector:
    name = "virustotal"

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings
        self._client = client
        self._limiter = _SlidingWindowLimiter(settings.virustotal_requests_per_minute, clock)

    async def lookup(self, indicator: Indicator) -> SourceResult:
        retrieved_at = datetime.now(timezone.utc)
        if not self._settings.virustotal_api_key:
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_UNAVAILABLE)
        if not self._limiter.try_acquire():
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_RATE_LIMITED)

        collection, gui_kind = _COLLECTIONS[indicator.type]
        endpoint = f"{self._settings.virustotal_base_url}/{collection}/{_object_id(indicator)}"
        client = self._client or httpx.AsyncClient(
            timeout=self._settings.virustotal_timeout_seconds,
            follow_redirects=False,
        )
        should_close = self._client is None

        try:
            response = await client.get(
                endpoint,
                headers={"x-apikey": self._settings.virustotal_api_key, "Accept": "application/json"},
            )
            if response.status_code == 429:
                return error_result(self.name, retrieved_at, ErrorCode.SOURCE_RATE_LIMITED)
            if response.status_code == 404:
                return SourceResult(
                    name=self.name,
                    status=SourceStatus.OK,
                    retrieved_at=retrieved_at,
                    is_malicious=False,
                    note="Indicator unknown to VirusTotal",
                )
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, dict):
                return error_result(self.name, retrieved_at, ErrorCode.SOURCE_UNAVAILABLE)
            return self._map_response(payload, gui_kind, indicator.type, retrieved_at)
        except httpx.TimeoutException:
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_TIMEOUT)
        except (httpx.HTTPError, ValueError):
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_UNAVAILABLE)
        finally:
            if should_close:
                await client.aclose()

    def _map_response(
        self,
        payload: dict[str, Any],
        gui_kind: str,
        indicator_type: IndicatorType,
        retrieved_at: datetime,
    ) -> SourceResult:
        data = payload.get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        if not isinstance(attributes, dict):
            return error_result(self.name, retrieved_at, ErrorCode.SOURCE_UNAVAILABLE)

        stats = attributes.get("last_analysis_stats")
        stats = stats if isinstance(stats, dict) else {}
        counts = {key: _count(stats.get(key)) for key in _VERDICT_KEYS}
        engines = sum(counts.values())
        malicious, suspicious = counts["malicious"], counts["suspicious"]
        threshold = self._settings.virustotal_malicious_threshold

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
