"""One test per defect found in the 2026-12-28 audit."""

from datetime import datetime, timezone
import io
import logging

import httpx
import pytest

from ti_mcp.config import Settings, _JsonLogFormatter
from ti_mcp.connectors.virustotal import VirusTotalConnector
from ti_mcp.connectors.wazuh import WazuhIndexerConnector
from ti_mcp.domain.alerts import AlertAnalysisService
from ti_mcp.domain.analysis import AnalysisService
from ti_mcp.domain.errors import ServiceError
from ti_mcp.domain.extraction import extract_indicators
from ti_mcp.domain.models import SourceResult, SourceStatus
from ti_mcp.domain.validation import IndicatorValidationError, validate_indicator
from ti_mcp.server import build_connectors
from ti_mcp.storage.cache import CachedConnector, SQLiteCache


class Clean:
    name = "clean"

    async def lookup(self, indicator):
        return SourceResult(
            name=self.name,
            status=SourceStatus.OK,
            retrieved_at=datetime.now(timezone.utc),
            is_malicious=False,
        )


class OneAlert:
    def __init__(self, alert):
        self.alert = alert

    async def get_alert(self, alert_id):
        return self.alert


def client(status, body):
    return httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(status, json=body))
    )


def virustotal(threshold=3, **stats):
    body = {"data": {"id": "x", "attributes": {"last_analysis_stats": stats}}}
    settings = Settings(virustotal_api_key="k", virustotal_malicious_threshold=threshold)
    return VirusTotalConnector(settings, client(200, body))


async def test_weak_detections_are_not_low_risk():
    service = AnalysisService([Clean(), virustotal(malicious=2, harmless=60)])
    report = await service.analyze("threat.example")
    assert report.risk.rule == "R4"
    assert report.uncertainty.level == "elevated"


async def test_unknown_everywhere_is_not_low_risk():
    connector = VirusTotalConnector(Settings(virustotal_api_key="k"), client(404, {}))
    assert (await AnalysisService([connector]).analyze("a" * 64)).risk.rule == "R4"


async def test_indicators_over_the_limit_prevent_low_risk():
    alert = {"id": "1", "data": {"url": [f"http://benign{n}.com/" for n in range(3)]}}
    service = AlertAnalysisService(OneAlert(alert), AnalysisService([Clean()]), max_indicators=2)
    report = await service.analyze_alert("1")
    assert report.not_analyzed == 1
    assert report.risk.rule == "R4"


def test_url_queries_and_browser_versions_are_not_extracted():
    log = '"GET / HTTP/1.1" "https://shop.example.com/reset?token=SECRET#x" "Chrome/120.0.0.0"'
    extracted, _ = extract_indicators({"full_log": log})
    assert [item.indicator.value for item in extracted] == ["https://shop.example.com/reset"]


@pytest.mark.parametrize("value", ["mycompany.com", "dc01.ad.MyCompany.com", "https://a.mycompany.com/"])
def test_configured_internal_domains_are_rejected(value):
    with pytest.raises(IndicatorValidationError):
        validate_indicator(value, internal_domains=frozenset({"mycompany.com"}))
    validate_indicator("notmycompany.com", internal_domains=frozenset({"mycompany.com"}))


def test_tags_are_bounded_for_every_source():
    result = SourceResult(
        name="any",
        status=SourceStatus.OK,
        retrieved_at=datetime.now(timezone.utc),
        tags=["x" * 5000] * 500,
    )
    assert len(result.tags) == 25
    assert max(map(len, result.tags)) == 100


async def test_threshold_change_does_not_reuse_the_cached_verdict(tmp_path):
    cache = SQLiteCache(tmp_path / "cache.sqlite3", 3600)
    indicator = validate_indicator("threat.example")
    first = CachedConnector(virustotal(3, malicious=2), cache)
    second = CachedConnector(virustotal(1, malicious=2), cache)
    assert (await first.lookup(indicator)).is_malicious is None
    assert (await second.lookup(indicator)).is_malicious is True


@pytest.mark.parametrize("body", [{"hits": None}, {"hits": []}])
async def test_malformed_indexer_answer_is_classified(body):
    settings = Settings(wazuh_indexer_url="https://w:9200", wazuh_username="u", wazuh_password="p")
    with pytest.raises(ServiceError) as error:
        await WazuhIndexerConnector(settings, client(200, body)).get_alert("1")
    assert error.value.code == "SOURCE_UNAVAILABLE"


def test_log_has_the_location_but_not_the_exception_text():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(_JsonLogFormatter())
    logger = logging.Logger("isolated")
    logger.addHandler(handler)
    try:
        raise RuntimeError("https://threat.example/secret")
    except RuntimeError:
        logger.exception("tool_failed")
    assert "test_audit_regressions.py:" in stream.getvalue()
    assert "secret" not in stream.getvalue()


def test_only_configured_sources_are_queried():
    connectors, missing = build_connectors(
        Settings(otx_api_key="k", cache_ttl_seconds=0), client(200, {})
    )
    assert [connector.name for connector in connectors] == ["alienvault_otx"]
    assert missing == ("urlhaus", "virustotal")
