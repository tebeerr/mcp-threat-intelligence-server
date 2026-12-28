"""One test per defect found in the 2026-12-28 audit."""

from datetime import datetime, timezone
import io
import json
import logging
import os
import sqlite3

import httpx
import pytest

from tests.fixtures import STIX_BUNDLE
from ti_mcp.config import (
    OTXSettings,
    Settings,
    VirusTotalSettings,
    WazuhSettings,
    _JsonLogFormatter,
    load_settings_or_exit,
)
from ti_mcp.connectors.attack import AttackCatalog
from ti_mcp.connectors.otx import OTXConnector
from ti_mcp.connectors.virustotal import VirusTotalConnector
from ti_mcp.connectors.wazuh import WazuhIndexerConnector
from ti_mcp.domain.alerts import AlertAnalysisService
from ti_mcp.domain.analysis import AnalysisService
from ti_mcp.domain.errors import ServiceError
from ti_mcp.domain.extraction import extract_indicators
from ti_mcp.domain.models import SourceResult, SourceStatus
from ti_mcp.domain.validation import IndicatorValidationError, validate_indicator
from ti_mcp.server import build_connectors, create_server, warn_about_quota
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
    settings = VirusTotalSettings(api_key="k", malicious_threshold=threshold)
    return VirusTotalConnector(settings, client(200, body))


async def test_weak_detections_are_not_low_risk():
    service = AnalysisService([Clean(), virustotal(malicious=2, harmless=60)])
    report = await service.analyze("threat.example")
    assert report.risk.rule == "R4"
    assert report.uncertainty.level == "elevated"


async def test_unknown_everywhere_is_not_low_risk():
    connector = VirusTotalConnector(VirusTotalSettings(api_key="k"), client(404, {}))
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
    settings = WazuhSettings(indexer_url="https://w:9200", username="u", password="p")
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
        Settings(otx=OTXSettings(api_key="k"), cache_ttl_seconds=0), client(200, {})
    )
    assert [connector.name for connector in connectors] == ["alienvault_otx"]
    assert missing == ("urlhaus", "virustotal")


async def test_no_configured_source_is_reported_as_partial():
    report = await AnalysisService([], not_configured=("urlhaus",)).analyze("threat.example")
    assert (report.status, report.risk.rule) == ("partial", "R4")
    assert "No source is configured" in report.summary
    assert "Source not configured: urlhaus" in report.limits


async def test_quota_refusal_says_when_to_retry_and_the_retry_completes(tmp_path):
    now = [0.0]
    body = {"data": {"id": "x", "attributes": {"last_analysis_stats": {"harmless": 60}}}}
    settings = VirusTotalSettings(api_key="k", requests_per_minute=1)
    connector = VirusTotalConnector(settings, client(200, body), clock=lambda: now[0])
    cached = CachedConnector(connector, SQLiteCache(tmp_path / "cache.sqlite3", 3600))
    alert = {"id": "1", "data": {"url": ["http://a.example/", "http://b.example/"]}}
    service = AlertAnalysisService(OneAlert(alert), AnalysisService([cached]), concurrency=1)

    now[0] = 10.5
    first = await service.analyze_alert("1")
    now[0] = 20.0
    refused = await service.analyze_alert("1")
    now[0] = 71.0
    complete = await service.analyze_alert("1")

    assert "call again in 60 s" in first.summary
    assert refused.indicators[1].report.sources[0].retry_after_seconds == 51
    assert (complete.status, complete.risk.level.value) == ("ok", "low")
    assert "call again" not in complete.summary


@pytest.mark.parametrize(
    ("header", "expected"), [("30", 30), ("Wed, 21 Oct 2026 07:28:00 GMT", None), ("-1", None)]
)
async def test_provider_retry_after_is_reported(header, expected):
    transport = httpx.MockTransport(
        lambda request: httpx.Response(429, headers={"Retry-After": header})
    )
    connector = OTXConnector(OTXSettings(api_key="k"), httpx.AsyncClient(transport=transport))
    result = await connector.lookup(validate_indicator("threat.example"))
    assert result.retry_after_seconds == expected


@pytest.mark.parametrize(("quota", "warned"), [(4, True), (10, False), (0, False)])
def test_quota_mismatch_is_logged(caplog, quota, warned):
    warn_about_quota(
        Settings(virustotal=VirusTotalSettings(api_key="k", requests_per_minute=quota))
    )
    assert bool(caplog.records) is warned


@pytest.mark.parametrize(
    ("name", "value"), [("MAX_ALERT_INDICATORS", "0"), ("WAZUH_INDEXER_URL", "http://w")]
)
def test_bad_settings_exit_with_one_line(monkeypatch, capsys, name, value):
    monkeypatch.setattr("ti_mcp.config.load_env_file", lambda: None)
    monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit) as error:
        load_settings_or_exit()
    assert error.value.code == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err.startswith(f"Configuration error: {name}")
    assert output.err.count("\n") == 1


async def test_attack_data_is_reloaded_and_a_broken_file_is_ignored(tmp_path):
    path = tmp_path / "attack.json"
    text = json.dumps(STIX_BUNDLE)

    def write(content, mtime):
        path.write_text(content, encoding="utf-8")
        os.utime(path, (mtime, mtime))

    catalog = AttackCatalog(path)
    write(text, 1000)
    assert (await catalog.get("T1059.001")).name == "PowerShell"
    write(text.replace("PowerShell", "Renamed"), 2000)
    assert (await catalog.get("T1059.001")).name == "Renamed"
    write("not json", 3000)
    assert (await catalog.get("T1059.001")).name == "Renamed"
    path.unlink()
    assert (await catalog.get("T1059.001")).name == "Renamed"


def test_nat64_addresses_follow_the_embedded_ipv4():
    for value in ("64:ff9b::a00:1", "http://[64:ff9b::c0a8:1]/"):
        with pytest.raises(IndicatorValidationError):
            validate_indicator(value)
    assert validate_indicator("64:ff9b::808:808").value == "64:ff9b::808:808"


def test_cache_rows_from_an_older_version_are_dropped(tmp_path):
    path = tmp_path / "cache.sqlite3"
    cache = SQLiteCache(path, 3600)
    indicator = validate_indicator("threat.example")
    result = SourceResult(
        name="any", status=SourceStatus.OK, retrieved_at=datetime.now(timezone.utc)
    )
    cache.put("any", indicator, result)
    assert cache.get("any", indicator) is not None
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA user_version = 0")
    connection.close()
    assert cache.get("any", indicator) is None


async def test_shared_http_client_is_closed_with_the_server():
    http_client = client(200, {})
    server = create_server(AnalysisService([Clean()]), http_client=http_client)
    async with server._mcp_server.lifespan(server._mcp_server):
        assert not http_client.is_closed
    assert http_client.is_closed
