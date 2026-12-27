import base64
from datetime import datetime, timezone

import httpx
import pytest

from ti_mcp.config import Settings
from ti_mcp.connectors.virustotal import VirusTotalConnector
from ti_mcp.domain.models import ErrorCode, Indicator, IndicatorType, SourceStatus


def settings(key="test-key", threshold=3, per_minute=0):
    return Settings(
        virustotal_api_key=key,
        virustotal_base_url="https://vt.example/api/v3",
        virustotal_malicious_threshold=threshold,
        virustotal_requests_per_minute=per_minute,
    )


def report(object_id, malicious=0, suspicious=0, undetected=60, harmless=10, **attributes):
    return {
        "data": {
            "id": object_id,
            "type": "object",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "undetected": undetected,
                    "harmless": harmless,
                    "timeout": 3,
                },
                **attributes,
            },
        }
    }


async def lookup(indicator, handler, **kwargs):
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        return await VirusTotalConnector(settings(**kwargs), client).lookup(indicator)


@pytest.mark.asyncio
async def test_file_lookup_maps_detections_and_threat_labels():
    requests = []
    sha256 = "a" * 64

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=report(
            sha256,
            malicious=40,
            suspicious=2,
            undetected=20,
            harmless=0,
            reputation=-50,
            tags=["peexe", "signed"],
            first_submission_date=1767225600,
            last_analysis_date=1767312000,
            popular_threat_classification={
                "suggested_threat_label": "trojan.emotet",
                "popular_threat_category": [{"value": "trojan", "count": 30}],
                "popular_threat_name": [{"value": "emotet", "count": 20}],
            },
        ))

    result = await lookup(Indicator(type=IndicatorType.SHA256, value=sha256), handler)

    assert requests[0].method == "GET"
    assert str(requests[0].url) == f"https://vt.example/api/v3/files/{sha256}"
    assert requests[0].headers["x-apikey"] == "test-key"
    assert result.status == SourceStatus.OK
    assert result.is_malicious is True
    assert result.source_confidence == round(40 / 62, 3)
    assert result.source_reference == f"https://www.virustotal.com/gui/file/{sha256}"
    assert result.tags == ["emotet", "peexe", "signed", "trojan", "trojan.emotet"]
    assert result.first_seen == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert result.last_seen == datetime(2026, 1, 2, tzinfo=timezone.utc)
    assert "40/62 engine(s) malicious" in result.note
    assert "community reputation -50" in result.note


@pytest.mark.asyncio
async def test_url_is_looked_up_by_unpadded_base64_id_without_submitting_it():
    url = "https://bad.example/path?q=1"
    expected_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=report("f" * 64, malicious=5))

    result = await lookup(Indicator(type=IndicatorType.URL, value=url), handler)

    assert requests[0].method == "GET"
    assert requests[0].url.path == f"/api/v3/urls/{expected_id}"
    assert "=" not in expected_id
    assert result.is_malicious is True
    assert result.source_reference == f"https://www.virustotal.com/gui/url/{'f' * 64}"


@pytest.mark.asyncio
async def test_ip_note_includes_network_context():
    def handler(request):
        assert request.url.path == "/api/v3/ip_addresses/203.0.113.10"
        return httpx.Response(200, json=report(
            "203.0.113.10", as_owner="Example Hosting", country="NL"
        ))

    result = await lookup(Indicator(type=IndicatorType.IPV4, value="203.0.113.10"), handler)

    assert result.is_malicious is False
    assert "AS owner Example Hosting" in result.note
    assert "country NL" in result.note


@pytest.mark.asyncio
async def test_detections_below_threshold_give_no_verdict():
    result = await lookup(
        Indicator(type=IndicatorType.DOMAIN, value="maybe.example"),
        lambda request: httpx.Response(200, json=report("maybe.example", malicious=2)),
        threshold=3,
    )

    assert result.status == SourceStatus.OK
    assert result.is_malicious is None
    assert "below the threshold of 3" in result.note


@pytest.mark.asyncio
async def test_suspicious_only_gives_no_verdict():
    result = await lookup(
        Indicator(type=IndicatorType.DOMAIN, value="maybe.example"),
        lambda request: httpx.Response(200, json=report("maybe.example", suspicious=1)),
    )

    assert result.is_malicious is None


@pytest.mark.asyncio
async def test_never_analyzed_object_gives_no_verdict():
    result = await lookup(
        Indicator(type=IndicatorType.DOMAIN, value="new.example"),
        lambda request: httpx.Response(200, json=report(
            "new.example", undetected=0, harmless=0
        )),
    )

    assert result.is_malicious is None
    assert result.source_confidence is None


@pytest.mark.asyncio
async def test_unknown_indicator_404_is_not_an_outage():
    result = await lookup(
        Indicator(type=IndicatorType.SHA256, value="b" * 64),
        lambda request: httpx.Response(404, json={"error": {"code": "NotFoundError"}}),
    )

    assert result.status == SourceStatus.OK
    assert result.is_malicious is False


@pytest.mark.asyncio
async def test_untrusted_object_id_is_not_used_as_reference():
    result = await lookup(
        Indicator(type=IndicatorType.DOMAIN, value="bad.example"),
        lambda request: httpx.Response(200, json=report("javascript:alert(1)//x y", malicious=9)),
    )

    assert result.source_reference is None


@pytest.mark.asyncio
async def test_missing_key_does_not_make_a_request():
    result = await lookup(
        Indicator(type=IndicatorType.IPV4, value="203.0.113.10"),
        lambda request: pytest.fail("unexpected outbound request"),
        key=None,
    )

    assert result.error_code == ErrorCode.SOURCE_UNAVAILABLE


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (httpx.Response(429, json={"error": {"code": "QuotaExceededError"}}),
         ErrorCode.SOURCE_RATE_LIMITED),
        (httpx.Response(401, text="provider details must not escape"),
         ErrorCode.SOURCE_UNAVAILABLE),
        (httpx.Response(503), ErrorCode.SOURCE_UNAVAILABLE),
        (httpx.Response(200, text="not json"), ErrorCode.SOURCE_UNAVAILABLE),
        (httpx.Response(200, json={"data": []}), ErrorCode.SOURCE_UNAVAILABLE),
    ],
)
async def test_failures_are_classified_and_sanitized(response, expected):
    result = await lookup(
        Indicator(type=IndicatorType.DOMAIN, value="bad.example"), lambda request: response
    )

    assert result.status == SourceStatus.ERROR
    assert result.error_code == expected
    assert "provider details" not in result.model_dump_json()


@pytest.mark.asyncio
async def test_timeout_is_classified_without_leaking_exception():
    def handler(request):
        raise httpx.ReadTimeout("sensitive request details")

    result = await lookup(Indicator(type=IndicatorType.IPV4, value="203.0.113.10"), handler)

    assert result.error_code == ErrorCode.SOURCE_TIMEOUT
    assert "sensitive" not in result.model_dump_json()


@pytest.mark.asyncio
async def test_local_quota_guard_refuses_without_calling_the_api():
    now = [1000.0]
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=report("bad.example"))

    indicator = Indicator(type=IndicatorType.DOMAIN, value="bad.example")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        connector = VirusTotalConnector(settings(per_minute=2), client, clock=lambda: now[0])
        first = await connector.lookup(indicator)
        second = await connector.lookup(indicator)
        third = await connector.lookup(indicator)
        now[0] += 60
        fourth = await connector.lookup(indicator)

    assert [r.status for r in (first, second, fourth)] == [SourceStatus.OK] * 3
    assert third.error_code == ErrorCode.SOURCE_RATE_LIMITED
    assert len(calls) == 3


def test_settings_read_virustotal_environment(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret-value")
    monkeypatch.setenv("VIRUSTOTAL_MALICIOUS_THRESHOLD", "5")
    monkeypatch.setenv("VIRUSTOTAL_REQUESTS_PER_MINUTE", "0")

    loaded = Settings.from_env()

    assert loaded.virustotal_api_key == "secret-value"
    assert loaded.virustotal_malicious_threshold == 5
    assert loaded.virustotal_requests_per_minute == 0
    assert "secret-value" not in repr(loaded)


@pytest.mark.parametrize(
    ("name", "value"),
    [("VIRUSTOTAL_MALICIOUS_THRESHOLD", "0"), ("VIRUSTOTAL_BASE_URL", "http://vt.example")],
)
def test_settings_reject_unsafe_virustotal_values(monkeypatch, name, value):
    monkeypatch.setenv(name, value)

    with pytest.raises(ValueError, match=name):
        Settings.from_env()
