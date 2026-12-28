"""Analyst feedback: no effect until a human confirms it, and never hides evidence."""

import sys

import pytest

from tests.fixtures import LAB_IP, PUBLIC_IP
from tests.unit.test_history_and_score import Machines, Source
from tests.unit.test_hunting import Alerts, alert
from ti_mcp import feedback_review
from ti_mcp.domain.alerts import AlertAnalysisService
from ti_mcp.domain.analysis import AnalysisService
from ti_mcp.domain.errors import ServiceError
from ti_mcp.domain.hunting import AlertCorrelationService
from ti_mcp.domain.models import FeedbackKind, Indicator, IndicatorType
from ti_mcp.domain.validation import IndicatorValidationError
from ti_mcp.server import create_server
from ti_mcp.storage.feedback import SQLiteFeedback

IP = Indicator(type=IndicatorType.IPV4, value=PUBLIC_IP)


@pytest.fixture
def store(tmp_path):
    return SQLiteFeedback(tmp_path / "data" / "feedback.sqlite3")


def answer(monkeypatch, *answers):
    replies = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt: next(replies))


async def test_pending_feedback_changes_nothing(store):
    service = AnalysisService([Source()], feedback=store)
    before = await service.analyze(PUBLIC_IP)

    request = await service.request_false_positive(PUBLIC_IP, "Our scanner")
    await service.request_allowlist(PUBLIC_IP, "Our scanner")
    after = await service.analyze(PUBLIC_IP)

    assert request.feedback.status == "pending"
    assert "ti-mcp-feedback" in request.next_step
    assert (after.risk, after.score, after.feedback) == (before.risk, before.score, [])


async def test_false_positive_sets_aside_only_the_sources_seen_by_the_analyst(store):
    machines = Machines(9)
    service = AnalysisService([Source()], feedback=store, machines=machines)
    request = await service.request_false_positive(PUBLIC_IP, "Shared hosting")
    assert request.feedback.dismissed_sources == ["urlhaus"]
    assert store.confirm(request.feedback.id)

    report = await service.analyze(PUBLIC_IP)
    assert (report.risk.level, report.risk.rule, machines.calls) == ("low", "R3", 0)
    assert "false positive" in report.risk.explanation
    assert report.sources[0].is_malicious is True
    assert report.score.value == 0
    assert len(report.feedback) == 1

    grown = AnalysisService([Source(), Source("virustotal")], feedback=store)
    report = await grown.analyze(PUBLIC_IP)
    assert (report.risk.level, report.risk.rule) == ("medium", "R2")


async def test_allowlist_gives_a_low_risk_and_keeps_the_evidence_visible(store):
    service = AnalysisService([Source(), Source("virustotal")], feedback=store)
    store.confirm((await service.request_allowlist(PUBLIC_IP, "Our VPN")).feedback.id)

    report = await service.analyze(PUBLIC_IP)
    assert (report.risk.level, report.risk.rule, report.score.value) == ("low", "ALLOWLIST", 0)
    assert all(source.is_malicious for source in report.sources)
    assert (await service.analyze("198.51.100.24")).risk.level == "high"

    alerts = AlertAnalysisService(Alerts(alert("1", srcip=PUBLIC_IP)), service)
    assert (await alerts.triage(24, 1, 0)).alerts[0].risk.level == "low"


async def test_allowlisted_indicator_no_longer_links_alerts(store):
    source = Alerts(alert("1", 0, "001", srcip=PUBLIC_IP), alert("2", 1, "002", srcip=PUBLIC_IP))
    hunting = AlertCorrelationService(source, feedback=store)
    entry = store.request(IP, FeedbackKind.ALLOWLIST, "DNS", [])
    assert (await hunting.group_alerts(24, 60, 0)).incident_count == 1

    store.confirm(entry.id)
    assert (await hunting.group_alerts(24, 60, 0)).incident_count == 0


@pytest.mark.parametrize(
    ("value", "reason"),
    [(LAB_IP, "ok"), (PUBLIC_IP, " "), (PUBLIC_IP, "a\x1b[2Jb"), (PUBLIC_IP, "x" * 301)],
)
async def test_invalid_requests_are_refused(store, value, reason):
    service = AnalysisService([Source()], feedback=store)
    for request in (service.request_allowlist, service.request_false_positive):
        with pytest.raises(IndicatorValidationError):
            await request(value, reason)
    assert store.all() == []


async def test_false_positive_needs_a_malicious_report(store):
    service = AnalysisService([Source(malicious=None)], feedback=store)
    with pytest.raises(IndicatorValidationError, match="No source reports"):
        await service.request_false_positive(PUBLIC_IP, "ok")


async def test_storage_failure_never_lowers_the_risk(tmp_path):
    service = AnalysisService([Source()], feedback=SQLiteFeedback(tmp_path))

    assert (await service.analyze(PUBLIC_IP)).risk.level == "medium"
    for broken in (service, AnalysisService([])):
        with pytest.raises(ServiceError):
            await broken.list_feedback()


def test_a_replaced_request_cannot_be_confirmed_under_the_old_id(store):
    first = store.request(IP, FeedbackKind.ALLOWLIST, "harmless reason", [])
    second = store.request(IP, FeedbackKind.ALLOWLIST, "other reason", [])

    assert first.id != second.id
    assert store.confirm(first.id) is False
    assert store.confirm(second.id) is True
    assert store.confirm(second.id) is False


def test_review_confirms_refuses_or_leaves_pending(store, monkeypatch, capsys):
    values = ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    indicators = [Indicator(type=IndicatorType.IPV4, value=value) for value in values]
    for indicator in indicators:
        store.request(indicator, FeedbackKind.ALLOWLIST, "test", [])
    answer(monkeypatch, "y", "n", "")

    feedback_review.review(store)

    assert [(e.indicator.value, e.status) for e in store.all()] == [
        ("192.0.2.1", "confirmed"), ("192.0.2.3", "pending")
    ]
    assert "192.0.2.2" in capsys.readouterr().out


def test_review_shows_hidden_characters():
    assert feedback_review._visible("a\u202eb") == "a\\u202eb"


def test_command_needs_a_terminal_and_can_list_and_remove(store, monkeypatch, capsys):
    monkeypatch.setenv("FEEDBACK_DB_PATH", str(store._path))
    entry = store.request(IP, FeedbackKind.ALLOWLIST, "test", [])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    with pytest.raises(SystemExit):
        feedback_review.main([])
    assert store.active(IP) == []

    store.confirm(entry.id)
    feedback_review.main(["--list"])
    assert PUBLIC_IP in capsys.readouterr().out
    feedback_review.main(["--remove", str(entry.id)])
    assert store.all() == []


async def test_no_mcp_tool_can_confirm(store):
    server = create_server(AnalysisService([Source()], feedback=store))
    for tool in ("mark_false_positive", "allowlist_indicator"):
        await server.call_tool(tool, {"value": PUBLIC_IP, "reason": "ok"})
    _, listed = await server.call_tool("list_analyst_feedback", {})

    assert {entry["status"] for entry in listed["result"]["feedback"]} == {"pending"}
    assert not any("confirm" in tool.name for tool in await server.list_tools())
