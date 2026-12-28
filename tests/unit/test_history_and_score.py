"""Local history, explainable score, and rules R5 and R7."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from tests.fixtures import PUBLIC_IP
from tests.unit.test_hunting import Alerts, alert
from ti_mcp.config import Settings
from ti_mcp.domain.alerts import AlertAnalysisService
from ti_mcp.domain.analysis import AnalysisService
from ti_mcp.domain.errors import ServiceError
from ti_mcp.domain.hunting import AlertCorrelationService
from ti_mcp.domain.models import (
    ErrorCode,
    Indicator,
    IndicatorType,
    RiskLevel,
    SourceResult,
    SourceStatus,
)
from ti_mcp.storage.history import SQLiteHistory

NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=181)
IP = Indicator(type=IndicatorType.IPV4, value=PUBLIC_IP)
HASH = "ab" * 32


class Source:
    def __init__(self, name="urlhaus", malicious=True, **fields):
        self.name = name
        self.fields = {"status": SourceStatus.OK, "is_malicious": malicious, **fields}

    async def lookup(self, indicator):
        return SourceResult(name=self.name, retrieved_at=NOW, **self.fields)


class Machines:
    def __init__(self, count):
        self.count, self.calls = count, 0

    async def count_machines(self, indicator):
        self.calls += 1
        if self.count is None:
            raise ServiceError(ErrorCode.SOURCE_TIMEOUT, "down")
        return self.count


async def analyze(*sources, machines=None, value=PUBLIC_IP):
    counter = Machines(machines) if machines is not None else None
    return await AnalysisService(list(sources), machines=counter).analyze(value)


async def test_r5_lowers_the_risk_only_when_all_malicious_evidence_is_stale():
    stale = await analyze(Source(last_seen=OLD))
    both = await analyze(Source(last_seen=OLD), Source("alienvault_otx", last_seen=OLD))
    mixed = await analyze(Source(last_seen=OLD), Source("alienvault_otx", last_seen=NOW))
    undated = await analyze(Source())
    file_hash = await analyze(Source(last_seen=OLD), value=HASH)

    # Medium becomes indeterminate, never low: old evidence does not prove safety.
    assert (stale.risk.level, stale.risk.rule) == ("indeterminate", "R2")
    assert [(a.rule, a.from_level, a.to_level) for a in stale.risk.adjustments] == [
        ("R5", "medium", "indeterminate")
    ]
    assert both.risk.level == "medium"
    for report in (mixed, undated, file_hash):
        assert report.risk.adjustments == []


async def test_r7_raises_a_reported_indicator_seen_on_three_machines():
    wide = await analyze(Source(), machines=3)
    narrow = await analyze(Source(), machines=2)
    stale = await analyze(Source(last_seen=OLD), machines=3)

    assert (wide.risk.level, wide.machines_affected) == ("high", 3)
    assert wide.risk.adjustments[0].rule == "R7"
    assert narrow.risk.level == "medium"
    assert [a.rule for a in stale.risk.adjustments] == ["R5", "R7"]
    assert stale.risk.level == "medium"


async def test_spread_is_not_searched_or_counted_without_a_malicious_report():
    counter = Machines(50)
    report = await AnalysisService([Source(malicious=False)], machines=counter).analyze(PUBLIC_IP)

    assert counter.calls == 0
    assert (report.risk.level, report.machines_affected) == ("low", None)


async def test_failed_machine_count_raises_uncertainty_only():
    report = await AnalysisService([Source()], machines=Machines(None)).analyze(PUBLIC_IP)

    assert report.risk.level == "medium"
    assert report.uncertainty.level == "elevated"
    assert "Number of affected machines unknown" in report.uncertainty.reasons


async def test_machine_count_uses_distinct_agents():
    source = Alerts(*(alert(str(i), i, agent, srcip=PUBLIC_IP)
                      for i, agent in enumerate(["001", "001", "002", "003"])))
    assert await AlertCorrelationService(source).count_machines(IP) == 3


async def test_score_lists_every_contribution():
    report = await analyze(
        Source(last_seen=OLD),
        Source("virustotal", source_confidence=0.5),
        Source("alienvault_otx", malicious=False),
        machines=4,
    )

    assert [(c.name, c.points) for c in report.score.contributions] == [
        ("urlhaus", 35), ("urlhaus", -17), ("virustotal", 25), ("virustotal", 10),
        ("alienvault_otx", -10), ("wazuh", 15),
    ]
    assert report.score.value == 58


async def test_score_bounds_and_missing_verdicts():
    everything = [Source(), Source("alienvault_otx"), Source("virustotal", source_confidence=1.0)]
    assert (await analyze(*everything, machines=3)).score.value == 100
    assert (await analyze(Source(malicious=False))).score.value == 0
    assert (await analyze(Source(malicious=None))).score.value is None
    assert (await analyze(Source(malicious=None, suspicious=True))).score.value == 10


@pytest.mark.parametrize(
    ("critical", "malicious", "expected"),
    [({"host-001"}, True, 50), ({"001"}, True, 50), (set(), True, 35), ({"001"}, None, None)],
)
async def test_critical_machine_raises_the_alert_score_not_the_risk(critical, malicious, expected):
    service = AlertAnalysisService(
        Alerts(alert("1", srcip=PUBLIC_IP)),
        AnalysisService([Source(malicious=malicious)]),
        critical_agents=frozenset(critical),
    )
    item = (await service.triage(24, 5, 0)).alerts[0]

    assert item.score == expected
    assert item.risk.level == ("medium" if malicious else "indeterminate")


def test_history_counts_analyses_alerts_and_verdict_changes(tmp_path):
    history = SQLiteHistory(tmp_path / "data" / "history.sqlite3")

    assert history.record(IP, RiskLevel.LOW, True, "a1").is_new is True
    assert history.record(IP, RiskLevel.LOW, True, "a1").times_analyzed == 1
    history.record(IP, RiskLevel.INDETERMINATE, complete=False)
    history.record(IP, RiskLevel.HIGH, True, "a2")

    seen = history.get(IP)
    assert (seen.is_new, seen.times_analyzed, seen.alert_count) == (False, 4, 2)
    assert seen.last_risk == "high"
    assert [(c.from_risk, c.to_risk) for c in seen.verdict_changes] == [("low", "high")]
    assert history.get(Indicator(type=IndicatorType.DOMAIN, value="new.example")).is_new


def test_parallel_records_lose_nothing(tmp_path):
    history = SQLiteHistory(tmp_path / "history.sqlite3")
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda i: history.record(IP, RiskLevel.LOW, True, str(i)),
                                range(40)))

    assert sum(result.is_new for result in results) == 1
    assert (history.get(IP).times_analyzed, history.get(IP).alert_count) == (40, 40)


async def test_history_is_in_reports_and_a_storage_failure_does_not_block(tmp_path):
    history = SQLiteHistory(tmp_path / "history.sqlite3")
    service = AnalysisService([Source()], history=history)
    alerts = AlertAnalysisService(Alerts(alert("a1", srcip=PUBLIC_IP)), service)

    assert (await service.analyze(PUBLIC_IP)).history.is_new is True
    await alerts.triage(24, 1, 0)
    known = (await service.get_history(PUBLIC_IP)).history
    assert (known.times_analyzed, known.alert_count, known.last_risk) == (2, 1, "medium")

    blocked = AnalysisService([Source()], history=SQLiteHistory(tmp_path))
    report = await blocked.analyze(PUBLIC_IP)
    assert (report.history, report.risk.level) == (None, "medium")
    for unavailable in (blocked, AnalysisService([])):
        with pytest.raises(ServiceError):
            await unavailable.get_history(PUBLIC_IP)


def test_new_settings_are_read_from_the_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("TI_MCP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CRITICAL_AGENTS", "DC01, 004,")
    monkeypatch.setenv("HISTORY_ENABLED", "false")
    settings = Settings.from_env()

    assert settings.critical_agents == {"dc01", "004"}
    assert settings.history_enabled is False
    assert settings.history_path == tmp_path / "history.sqlite3"
