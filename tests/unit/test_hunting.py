"""Sightings, incidents, triage and malware families."""

from datetime import datetime, timezone
import json

import httpx
import pytest

from tests.fixtures import LAB_IP, PUBLIC_IP, SHA256, STIX_BUNDLE
from ti_mcp.config import WazuhSettings
from ti_mcp.connectors.attack import AttackCatalog
from ti_mcp.connectors.wazuh import WazuhIndexerConnector
from ti_mcp.domain.alerts import AlertAnalysisService
from ti_mcp.domain.analysis import AnalysisService
from ti_mcp.domain.hunting import AlertCorrelationService
from ti_mcp.domain.models import Indicator, IndicatorType, SourceResult, SourceStatus
from ti_mcp.domain.validation import IndicatorValidationError
from ti_mcp.server import create_server


def alert(id, minute=0, agent="001", level=5, techniques=(), **data):
    return {
        "id": id,
        "timestamp": f"2026-12-01T10:{minute:02d}:00.000+0000",
        "rule": {"id": "1", "level": level, "mitre": {"id": list(techniques)}},
        "agent": {"id": agent, "name": f"host-{agent}"},
        "data": data,
    }


class Alerts:
    def __init__(self, *alerts):
        self.alerts = list(alerts)
        self.calls = []

    async def search_indicator(self, indicator, limit, since_hours):
        self.calls.append(indicator)
        return self.alerts[:limit]

    async def recent_evidence(self, limit, min_level, since_hours, most_severe_first=False):
        self.calls.append((limit, min_level, since_hours, most_severe_first))
        return self.alerts[:limit]


class Verdicts:
    """Malicious for the listed values, with an Emotet tag; no verdict otherwise."""

    name = "stub"

    def __init__(self, *malicious):
        self.malicious = malicious

    async def lookup(self, indicator):
        bad = indicator.value in self.malicious
        return SourceResult(
            name=self.name,
            status=SourceStatus.OK,
            retrieved_at=datetime.now(timezone.utc),
            is_malicious=True if bad else None,
            tags=["emotet", "ps1", "cmd"] if bad else [],
        )


async def test_sightings_count_exact_matches_per_agent():
    source = Alerts(
        alert("3", 30, "002", srcip=PUBLIC_IP),
        alert("2", 20, "001", srcip=PUBLIC_IP, dstip=LAB_IP),
        alert("1", 10, "001", dstip=PUBLIC_IP),
        # The broad search can return a neighbour: it is not a sighting.
        alert("0", 0, "003", srcip="198.51.100.230"),
    )
    report = await AlertCorrelationService(source).find_sightings(PUBLIC_IP, 24)

    assert (report.alert_count, report.truncated) == (3, False)
    assert [(a.agent_id, a.alert_count) for a in report.agents] == [("001", 2), ("002", 1)]
    assert (report.first_seen.minute, report.last_seen.minute) == (10, 30)
    assert report.sightings[0].fields == ["data.srcip"]


async def test_sightings_ignore_url_queries_and_refuse_internal_values():
    source = Alerts(alert("1", url="https://bad.example/x?token=secret"))
    service = AlertCorrelationService(source)

    report = await service.find_sightings("https://bad.example/x?other=1", 24)
    assert report.alert_count == 1
    assert "secret" not in report.model_dump_json()
    with pytest.raises(IndicatorValidationError):
        await service.find_sightings(LAB_IP, 24)
    assert len(source.calls) == 1


async def group(*alerts, window=15):
    return await AlertCorrelationService(Alerts(*alerts)).group_alerts(24, window, 0)


async def test_alerts_group_by_shared_indicator_or_agent_and_technique():
    result = await group(
        alert("1", 0, "001", srcip=PUBLIC_IP),
        alert("2", 10, "002", level=12, techniques=["T1059"], srcip=PUBLIC_IP),
        alert("3", 20, "002", techniques=["T1059"]),
        alert("4", 20, "003", techniques=["T1059"]),
        alert("5", 21, "001"),
    )

    assert result.incident_count == 1
    incident = result.incidents[0]
    assert incident.alert_ids == ["1", "2", "3"]
    assert incident.max_rule_level == 12
    assert incident.agents == ["host-001", "host-002"]
    assert incident.shared_indicators == [PUBLIC_IP]
    assert incident.shared_agent_techniques == ["agent 002: T1059"]
    assert result.ungrouped_alerts == 2


async def test_alerts_outside_the_window_are_separate():
    far = await group(alert("1", 0, srcip=PUBLIC_IP), alert("2", 40, srcip=PUBLIC_IP))
    chained = await group(
        alert("1", 0, srcip=PUBLIC_IP),
        alert("2", 14, srcip=PUBLIC_IP),
        alert("3", 28, srcip=PUBLIC_IP),
    )
    undated = await group({"id": "1", "data": {"srcip": PUBLIC_IP}}, alert("2", srcip=PUBLIC_IP))

    assert far.incidents == []
    assert chained.incidents[0].alert_count == 3
    assert (undated.incidents, undated.ungrouped_alerts) == ([], 2)


@pytest.fixture
def catalog(tmp_path):
    def software(kind, name, external_id, **extra):
        return {
            "type": kind, "id": f"{kind}--{external_id}", "name": name, **extra,
            "external_references": [{"source_name": "mitre-attack", "external_id": external_id}],
        }

    technique = {**STIX_BUNDLE["objects"][0], "id": "attack-pattern--1"}
    objects = [
        technique,
        *STIX_BUNDLE["objects"][1:],
        software("malware", "Emotet", "S0367", x_mitre_aliases=["Emotet", "Geodo"]),
        software("malware", "Old", "S0001", revoked=True),
        software("malware", "PS1", "S0613"),
        software("tool", "cmd", "S0106"),
        {"type": "relationship", "relationship_type": "uses",
         "source_ref": "malware--S0367", "target_ref": "attack-pattern--1"},
    ]
    path = tmp_path / "attack.json"
    path.write_text(json.dumps({"objects": objects}), encoding="utf-8")
    return AttackCatalog(path)


async def test_software_is_found_by_name_alias_or_id(catalog):
    for name in ("emotet", "GEODO", "s0367"):
        software = await catalog.find_software(name)
        assert (software.id, software.aliases) == ("S0367", ["Geodo"])
        assert [technique.id for technique in software.techniques] == ["T1059.001"]
    assert await catalog.find_software("Old") is None
    assert await catalog.find_software("--") is None


async def test_triage_ranks_by_risk_then_level_and_names_the_family(catalog):
    source = Alerts(
        alert("noisy", level=14, srcip="198.51.100.99"),
        alert("bad", level=8, techniques=["T1059", "T1003"], srcip=PUBLIC_IP),
        alert("empty", level=9),
    )
    service = AlertAnalysisService(source, AnalysisService([Verdicts(PUBLIC_IP)]), catalog)

    report = await service.triage(since_hours=24, top_n=5, min_level=7)

    assert source.calls == [(5, 7, 24, True)]
    assert [(item.rank, item.alert.id) for item in report.alerts] == [
        (1, "bad"), (2, "noisy"), (3, "empty")
    ]
    assert report.alerts[0].risk.level == "medium"
    assert report.alerts[0].indicators[0].rule == "R2"

    families = (await service._analyze(source.alerts[1])).malware_families
    # `ps1` and `cmd` are ATT&CK names too, but not malware families when used as tags.
    assert [family.software_id for family in families] == ["S0367"]
    assert families[0].techniques_also_in_alert == ["T1059"]


@pytest.mark.parametrize(
    ("indicator", "clause"),
    [
        (Indicator(type=IndicatorType.IPV4, value=PUBLIC_IP),
         {"term": {"data.srcip": {"value": PUBLIC_IP}}}),
        (Indicator(type=IndicatorType.SHA256, value=SHA256),
         {"wildcard": {"data.win.eventdata.hashes":
                       {"value": f"*{SHA256}*", "case_insensitive": True}}}),
        (Indicator(type=IndicatorType.URL, value="https://bad.example/a*?"),
         {"wildcard": {"data.audit.command":
                       {"value": r"*https://bad.example/a\*\?*", "case_insensitive": True}}}),
    ],
)
async def test_indicator_search_is_a_bounded_read_only_query(indicator, clause):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={"hits": {"hits": []}})

    wazuh = WazuhIndexerConnector(
        WazuhSettings(indexer_url="https://indexer.lab:9200", username="u", password="p"),
        httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    assert await wazuh.search_indicator(indicator, 500, 24) == []

    assert requests[0].url.path.endswith("/_search")
    body = json.loads(requests[0].content)
    assert clause in body["query"]["bool"]["should"]
    assert body["query"]["bool"]["minimum_should_match"] == 1
    assert {"range": {"timestamp": {"gte": "now-24h"}}} in body["query"]["bool"]["filter"]
    assert body["size"] == 500


async def test_new_tools_report_missing_services_as_errors():
    server = create_server(AnalysisService([]))
    for tool, arguments in (
        ("find_ioc_sightings", {"value": PUBLIC_IP}),
        ("group_alerts", {}),
        ("triage_alerts", {}),
        ("get_attack_software", {"name": "Emotet"}),
    ):
        _, structured = await server.call_tool(tool, arguments)
        assert structured["result"]["error"]["code"] == "SOURCE_UNAVAILABLE"
