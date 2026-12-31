"""STIX 2.1 export: local file, reported IOCs only, nothing from the alert text."""

from datetime import datetime, timezone
import json

import pytest

from tests.fixtures import PUBLIC_IP, SHA256, STIX_BUNDLE
from tests.unit.test_history_and_score import Source
from tests.unit.test_hunting import Verdicts, alert
from ti_mcp.connectors.attack import AttackCatalog
from ti_mcp.domain.alerts import AlertAnalysisService
from ti_mcp.domain.analysis import AnalysisService
from ti_mcp.domain.errors import ServiceError
from ti_mcp.domain.export import ExportService
from ti_mcp.domain.models import AttackTechnique, FeedbackKind, Indicator, IndicatorType, TLPLevel
from ti_mcp.domain.stix import build_bundle
from ti_mcp.domain.validation import IndicatorValidationError
from ti_mcp.server import create_server
from ti_mcp.storage.exports import ExportFolder
from ti_mcp.storage.feedback import SQLiteFeedback


class OneAlert:
    def __init__(self, document):
        self.document = document

    async def get_alert(self, alert_id):
        return self.document


def by_type(bundle, kind):
    return [item for item in bundle["objects"] if item["type"] == kind]


async def test_alert_export_keeps_reported_iocs_and_drops_alert_text(tmp_path):
    attack = tmp_path / "attack.json"
    attack.write_text(json.dumps(STIX_BUNDLE), encoding="utf-8")
    document = alert("77.1", level=9, techniques=["T1059.001"], srcip=PUBLIC_IP,
                     dstip="198.51.100.99")
    document["rule"]["description"] = "secret project name"
    analysis = AnalysisService([Verdicts(PUBLIC_IP)])
    alerts = AlertAnalysisService(OneAlert(document), analysis, AttackCatalog(attack))
    service = ExportService(analysis, ExportFolder(tmp_path / "out"), alerts)

    result = await service.export_stix(None, "77.1", TLPLevel.GREEN)
    text = (tmp_path / "out").joinpath(result.path).read_text(encoding="utf-8")
    bundle = json.loads(text)

    assert ([i.value for i in result.indicators], result.skipped) == ([PUBLIC_IP], 1)
    [indicator] = by_type(bundle, "indicator")
    assert indicator["pattern"] == f"[ipv4-addr:value = '{PUBLIC_IP}']"
    assert indicator["confidence"] == 25
    [technique] = by_type(bundle, "attack-pattern")
    assert technique["external_references"][0]["external_id"] == "T1059.001"
    published = STIX_BUNDLE["objects"][0]
    for key in ("id", "created", "modified"):
        assert technique[key] == published[key]
    assert not {"created_by_ref", "object_marking_refs"} & technique.keys()
    [marking] = by_type(bundle, "marking-definition")
    assert indicator["object_marking_refs"] == [marking["id"]]
    for private in ("host-001", "secret project name", "198.51.100.99"):
        assert private not in text

    ids = {item["id"] for item in bundle["objects"]}
    for item in bundle["objects"]:
        for key, reference in item.items():
            if key.endswith("_ref"):
                assert reference in ids
            elif key.endswith("_refs"):
                assert set(reference) <= ids


@pytest.mark.parametrize(
    ("indicator", "pattern"),
    [
        (Indicator(type=IndicatorType.SHA256, value=SHA256),
         f"[file:hashes.'SHA-256' = '{SHA256}']"),
        (Indicator(type=IndicatorType.URL, value="https://bad.example/a'b\\c%20[1]?q=é&r=5%"),
         r"[url:value = 'https://bad.example/a\'b%5Cc%20%5B1%5D?q=%C3%A9&r=5%25']"),
    ],
)
async def test_values_are_escaped_and_urls_are_encoded(indicator, pattern):
    report = await AnalysisService([Source()]).analyze("bad.example")
    report = report.model_copy(update={"indicator": indicator})
    bundle = build_bundle([report], [], TLPLevel.RED, datetime.now(timezone.utc))

    assert by_type(bundle, "indicator")[0]["pattern"] == pattern


async def test_observable_id_is_stable_and_follows_the_specification():
    report = await AnalysisService([Source()]).analyze("198.51.100.3")
    ids = {
        by_type(build_bundle([report], [], tlp, datetime.now(timezone.utc)), "ipv4-addr")[0]["id"]
        for tlp in (TLPLevel.RED, TLPLevel.GREEN)
    }
    # Value computed by the official `stix2` library for the same address.
    assert ids == {"ipv4-addr--28bb3599-77cd-5a82-a950-b5bc3caf07c4"}


async def test_technique_without_a_published_id_gets_a_new_one():
    report = await AnalysisService([Source()]).analyze("bad.example")
    now = datetime.now(timezone.utc)
    technique = AttackTechnique(id="T1", name="x", description="", retrieved_at=now)
    [pattern] = by_type(build_bundle([report], [technique], TLPLevel.RED, now), "attack-pattern")

    assert pattern["id"].startswith("attack-pattern--")
    assert pattern["created"] == pattern["modified"]


@pytest.mark.parametrize(
    ("reference", "key"),
    [("http://ref.example/1", "url"), ("https://ref.example/1", "url"), ("pulse-1", "external_id")],
)
async def test_source_links_are_exported_as_urls(reference, key):
    report = await AnalysisService([Source()]).analyze("bad.example")
    source = report.sources[0].model_copy(update={"source_reference": reference})
    report = report.model_copy(update={"sources": [source]})
    bundle = build_bundle([report], [], TLPLevel.RED, datetime.now(timezone.utc))

    assert by_type(bundle, "indicator")[0]["external_references"][0][key] == reference


async def test_false_positive_is_not_exported(tmp_path):
    store = SQLiteFeedback(tmp_path / "feedback.sqlite3")
    entry = store.request(
        Indicator(type=IndicatorType.IPV4, value=PUBLIC_IP),
        FeedbackKind.FALSE_POSITIVE, "ours", ["urlhaus"],
    )
    store.confirm(entry.id)
    folder = tmp_path / "out"

    alone = ExportService(AnalysisService([Source()], feedback=store), ExportFolder(folder))
    with pytest.raises(ServiceError) as error:
        await alone.export_stix(PUBLIC_IP, None, TLPLevel.AMBER)
    assert error.value.code == "NOTHING_TO_EXPORT"
    assert not folder.exists()

    both = AnalysisService([Source(), Source("alienvault_otx")], feedback=store)
    result = await ExportService(both, ExportFolder(folder)).export_stix(
        PUBLIC_IP, None, TLPLevel.AMBER
    )
    bundle = json.loads(folder.joinpath(result.path).read_text(encoding="utf-8"))
    references = by_type(bundle, "indicator")[0]["external_references"]
    assert [reference["source_name"] for reference in references] == ["alienvault_otx"]


async def test_exactly_one_input_is_required(tmp_path):
    service = ExportService(AnalysisService([Source()]), ExportFolder(tmp_path))
    for value, alert_id in ((None, None), (PUBLIC_IP, "1")):
        with pytest.raises(IndicatorValidationError):
            await service.export_stix(value, alert_id, TLPLevel.AMBER)
    with pytest.raises(ServiceError):
        await service.export_stix(None, "1", TLPLevel.AMBER)


async def test_unwritable_folder_is_a_clean_error_and_files_are_never_replaced(tmp_path):
    blocked = tmp_path / "file"
    blocked.write_text("x", encoding="utf-8")
    analysis = AnalysisService([Source()])
    service = ExportService(analysis, ExportFolder(blocked))
    server = create_server(analysis, exports=service)
    _, result = await server.call_tool("export_stix", {"value": PUBLIC_IP})
    assert result["result"]["error"]["code"] == "INTERNAL_ERROR"
    assert str(tmp_path) not in result["result"]["error"]["message"]

    folder = ExportFolder(tmp_path / "out")
    now = datetime.now(timezone.utc)
    assert folder.write({}, now) != folder.write({}, now)
