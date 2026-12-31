"""STIX 2.1 bundle built from finished reports.

The file is meant to be shared, so it holds IOCs, their sources and ATT&CK
techniques only: no agent name, rule description or other text from the alert.
"""

from datetime import datetime, timezone
import json
import re
from typing import Any
from urllib.parse import quote, urlsplit
import uuid

from ti_mcp.domain.feedback import dismissed_sources
from ti_mcp.domain.models import (
    AttackTechnique,
    Indicator,
    IndicatorType,
    Report,
    RiskLevel,
    TLPLevel,
)

# Low and undecided IOCs would teach other tools to block harmless values.
EXPORTED_LEVELS = frozenset({RiskLevel.HIGH, RiskLevel.MEDIUM})

# Fixed by the STIX 2.1 specification.
_OBSERVABLE_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
_TLP_CREATED = "2017-01-20T00:00:00.000Z"
_TLP_IDS = {
    TLPLevel.WHITE: "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    TLPLevel.GREEN: "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    TLPLevel.AMBER: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    TLPLevel.RED: "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}
_IDENTITY_ID = "identity--8d1b2f0e-5c1c-4b6e-9a55-3f0a7c1f6f0d"
_IDENTITY_CREATED = "2026-12-30T00:00:00.000Z"
_OBSERVABLES = {
    IndicatorType.IPV4: "ipv4-addr",
    IndicatorType.IPV6: "ipv6-addr",
    IndicatorType.DOMAIN: "domain-name",
    IndicatorType.URL: "url",
    IndicatorType.SHA256: "file",
}


def build_bundle(
    reports: list[Report],
    techniques: list[AttackTechnique],
    tlp: TLPLevel,
    now: datetime,
) -> dict[str, Any]:
    """`reports` must already be limited to EXPORTED_LEVELS."""
    timestamp = _timestamp(now)
    common = {
        "spec_version": "2.1",
        "created_by_ref": _IDENTITY_ID,
        "created": timestamp,
        "modified": timestamp,
        "object_marking_refs": [_TLP_IDS[tlp]],
    }
    content: list[dict[str, Any]] = []
    for report in reports:
        observable = _observable(report.indicator, tlp)
        indicator: dict[str, Any] = {
            "type": "indicator",
            "id": _new_id("indicator"),
            **common,
            "name": f"{report.indicator.type.value}: {report.indicator.value}",
            "description": f"Risk {report.risk.level.value}, rule {report.risk.rule}",
            "indicator_types": ["malicious-activity"],
            "pattern": _pattern(report.indicator),
            "pattern_type": "stix",
            "valid_from": timestamp,
        }
        if report.score.value is not None:
            indicator["confidence"] = report.score.value
        if references := _references(report):
            indicator["external_references"] = references
        content += [
            observable,
            indicator,
            {
                "type": "relationship",
                "id": _new_id("relationship"),
                **common,
                "relationship_type": "based-on",
                "source_ref": indicator["id"],
                "target_ref": observable["id"],
            },
        ]
    for technique in techniques:
        content.append(_attack_pattern(technique, common))
    grouping = {
        "type": "grouping",
        "id": _new_id("grouping"),
        **common,
        "name": "Threat Intelligence MCP export",
        "context": "suspicious-activity",
        "object_refs": [item["id"] for item in content],
    }
    return {
        "type": "bundle",
        "id": _new_id("bundle"),
        "objects": [_tlp_marking(tlp), _identity(), *content, grouping],
    }


def _new_id(kind: str) -> str:
    return f"{kind}--{uuid.uuid4()}"


def _timestamp(value: datetime) -> str:
    utc = value.astimezone(timezone.utc)
    return f"{utc:%Y-%m-%dT%H:%M:%S}.{utc.microsecond // 1000:03d}Z"


def _identity() -> dict[str, Any]:
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": _IDENTITY_ID,
        "created": _IDENTITY_CREATED,
        "modified": _IDENTITY_CREATED,
        "name": "ti-mcp",
        "description": "Threat Intelligence MCP server",
        "identity_class": "system",
    }


def _tlp_marking(tlp: TLPLevel) -> dict[str, Any]:
    return {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": _TLP_IDS[tlp],
        "created": _TLP_CREATED,
        "definition_type": "tlp",
        "name": f"TLP:{tlp.value.upper()}",
        "definition": {"tlp": tlp.value},
    }


def _observable(indicator: Indicator, tlp: TLPLevel) -> dict[str, Any]:
    """The same value always gets the same id, as the specification asks."""
    kind = _OBSERVABLES[indicator.type]
    identifying: dict[str, Any] = (
        {"hashes": {"SHA-256": indicator.value}}
        if indicator.type == IndicatorType.SHA256
        else {"value": _stix_value(indicator)}
    )
    canonical = json.dumps(identifying, separators=(",", ":"), ensure_ascii=False)
    return {
        "type": kind,
        "spec_version": "2.1",
        "id": f"{kind}--{uuid.uuid5(_OBSERVABLE_NAMESPACE, canonical)}",
        "object_marking_refs": [_TLP_IDS[tlp]],
        **identifying,
    }


def _attack_pattern(technique: AttackTechnique, common: dict[str, Any]) -> dict[str, Any]:
    """MITRE's own id and dates, so that importing twice does not create copies.

    That object is public and belongs to MITRE: it gets neither our identity nor the TLP.
    """
    reference = {"source_name": "mitre-attack", "external_id": technique.id}
    if technique.url:
        reference["url"] = technique.url
    if technique.stix_id and technique.data_created and technique.data_modified:
        identity = {
            "spec_version": "2.1",
            "id": technique.stix_id,
            "created": _timestamp(technique.data_created),
            "modified": _timestamp(technique.data_modified),
        }
    else:
        identity = {**common, "id": _new_id("attack-pattern")}
    return {
        "type": "attack-pattern",
        **identity,
        "name": technique.name,
        "external_references": [reference],
    }


def _stix_value(indicator: Indicator) -> str:
    """STIX accepts RFC 3986 URLs only, so other characters are percent-encoded."""
    if indicator.type != IndicatorType.URL:
        return indicator.value
    parts = urlsplit(indicator.value)
    return parts._replace(
        path=_encode(parts.path, "/"),
        query=_encode(parts.query, "/?"),
        fragment=_encode(parts.fragment, "/?"),
    ).geturl()


def _encode(text: str, extra: str) -> str:
    """Existing %XX sequences are kept; a lone % is encoded."""
    text = re.sub(r"%(?![0-9A-Fa-f]{2})", "%25", text)
    return quote(text, safe=f"%:@!$&'()*+,;={extra}")


def _pattern(indicator: Indicator) -> str:
    kind = _OBSERVABLES[indicator.type]
    path = "hashes.'SHA-256'" if indicator.type == IndicatorType.SHA256 else "value"
    literal = _stix_value(indicator).replace("\\", "\\\\").replace("'", "\\'")
    return f"[{kind}:{path} = '{literal}']"


def _references(report: Report) -> list[dict[str, str]]:
    dismissed = dismissed_sources(report.sources, report.feedback)
    references = []
    for source in report.sources:
        if not source.is_malicious or source.name in dismissed:
            continue
        reference = {"source_name": source.name}
        if source.source_reference:
            is_url = source.source_reference.startswith(("https://", "http://"))
            reference["url" if is_url else "external_id"] = source.source_reference
        else:
            reference["description"] = "Reports the indicator as malicious"
        references.append(reference)
    return references
