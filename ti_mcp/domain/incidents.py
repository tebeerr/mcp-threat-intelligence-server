"""Deterministic grouping of Wazuh alerts into incidents.

Two alerts are linked when they are close in time and share either an external
indicator, or both the agent and an ATT&CK technique. The agent alone is not
enough: every alert of a busy machine would end up in one incident.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from ti_mcp.domain.models import AlertSummary, Incident, Indicator

_MAX_ALERT_IDS = 50


@dataclass(frozen=True)
class AlertEvidence:
    summary: AlertSummary
    timestamp: datetime
    indicators: tuple[Indicator, ...]


def _link_keys(alert: AlertEvidence) -> list[tuple[str, ...]]:
    keys: list[tuple[str, ...]] = [("indicator", item.value) for item in alert.indicators]
    if alert.summary.agent_id:
        keys.extend(
            ("agent_technique", alert.summary.agent_id, technique)
            for technique in alert.summary.mitre_ids
        )
    return keys


def group_into_incidents(alerts: list[AlertEvidence], window: timedelta) -> list[Incident]:
    """Return groups of two alerts or more, most severe first."""
    ordered = sorted(alerts, key=lambda alert: (alert.timestamp, alert.summary.id))
    parents = list(range(len(ordered)))

    def root(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    # Linking neighbours is enough: any closer pair is reached through them.
    last_seen: dict[tuple[str, ...], int] = {}
    links: list[tuple[int, tuple[str, ...]]] = []
    for index, alert in enumerate(ordered):
        for key in _link_keys(alert):
            previous = last_seen.get(key)
            if previous is not None and alert.timestamp - ordered[previous].timestamp <= window:
                parents[root(index)] = root(previous)
                links.append((index, key))
            last_seen[key] = index

    members: dict[int, list[AlertEvidence]] = defaultdict(list)
    for index, alert in enumerate(ordered):
        members[root(index)].append(alert)
    reasons: dict[int, set[tuple[str, ...]]] = defaultdict(set)
    for index, key in links:
        reasons[root(index)].add(key)

    incidents = [
        _to_incident(group, reasons[group_root])
        for group_root, group in members.items()
        if len(group) > 1
    ]
    return sorted(
        incidents,
        key=lambda incident: (-incident.max_rule_level, -incident.alert_count, incident.id),
    )


def _to_incident(group: list[AlertEvidence], keys: set[tuple[str, ...]]) -> Incident:
    summaries = [alert.summary for alert in group]
    return Incident(
        id=f"incident-{summaries[0].id}",
        alert_count=len(group),
        first_seen=group[0].timestamp,
        last_seen=group[-1].timestamp,
        max_rule_level=max(summary.rule_level or 0 for summary in summaries),
        agents=sorted({s.agent_name or s.agent_id or "unknown" for s in summaries}),
        techniques=sorted({technique for s in summaries for technique in s.mitre_ids}),
        shared_indicators=sorted(key[1] for key in keys if key[0] == "indicator"),
        shared_agent_techniques=sorted(
            f"agent {key[1]}: {key[2]}" for key in keys if key[0] == "agent_technique"
        ),
        alert_ids=[summary.id for summary in summaries[:_MAX_ALERT_IDS]],
    )
