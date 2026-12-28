"""Explainable 0-100 score, shown next to the risk rules.

The risk level stays the verdict: the score only helps to order indicators of
the same level. Every point is listed, so the total can be checked by hand.
"""

from datetime import datetime

from ti_mcp.domain.models import (
    IndicatorType,
    Score,
    ScoreContribution,
    SourceResult,
    SourceStatus,
)
from ti_mcp.domain.risk import WIDESPREAD_MACHINES, is_stale

_SOURCE_POINTS = {"urlhaus": 35, "alienvault_otx": 25, "virustotal": 25}
_DEFAULT_SOURCE_POINTS = 25
_ENGINE_SHARE_SOURCE = "virustotal"
_ENGINE_SHARE_POINTS = 20
_WEAK_DETECTION_POINTS = 10
_CLEAN_VERDICT_POINTS = -10
_SPREAD_POINTS = 15
_CRITICAL_MACHINE_POINTS = 15


def score_indicator(
    results: list[SourceResult],
    indicator_type: IndicatorType,
    machines: int | None,
    now: datetime,
    dismissed: frozenset[str] = frozenset(),
) -> Score:
    """`dismissed` names the sources whose malicious report an analyst set aside."""
    contributions: list[ScoreContribution] = []
    malicious = False
    for result in results:
        if result.status != SourceStatus.OK:
            continue
        if result.name in dismissed:
            contributions.append(_points(result.name, 0, "Report set aside by the analyst"))
        elif result.is_malicious:
            malicious = True
            contributions.extend(_malicious_points(result, indicator_type, now))
        elif result.suspicious:
            contributions.append(_points(
                result.name, _WEAK_DETECTION_POINTS, "A few detections, below the threshold"
            ))
        elif result.is_malicious is False:
            contributions.append(_points(
                result.name, _CLEAN_VERDICT_POINTS, "Examined and found clean"
            ))
    if malicious and machines is not None and machines >= WIDESPREAD_MACHINES:
        contributions.append(_points(
            "wazuh", _SPREAD_POINTS, f"Seen on {machines} machines"
        ))
    return _total(contributions)


def score_alert(best: Score | None, critical_agent: bool) -> Score:
    """The highest indicator score, raised when the alert comes from an important machine."""
    if best is None:
        return Score()
    contributions = list(best.contributions)
    if critical_agent and best.value:
        contributions.append(_points(
            "critical_machine", _CRITICAL_MACHINE_POINTS, "The machine is listed as critical"
        ))
    return _total(contributions)


def _malicious_points(
    result: SourceResult, indicator_type: IndicatorType, now: datetime
) -> list[ScoreContribution]:
    points = _SOURCE_POINTS.get(result.name, _DEFAULT_SOURCE_POINTS)
    found = [_points(result.name, points, "Reports the indicator as malicious")]
    if result.name == _ENGINE_SHARE_SOURCE and result.source_confidence:
        share = round(_ENGINE_SHARE_POINTS * result.source_confidence)
        points += share
        found.append(_points(
            result.name, share, f"{result.source_confidence:.0%} of engines flag it"
        ))
    if is_stale(result, indicator_type, now):
        found.append(_points(result.name, -(points // 2), "Stale evidence counts for half"))
    return found


def _points(name: str, points: int, reason: str) -> ScoreContribution:
    return ScoreContribution(name=name, points=points, reason=reason)


def _total(contributions: list[ScoreContribution]) -> Score:
    # No verdict means no score: a 0 would read as a clean result.
    if not contributions:
        return Score()
    total = sum(contribution.points for contribution in contributions)
    return Score(value=min(100, max(0, total)), contributions=contributions)
