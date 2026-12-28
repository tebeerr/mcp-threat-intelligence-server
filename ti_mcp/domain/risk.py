"""Explainable deterministic risk rules: R1-R4 set the level, R5 and R7 adjust it."""

from datetime import datetime, timedelta

from ti_mcp.domain.models import (
    Correlation,
    ErrorCode,
    IndicatorType,
    Risk,
    RiskAdjustment,
    RiskLevel,
    SourceResult,
    SourceStatus,
    Uncertainty,
)

STALE_AFTER = timedelta(days=180)
WIDESPREAD_MACHINES = 3
_LEVELS = [RiskLevel.LOW, RiskLevel.INDETERMINATE, RiskLevel.MEDIUM, RiskLevel.HIGH]


def is_stale(result: SourceResult, indicator_type: IndicatorType, now: datetime) -> bool:
    """Undated evidence is not stale. File hashes never are: a file does not change owner."""
    return (
        indicator_type != IndicatorType.SHA256
        and result.last_seen is not None
        and now - result.last_seen > STALE_AFTER
    )


def adjust_risk(
    risk: Risk,
    results: list[SourceResult],
    indicator_type: IndicatorType,
    machines: int | None,
    now: datetime,
) -> Risk:
    """Apply R5 then R7. Both need a malicious report, so R3 and R4 levels never move."""
    malicious = [r for r in results if r.status == SourceStatus.OK and r.is_malicious]
    if not malicious:
        return risk
    if all(is_stale(result, indicator_type, now) for result in malicious):
        risk = _shift(
            risk, "R5", -1, f"All malicious reports are older than {STALE_AFTER.days} days"
        )
    if machines is not None and machines >= WIDESPREAD_MACHINES:
        risk = _shift(risk, "R7", 1, f"The indicator was seen on {machines} machines")
    return risk


def _shift(risk: Risk, rule: str, step: int, explanation: str) -> Risk:
    target = _LEVELS[min(len(_LEVELS) - 1, _LEVELS.index(risk.level) + step)]
    if target == risk.level:
        return risk
    adjustment = RiskAdjustment(
        rule=rule, from_level=risk.level, to_level=target, explanation=explanation
    )
    return risk.model_copy(
        update={"level": target, "adjustments": [*risk.adjustments, adjustment]}
    )


def assess_risk(
    results: list[SourceResult], correlation: Correlation
) -> tuple[Risk, Uncertainty]:
    errors = [result for result in results if result.status == SourceStatus.ERROR]
    reasons: list[str] = []
    if errors:
        reasons.append(f"{len(errors)} source(s) unavailable")
    if correlation.conflicts:
        reasons.append("Sources disagree about the indicator")
    if any(result.error_code == ErrorCode.SOURCE_RATE_LIMITED for result in errors):
        reasons.append("A source rate limit was reached")

    agreeing = correlation.agreeing_sources
    has_negative_verdict = any(
        result.status == SourceStatus.OK and result.is_malicious is False for result in results
    )
    suspicious = [result.name for result in results if result.suspicious]
    if suspicious:
        reasons.append(f"Weak detections from {', '.join(suspicious)}")
    if agreeing >= 2:
        risk = Risk(
            level=RiskLevel.HIGH,
            rule="R1",
            explanation=f"{agreeing} independent sources report the indicator as malicious",
        )
    elif agreeing == 1:
        risk = Risk(
            level=RiskLevel.MEDIUM,
            rule="R2",
            explanation="Exactly one source reports the indicator as malicious",
        )
    elif errors or suspicious or not has_negative_verdict:
        risk = Risk(
            level=RiskLevel.INDETERMINATE,
            rule="R4",
            explanation="No malicious report, and not every source could give a verdict",
        )
        if not errors and not has_negative_verdict and not suspicious:
            reasons.append("No source returned usable data")
    else:
        risk = Risk(
            level=RiskLevel.LOW,
            rule="R3",
            explanation="All sources answered without a malicious report; "
            "absence from these sources does not prove the indicator is safe",
        )

    return risk, Uncertainty(level="elevated" if reasons else "low", reasons=reasons)
