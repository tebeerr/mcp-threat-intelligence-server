"""How confirmed analyst feedback changes the evidence before the risk rules."""

from ti_mcp.domain.models import Feedback, FeedbackKind, Risk, RiskLevel, SourceResult


def dismissed_sources(results: list[SourceResult], feedback: list[Feedback]) -> frozenset[str]:
    """Sources whose malicious report no longer counts."""
    if any(entry.kind == FeedbackKind.ALLOWLIST for entry in feedback):
        return frozenset(r.name for r in results if r.is_malicious or r.suspicious)
    named = {source for entry in feedback for source in entry.dismissed_sources}
    return frozenset(r.name for r in results if r.is_malicious and r.name in named)


def without_dismissed(
    results: list[SourceResult], dismissed: frozenset[str]
) -> list[SourceResult]:
    """The analyst examined these reports: their verdict becomes not malicious."""
    return [
        result.model_copy(update={"is_malicious": False, "suspicious": False})
        if result.name in dismissed
        else result
        for result in results
    ]


def explain(risk: Risk, feedback: list[Feedback], dismissed: frozenset[str]) -> Risk:
    if any(entry.kind == FeedbackKind.ALLOWLIST for entry in feedback):
        return Risk(
            level=RiskLevel.LOW,
            rule="ALLOWLIST",
            explanation="An analyst allowlisted this indicator; the sources are shown unchanged",
        )
    if not dismissed:
        return risk
    return risk.model_copy(update={
        "explanation": f"{risk.explanation}. An analyst marked the report from "
        f"{', '.join(sorted(dismissed))} as a false positive"
    })
