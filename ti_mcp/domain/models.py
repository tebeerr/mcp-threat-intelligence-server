"""Canonical input and report models."""

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class IndicatorType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    SHA256 = "sha256"


class SourceStatus(StrEnum):
    OK = "ok"
    ERROR = "error"


class ErrorCode(StrEnum):
    INVALID_INPUT = "INVALID_INPUT"
    UNSUPPORTED_TYPE = "UNSUPPORTED_TYPE"
    SOURCE_TIMEOUT = "SOURCE_TIMEOUT"
    SOURCE_RATE_LIMITED = "SOURCE_RATE_LIMITED"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    SOURCE_AUTH_FAILED = "SOURCE_AUTH_FAILED"
    ALERT_NOT_FOUND = "ALERT_NOT_FOUND"
    TECHNIQUE_NOT_FOUND = "TECHNIQUE_NOT_FOUND"
    SOFTWARE_NOT_FOUND = "SOFTWARE_NOT_FOUND"
    NOTHING_TO_EXPORT = "NOTHING_TO_EXPORT"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class TLPLevel(StrEnum):
    """Traffic Light Protocol 1, the version that STIX 2.1 defines."""

    WHITE = "white"
    GREEN = "green"
    AMBER = "amber"
    RED = "red"


class RiskLevel(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INDETERMINATE = "indeterminate"


class Indicator(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    type: IndicatorType
    value: str = Field(min_length=1, max_length=2048)


class HostFacts(BaseModel):
    """Context about an IP address or a domain. None of it is a malicious verdict."""

    model_config = ConfigDict(extra="forbid")

    tor_exit: bool | None = None
    open_ports: list[int] = Field(default_factory=list)
    vulnerabilities: list[str] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)
    network_owner: str | None = None
    network_name: str | None = None
    country: str | None = None
    registered_domain: str | None = None
    registered_at: datetime | None = None
    domain_age_days: int | None = Field(default=None, ge=0)
    recently_registered: bool | None = None


class SourceResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    status: SourceStatus
    source_reference: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    retrieved_at: datetime
    source_confidence: float | None = None
    tags: list[str] = Field(default_factory=list)
    is_malicious: bool | None = None
    suspicious: bool = False
    error_code: ErrorCode | None = None
    retry_after_seconds: int | None = Field(default=None, ge=0)
    note: str | None = None
    facts: HostFacts | None = None
    from_cache: bool = False

    @field_validator("tags")
    @classmethod
    def _bound_tags(cls, tags: list[str]) -> list[str]:
        """Tags are third-party text: bound them for every source, in one place."""
        cleaned = ("".join(c for c in tag if c.isprintable())[:100] for tag in tags[:25])
        return [tag for tag in cleaned if tag.strip()]


class Correlation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agreeing_sources: int = Field(ge=0)
    conflicts: list[str] = Field(default_factory=list)


class RiskAdjustment(BaseModel):
    """One step from the level of rules R1 to R4 to the final level."""

    model_config = ConfigDict(extra="forbid")

    rule: str
    from_level: RiskLevel
    to_level: RiskLevel
    explanation: str


class Risk(BaseModel):
    """`rule` and `explanation` give the starting level; `level` is after the adjustments."""

    model_config = ConfigDict(extra="forbid")

    level: RiskLevel
    rule: str
    explanation: str
    adjustments: list[RiskAdjustment] = Field(default_factory=list)


class ScoreContribution(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    points: int
    reason: str


class Score(BaseModel):
    """`value` is null when no source gave a verdict. The sum is kept within 0 and 100."""

    model_config = ConfigDict(extra="forbid")

    value: int | None = Field(default=None, ge=0, le=100)
    contributions: list[ScoreContribution] = Field(default_factory=list)


class FeedbackKind(StrEnum):
    FALSE_POSITIVE = "false_positive"
    ALLOWLIST = "allowlist"


class FeedbackStatus(StrEnum):
    PENDING = "pending"
    CONFIRMED = "confirmed"


class Feedback(BaseModel):
    """An analyst decision about one indicator. Pending ones have no effect."""

    model_config = ConfigDict(extra="forbid")

    id: int
    indicator: Indicator
    kind: FeedbackKind
    status: FeedbackStatus
    reason: str
    # For a false positive: only these sources are ignored, so a new one still counts.
    dismissed_sources: list[str] = Field(default_factory=list)
    requested_at: datetime
    confirmed_at: datetime | None = None


class FeedbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feedback: Feedback
    next_step: str


class FeedbackList(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feedback: list[Feedback]


class VerdictChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    changed_at: datetime
    from_risk: RiskLevel
    to_risk: RiskLevel


class IndicatorHistory(BaseModel):
    """Past analyses on this machine, the current one excluded."""

    model_config = ConfigDict(extra="forbid")

    is_new: bool
    first_analyzed: datetime | None = None
    last_analyzed: datetime | None = None
    times_analyzed: int = Field(default=0, ge=0)
    alert_count: int = Field(default=0, ge=0)
    last_risk: RiskLevel | None = None
    verdict_changes: list[VerdictChange] = Field(default_factory=list)


class HistoryReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: Indicator
    history: IndicatorHistory
    limits: list[str]


class Uncertainty(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: str
    reasons: list[str] = Field(default_factory=list)


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    indicator: Indicator
    sources: list[SourceResult]
    # Context entries never take part in the correlation or the risk rules.
    context: list[SourceResult] = Field(default_factory=list)
    correlation: Correlation
    risk: Risk
    score: Score = Field(default_factory=Score)
    machines_affected: int | None = Field(default=None, ge=0)
    # Confirmed analyst decisions that were applied to the risk and the score.
    feedback: list[Feedback] = Field(default_factory=list)
    history: IndicatorHistory | None = None
    uncertainty: Uncertainty
    summary: str
    limits: list[str]


class LookupResult(BaseModel):
    """Per-source facts only: no correlation and no risk judgement."""

    model_config = ConfigDict(extra="forbid")

    status: str
    indicator: Indicator
    sources: list[SourceResult]
    context: list[SourceResult] = Field(default_factory=list)
    limits: list[str]


class AttackTechnique(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    description: str
    tactics: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    url: str | None = None
    deprecated: bool = False
    revoked: bool = False
    source: str = "mitre_attack_stix"
    stix_id: str | None = None
    data_created: datetime | None = None
    data_modified: datetime | None = None
    retrieved_at: datetime


class TechniqueRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str


class AttackSoftware(BaseModel):
    """ATT&CK malware or tool, with the techniques MITRE has seen it use."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    type: str
    aliases: list[str] = Field(default_factory=list)
    description: str
    platforms: list[str] = Field(default_factory=list)
    techniques: list[TechniqueRef] = Field(default_factory=list)
    url: str | None = None
    source: str = "mitre_attack_stix"
    data_modified: datetime | None = None
    retrieved_at: datetime


class AlertSummary(BaseModel):
    """Fixed subset of a Wazuh alert; raw logs are never part of it."""

    model_config = ConfigDict(extra="forbid")

    id: str
    timestamp: datetime | None = None
    rule_id: str | None = None
    rule_level: int | None = None
    rule_description: str | None = None
    rule_groups: list[str] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)
    agent_id: str | None = None
    agent_name: str | None = None


class AlertList(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str
    retrieved_at: datetime
    count: int = Field(ge=0)
    alerts: list[AlertSummary]


class ExtractedIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    indicator: Indicator
    field: str


class DiscardedCandidate(BaseModel):
    """The rejected value is withheld: it is internal or attacker-controlled."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str
    reason: str


class AlertIndicatorReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str
    report: Report


class FamilyMatch(BaseModel):
    """A source tag that names ATT&CK malware, compared with the alert's own techniques."""

    model_config = ConfigDict(extra="forbid")

    tag: str
    software_id: str
    software_name: str
    known_techniques: int = Field(ge=0)
    techniques_also_in_alert: list[str]


class AlertReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    alert: AlertSummary
    indicators: list[AlertIndicatorReport]
    discarded: list[DiscardedCandidate]
    not_analyzed: int = Field(ge=0)
    techniques: list[AttackTechnique]
    unresolved_techniques: list[str]
    malware_families: list[FamilyMatch] = Field(default_factory=list)
    risk: Risk
    score: Score = Field(default_factory=Score)
    summary: str
    limits: list[str]


class Sighting(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fields: list[str]
    alert: AlertSummary


class AgentSightings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str | None = None
    agent_name: str | None = None
    alert_count: int = Field(ge=1)


class SightingReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: Indicator
    since_hours: int
    retrieved_at: datetime
    alert_count: int = Field(ge=0)
    truncated: bool
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    agents: list[AgentSightings]
    sightings: list[Sighting]
    summary: str
    limits: list[str]


class Incident(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    alert_count: int = Field(ge=2)
    first_seen: datetime
    last_seen: datetime
    max_rule_level: int
    agents: list[str]
    techniques: list[str]
    shared_indicators: list[str]
    shared_agent_techniques: list[str]
    alert_ids: list[str]


class IncidentList(BaseModel):
    model_config = ConfigDict(extra="forbid")

    since_hours: int
    window_minutes: int
    retrieved_at: datetime
    alerts_examined: int = Field(ge=0)
    truncated: bool
    ungrouped_alerts: int = Field(ge=0)
    incident_count: int = Field(ge=0)
    incidents: list[Incident]
    limits: list[str]


class TriageIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: Indicator
    risk: RiskLevel
    rule: str


class TriageItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rank: int = Field(ge=1)
    alert: AlertSummary
    risk: Risk
    score: int | None = Field(default=None, ge=0, le=100)
    uncertainty: str
    indicators: list[TriageIndicator]
    not_analyzed: int = Field(ge=0)


class TriageReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    since_hours: int
    retrieved_at: datetime
    alerts: list[TriageItem]
    summary: str
    limits: list[str]


class StixExport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    tlp: TLPLevel
    indicators: list[Indicator]
    skipped: int = Field(ge=0)
    not_analyzed: int = Field(ge=0)
    techniques: list[str]
    limits: list[str]


class ToolErrorDetail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    message: str


class ToolErrorResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    error: ToolErrorDetail
