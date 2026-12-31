"""Interfaces the domain needs; connectors implement them."""

from datetime import datetime
from typing import Any, Protocol

from ti_mcp.domain.models import (
    AttackSoftware,
    AttackTechnique,
    Feedback,
    FeedbackKind,
    Indicator,
    IndicatorHistory,
    RiskLevel,
    SourceResult,
)


class ThreatIntelConnector(Protocol):
    name: str

    async def lookup(self, indicator: Indicator) -> SourceResult: ...


class AlertSource(Protocol):
    async def list_alerts(
        self, limit: int, min_level: int, since_hours: int
    ) -> list[dict[str, Any]]: ...

    async def get_alert(self, alert_id: str) -> dict[str, Any]: ...

    async def recent_evidence(
        self, limit: int, min_level: int, since_hours: int, most_severe_first: bool = False
    ) -> list[dict[str, Any]]:
        """Recent alerts with the fields that indicators are extracted from."""
        ...

    async def search_indicator(
        self, indicator: Indicator, limit: int, since_hours: int
    ) -> list[dict[str, Any]]:
        """Alerts that may contain the indicator, newest first. The caller confirms each one."""
        ...


class TechniqueCatalog(Protocol):
    async def get(self, technique_id: str) -> AttackTechnique | None: ...

    async def find_software(self, name: str) -> AttackSoftware | None: ...


class ResultCache(Protocol):
    def get(self, source: str, indicator: Indicator) -> SourceResult | None: ...

    def put(self, source: str, indicator: Indicator, result: SourceResult) -> None: ...


class HistoryStore(Protocol):
    def get(self, indicator: Indicator) -> IndicatorHistory | None: ...

    def record(
        self, indicator: Indicator, risk: RiskLevel, complete: bool, alert_id: str | None = None
    ) -> IndicatorHistory | None: ...


class MachineCounter(Protocol):
    async def count_machines(self, indicator: Indicator) -> int: ...


class FeedbackStore(Protocol):
    """No confirmation here on purpose: only the local review command can confirm."""

    def request(
        self, indicator: Indicator, kind: FeedbackKind, reason: str, sources: list[str]
    ) -> Feedback: ...

    def all(self) -> list[Feedback]: ...

    def active(self, indicator: Indicator) -> list[Feedback]: ...


class ExportWriter(Protocol):
    def write(self, content: dict[str, Any], now: datetime) -> str:
        """Store the content in a new file and return its path."""
        ...
