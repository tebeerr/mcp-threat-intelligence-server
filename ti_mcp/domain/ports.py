"""Interfaces the domain needs; connectors implement them."""

from typing import Any, Protocol

from ti_mcp.domain.models import AttackTechnique, Indicator, SourceResult


class ThreatIntelConnector(Protocol):
    name: str

    async def lookup(self, indicator: Indicator) -> SourceResult: ...


class AlertSource(Protocol):
    async def list_alerts(
        self, limit: int, min_level: int, since_hours: int
    ) -> list[dict[str, Any]]: ...

    async def get_alert(self, alert_id: str) -> dict[str, Any]: ...


class TechniqueCatalog(Protocol):
    async def get(self, technique_id: str) -> AttackTechnique | None: ...


class ResultCache(Protocol):
    def get(self, source: str, indicator: Indicator) -> SourceResult | None: ...

    def put(self, source: str, indicator: Indicator, result: SourceResult) -> None: ...
