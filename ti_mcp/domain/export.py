"""Export of reported IOCs to a local file. Nothing is sent anywhere."""

import asyncio
from datetime import datetime, timezone

from ti_mcp.domain.alerts import AlertAnalysisService
from ti_mcp.domain.analysis import AnalysisService
from ti_mcp.domain.errors import ServiceError
from ti_mcp.domain.models import AttackTechnique, ErrorCode, Report, StixExport, TLPLevel
from ti_mcp.domain.ports import ExportWriter
from ti_mcp.domain.stix import EXPORTED_LEVELS, build_bundle
from ti_mcp.domain.validation import IndicatorValidationError


class ExportService:
    def __init__(
        self,
        analysis: AnalysisService,
        writer: ExportWriter,
        alerts: AlertAnalysisService | None = None,
    ) -> None:
        self._analysis = analysis
        self._writer = writer
        self._alerts = alerts

    async def export_stix(
        self, value: str | None, alert_id: str | None, tlp: TLPLevel
    ) -> StixExport:
        techniques: list[AttackTechnique] = []
        if value and not alert_id:
            reports = [await self._analysis.analyze(value)]
            not_analyzed = 0
        elif alert_id and not value:
            if self._alerts is None:
                raise ServiceError(
                    ErrorCode.SOURCE_UNAVAILABLE, "Wazuh alerts are not configured"
                )
            alert = await self._alerts.analyze_alert(alert_id)
            reports = [item.report for item in alert.indicators]
            techniques = alert.techniques
            not_analyzed = alert.not_analyzed
        else:
            raise IndicatorValidationError(
                "INVALID_INPUT", "Give either value or alert_id, not both"
            )

        exported: list[Report] = [r for r in reports if r.risk.level in EXPORTED_LEVELS]
        if not exported:
            raise ServiceError(
                ErrorCode.NOTHING_TO_EXPORT, "No indicator has a medium or high risk"
            )
        now = datetime.now(timezone.utc)
        bundle = build_bundle(exported, techniques, tlp, now)
        try:
            path = await asyncio.to_thread(self._writer.write, bundle, now)
        except OSError as exc:
            raise ServiceError(
                ErrorCode.INTERNAL_ERROR, "The export file could not be written"
            ) from exc
        return StixExport(
            path=path,
            tlp=tlp,
            indicators=[report.indicator for report in exported],
            skipped=len(reports) - len(exported),
            not_analyzed=not_analyzed,
            techniques=[technique.id for technique in techniques],
            limits=[
                "The file is only on this machine: review it before sharing it",
                "Only indicators with a medium or high risk are exported",
                "Agent names, rule descriptions and raw logs are left out",
            ],
        )
