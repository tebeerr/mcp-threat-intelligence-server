"""SQLite history of past verdicts: answers "is this indicator new here?".

Kept apart from the cache, which can be deleted at any time. A storage failure
never blocks an analysis: the report then has no history.
"""

from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timezone
import logging
from pathlib import Path
import sqlite3

from ti_mcp.domain.models import Indicator, IndicatorHistory, RiskLevel, VerdictChange

logger = logging.getLogger(__name__)

_MAX_CHANGES = 20
_SCHEMA = """
CREATE TABLE IF NOT EXISTS indicator_history (
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    first_analyzed TEXT NOT NULL,
    last_analyzed TEXT NOT NULL,
    times_analyzed INTEGER NOT NULL,
    last_risk TEXT,
    PRIMARY KEY (indicator_type, indicator_value)
);
CREATE TABLE IF NOT EXISTS indicator_alert (
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    PRIMARY KEY (indicator_type, indicator_value, alert_id)
);
CREATE TABLE IF NOT EXISTS verdict_change (
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    from_risk TEXT NOT NULL,
    to_risk TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS verdict_change_indicator
    ON verdict_change (indicator_type, indicator_value);
"""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SQLiteHistory:
    def __init__(self, path: Path, clock: Callable[[], datetime] = _utc_now) -> None:
        self._path = path
        self._clock = clock

    def _connect(self) -> sqlite3.Connection:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # Transactions are explicit here: parallel analyses must not lose a count.
        connection = sqlite3.connect(self._path, isolation_level=None)
        connection.executescript(_SCHEMA)
        return connection

    def get(self, indicator: Indicator) -> IndicatorHistory | None:
        """What is known before the current analysis. None when storage fails."""
        try:
            with closing(self._connect()) as connection:
                return self._read(connection, indicator)
        except (sqlite3.Error, OSError, ValueError) as exc:
            logger.warning("history_read_failed", extra={"error_type": type(exc).__name__})
            return None

    def record(
        self, indicator: Indicator, risk: RiskLevel, complete: bool, alert_id: str | None = None
    ) -> IndicatorHistory | None:
        """Store one analysis and return the history from before it.

        An incomplete analysis is counted, but its risk is not kept: a source
        outage must not appear as a change of verdict.
        """
        key = (indicator.type.value, indicator.value)
        now = self._clock().isoformat()
        try:
            with closing(self._connect()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                before = self._read(connection, indicator)
                connection.execute(
                    "INSERT INTO indicator_history VALUES (?, ?, ?, ?, 1, ?)"
                    " ON CONFLICT DO UPDATE SET last_analyzed = excluded.last_analyzed,"
                    " times_analyzed = times_analyzed + 1,"
                    " last_risk = COALESCE(excluded.last_risk, last_risk)",
                    (*key, now, now, risk.value if complete else None),
                )
                if alert_id is not None:
                    connection.execute(
                        "INSERT OR IGNORE INTO indicator_alert VALUES (?, ?, ?)", (*key, alert_id)
                    )
                if complete and before.last_risk not in (None, risk):
                    connection.execute(
                        "INSERT INTO verdict_change VALUES (?, ?, ?, ?, ?)",
                        (*key, now, before.last_risk, risk.value),
                    )
                connection.execute("COMMIT")
                return before
        except (sqlite3.Error, OSError, ValueError) as exc:
            logger.warning("history_write_failed", extra={"error_type": type(exc).__name__})
            return None

    @staticmethod
    def _read(connection: sqlite3.Connection, indicator: Indicator) -> IndicatorHistory:
        key = (indicator.type.value, indicator.value)
        row = connection.execute(
            "SELECT first_analyzed, last_analyzed, times_analyzed, last_risk FROM indicator_history"
            " WHERE indicator_type = ? AND indicator_value = ?",
            key,
        ).fetchone()
        if row is None:
            return IndicatorHistory(is_new=True)
        alerts = connection.execute(
            "SELECT COUNT(*) FROM indicator_alert WHERE indicator_type = ? AND indicator_value = ?",
            key,
        ).fetchone()[0]
        changes = connection.execute(
            "SELECT changed_at, from_risk, to_risk FROM verdict_change"
            " WHERE indicator_type = ? AND indicator_value = ?"
            " ORDER BY changed_at DESC LIMIT ?",
            (*key, _MAX_CHANGES),
        ).fetchall()
        return IndicatorHistory(
            is_new=False,
            first_analyzed=row[0],
            last_analyzed=row[1],
            times_analyzed=row[2],
            alert_count=alerts,
            last_risk=row[3],
            verdict_changes=[
                VerdictChange(changed_at=at, from_risk=old, to_risk=new)
                for at, old, new in changes
            ],
        )
