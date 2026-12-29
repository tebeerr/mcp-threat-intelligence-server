"""SQLite store of analyst decisions, pending until a human confirms them."""

from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sqlite3

from ti_mcp.domain.models import Feedback, FeedbackKind, FeedbackStatus, Indicator

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NOT NULL,
    sources TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    confirmed_at TEXT,
    UNIQUE (indicator_type, indicator_value, kind, status)
)
"""


class SQLiteFeedback:
    """Raises `sqlite3.Error` or `OSError` on failure, except for `active`."""

    def __init__(self, path: Path) -> None:
        self._path = path

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self._path)) as connection:
            connection.execute(_SCHEMA)
            with connection:
                yield connection

    def request(
        self, indicator: Indicator, kind: FeedbackKind, reason: str, sources: list[str]
    ) -> Feedback:
        """Store a pending decision. A newer request replaces it under a new id."""
        now = datetime.now(timezone.utc).isoformat()
        with self._transaction() as connection:
            row = connection.execute(
                "INSERT OR REPLACE INTO feedback (indicator_type, indicator_value, kind, status,"
                " reason, sources, requested_at) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *",
                (
                    indicator.type.value,
                    indicator.value,
                    kind.value,
                    FeedbackStatus.PENDING.value,
                    reason,
                    json.dumps(sources),
                    now,
                ),
            ).fetchone()
        return _to_feedback(row)

    def all(self) -> list[Feedback]:
        with self._transaction() as connection:
            rows = connection.execute("SELECT * FROM feedback ORDER BY id").fetchall()
        return [_to_feedback(row) for row in rows]

    def active(self, indicator: Indicator) -> list[Feedback]:
        """Confirmed decisions. A storage failure means none, so it can never lower a risk."""
        try:
            return [
                entry
                for entry in self.all()
                if entry.status == FeedbackStatus.CONFIRMED and entry.indicator == indicator
            ]
        except (sqlite3.Error, OSError, ValueError) as exc:
            logger.warning("feedback_read_failed", extra={"error_type": type(exc).__name__})
            return []

    def confirm(self, feedback_id: int) -> bool:
        """Only the review command calls this. False when the pending entry is gone."""
        now = datetime.now(timezone.utc).isoformat()
        with self._transaction() as connection:
            updated = connection.execute(
                "UPDATE OR REPLACE feedback SET status = ?, confirmed_at = ?"
                " WHERE id = ? AND status = ?",
                (
                    FeedbackStatus.CONFIRMED.value,
                    now,
                    feedback_id,
                    FeedbackStatus.PENDING.value,
                ),
            ).rowcount
        return updated == 1

    def delete(self, feedback_id: int) -> bool:
        with self._transaction() as connection:
            deleted = connection.execute(
                "DELETE FROM feedback WHERE id = ?", (feedback_id,)
            ).rowcount
        return deleted == 1


def _to_feedback(row: tuple[object, ...]) -> Feedback:
    """`row` holds the columns in the order of the schema."""
    return Feedback.model_validate({
        "id": row[0],
        "indicator": {"type": row[1], "value": row[2]},
        "kind": row[3],
        "status": row[4],
        "reason": row[5],
        "dismissed_sources": json.loads(str(row[6])),
        "requested_at": row[7],
        "confirmed_at": row[8],
    })
