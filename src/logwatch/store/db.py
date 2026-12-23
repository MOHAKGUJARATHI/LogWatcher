"""SQLite WAL storage backend."""

from collections.abc import Callable
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
from typing import Any

_VALID_STATUSES = frozenset({"new", "known", "resolved", "muted"})
_LEVEL_RANK: dict[str, int] = {
    "TRACE": 0,
    "DEBUG": 1,
    "INFO": 2,
    "WARN": 3,
    "ERROR": 4,
    "CRITICAL": 5,
}
_ORDER_CLAUSES: dict[str, str] = {
    "count": "total_count DESC, id ASC",
    "recent": "last_seen DESC, id ASC",
    "first_seen": "first_seen ASC, id ASC",
}

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS templates (
    id INTEGER PRIMARY KEY,
    template TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    total_count INTEGER NOT NULL,
    level TEXT,
    status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new', 'known', 'resolved', 'muted')),
    explanation_json TEXT
);

CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    template_id INTEGER NOT NULL,
    raw_line_redacted TEXT NOT NULL,
    ts TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hourly_counts (
    template_id INTEGER NOT NULL,
    hour TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (template_id, hour)
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    template_id INTEGER,
    type TEXT NOT NULL CHECK(type IN ('new', 'spike', 'correlated', 'silence')),
    sent_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK(kind IN ('commit', 'restart', 'config_change')),
    detail TEXT,
    ts TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_state (
    source_path TEXT PRIMARY KEY,
    inode_or_id TEXT,
    byte_offset INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_samples_template_id ON samples(template_id);
CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_lookup ON alerts(template_id, type, sent_at);
"""


def _higher_level(existing: str | None, incoming: str | None) -> str | None:
    """Return the higher severity between ``existing`` and ``incoming``."""
    if incoming is None:
        return existing
    if existing is None:
        return incoming
    existing_rank = _LEVEL_RANK.get(existing.upper(), -1)
    incoming_rank = _LEVEL_RANK.get(incoming.upper(), -1)
    return incoming if incoming_rank > existing_rank else existing


class Store:
    """SQLite WAL-backed store for templates, samples, counts, alerts, events, and tail state."""

    def __init__(
        self,
        path: str | Path,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        """Open or initialize the SQLite database at ``path``."""
        expanded = os.path.expandvars(str(path))
        self.path = Path(expanded)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock

        self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    @classmethod
    def open_existing(
        cls,
        path: str | Path,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        read_only: bool = False,
    ) -> "Store":
        """Open an existing SQLite DB without creating it or changing schema.

        Raises ``FileNotFoundError`` if the database file does not exist, and
        ``RuntimeError`` if ``PRAGMA user_version`` is not 1.
        """
        db_path = Path(os.path.expandvars(str(path)))
        if not db_path.is_file():
            raise FileNotFoundError(f"Database not found: {db_path}")

        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        try:
            version = int(conn.execute("PRAGMA user_version;").fetchone()[0])
            if version != 1:
                raise RuntimeError("Database was created by a different version")
            if read_only:
                conn.execute("PRAGMA query_only=ON;")
            else:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
        except Exception:
            conn.close()
            raise

        instance = cls.__new__(cls)
        instance.path = db_path
        instance._clock = clock
        instance._conn = conn
        return instance

    def _init_db(self) -> None:
        """Configure PRAGMAs, verify schema version, and create tables/indexes."""
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")

        version = int(self._conn.execute("PRAGMA user_version;").fetchone()[0])
        if version > 1:
            self._conn.close()
            raise RuntimeError(
                f"Unsupported database schema version {version}; expected <= 1."
            )

        self._conn.executescript(_SCHEMA_SQL)
        if version == 0:
            self._conn.execute("PRAGMA user_version = 1;")
            self._conn.commit()

    def _to_utc(self, ts: datetime | None) -> datetime:
        """Convert a datetime (or None via clock) to a UTC-aware datetime."""
        dt = self._clock() if ts is None else ts
        if dt.tzinfo is None:
            dt = dt.astimezone()
        return dt.astimezone(timezone.utc)

    def now_utc(self) -> datetime:
        """Return the current time from the store's clock as a UTC datetime."""
        return self._to_utc(None)

    def record_event(
        self,
        cluster_id: int,
        template: str,
        level: str | None,
        ts: datetime | None,
        sample_line: str | None = None,
    ) -> bool:
        """Record a mined log event and return True if a new template row was created.

        Does not commit automatically; callers should call ``commit()`` per batch.
        """
        utc_ts = self._to_utc(ts)
        ts_iso = utc_ts.isoformat()
        hour_iso = utc_ts.replace(minute=0, second=0, microsecond=0).isoformat()

        existing = self._conn.execute(
            "SELECT level FROM templates WHERE id = ?",
            (cluster_id,),
        ).fetchone()

        if existing is None:
            self._conn.execute(
                """
                INSERT INTO templates (id, template, first_seen, last_seen, total_count, level, status)
                VALUES (?, ?, ?, ?, 1, ?, 'new')
                """,
                (cluster_id, template, ts_iso, ts_iso, level),
            )
            created = True
        else:
            best_level = _higher_level(existing["level"], level)
            self._conn.execute(
                """
                UPDATE templates
                SET template = ?, last_seen = ?, total_count = total_count + 1, level = ?
                WHERE id = ?
                """,
                (template, ts_iso, best_level, cluster_id),
            )
            created = False

        self._conn.execute(
            """
            INSERT INTO hourly_counts (template_id, hour, count)
            VALUES (?, ?, 1)
            ON CONFLICT(template_id, hour) DO UPDATE SET count = count + 1
            """,
            (cluster_id, hour_iso),
        )

        if sample_line is not None:
            sample_count = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM samples WHERE template_id = ?",
                    (cluster_id,),
                ).fetchone()[0]
            )
            if sample_count < 3:
                self._conn.execute(
                    "INSERT INTO samples (template_id, raw_line_redacted, ts) VALUES (?, ?, ?)",
                    (cluster_id, sample_line, ts_iso),
                )

        return created

    def set_status(self, template_id: int, status: str) -> None:
        """Update the status of ``template_id``, raising KeyError if not found."""
        if status not in _VALID_STATUSES:
            raise ValueError(f"Invalid status: {status!r}")
        cur = self._conn.execute(
            "UPDATE templates SET status = ? WHERE id = ?",
            (status, template_id),
        )
        if cur.rowcount == 0:
            raise KeyError(f"Template {template_id} not found")

    def set_explanation(self, template_id: int, explanation_json: str) -> None:
        """Store ``explanation_json`` for ``template_id`` without committing."""
        cur = self._conn.execute(
            "UPDATE templates SET explanation_json = ? WHERE id = ?",
            (explanation_json, template_id),
        )
        if cur.rowcount == 0:
            raise KeyError(f"Template {template_id} not found")

    def get_explanation(self, template_id: int) -> str | None:
        """Return stored ``explanation_json`` for ``template_id``, or None if unset."""
        row = self._conn.execute(
            "SELECT explanation_json FROM templates WHERE id = ?",
            (template_id,),
        ).fetchone()
        if row is None:
            return None
        val = row["explanation_json"]
        return str(val) if val is not None else None

    def get_template(self, template_id: int) -> dict[str, Any] | None:
        """Return template row as a dict, or None if ``template_id`` does not exist."""
        row = self._conn.execute(
            "SELECT * FROM templates WHERE id = ?",
            (template_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    def list_templates(
        self, order: str = "count", limit: int = 50
    ) -> list[dict[str, Any]]:
        """List templates ordered by ``count``, ``recent``, or ``first_seen``."""
        order_clause = _ORDER_CLAUSES.get(order)
        if order_clause is None:
            raise ValueError(f"Unsupported order: {order!r}")
        rows = self._conn.execute(
            f"SELECT * FROM templates ORDER BY {order_clause} LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def report_templates(
        self,
        since: datetime | None = None,
        status: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Return template summaries filtered by optional ``since`` hour window and ``status``."""
        if status is not None and status not in _VALID_STATUSES:
            raise ValueError(f"Invalid status: {status!r}")

        if since is None:
            if status is not None:
                rows = self._conn.execute(
                    """
                    SELECT id, template, first_seen, last_seen, total_count AS window_count, level, status
                    FROM templates
                    WHERE status = ?
                    ORDER BY total_count DESC, id ASC
                    LIMIT ?
                    """,
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT id, template, first_seen, last_seen, total_count AS window_count, level, status
                    FROM templates
                    ORDER BY total_count DESC, id ASC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(row) for row in rows]

        since_hour = (
            self._to_utc(since)
            .replace(minute=0, second=0, microsecond=0)
            .isoformat()
        )
        if status is not None:
            rows = self._conn.execute(
                """
                SELECT t.id, t.template, t.first_seen, t.last_seen,
                       SUM(h.count) AS window_count, t.level, t.status
                FROM templates t
                JOIN hourly_counts h ON h.template_id = t.id
                WHERE h.hour >= ? AND t.status = ?
                GROUP BY t.id
                HAVING SUM(h.count) > 0
                ORDER BY window_count DESC, t.id ASC
                LIMIT ?
                """,
                (since_hour, status, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT t.id, t.template, t.first_seen, t.last_seen,
                       SUM(h.count) AS window_count, t.level, t.status
                FROM templates t
                JOIN hourly_counts h ON h.template_id = t.id
                WHERE h.hour >= ?
                GROUP BY t.id
                HAVING SUM(h.count) > 0
                ORDER BY window_count DESC, t.id ASC
                LIMIT ?
                """,
                (since_hour, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_samples(
        self, template_id: int, limit: int = 3
    ) -> list[dict[str, Any]]:
        """Return up to ``limit`` redacted sample rows for ``template_id``."""
        rows = self._conn.execute(
            """
            SELECT id, template_id, raw_line_redacted, ts
            FROM samples
            WHERE template_id = ?
            ORDER BY id ASC
            LIMIT ?
            """,
            (template_id, limit),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_alerts(
        self, template_id: int | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Return recent alerts, optionally filtered to a single ``template_id``."""
        if template_id is not None:
            rows = self._conn.execute(
                """
                SELECT id, template_id, type, sent_at
                FROM alerts
                WHERE template_id = ?
                ORDER BY sent_at DESC, id DESC
                LIMIT ?
                """,
                (template_id, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT a.id, a.template_id, a.type, a.sent_at, t.template
                FROM alerts a
                LEFT JOIN templates t ON t.id = a.template_id
                ORDER BY a.sent_at DESC, a.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def summary_stats(self) -> dict[str, Any]:
        """Return aggregate template count, total events, and newest ``last_seen``."""
        row = self._conn.execute(
            """
            SELECT COUNT(*) AS template_count,
                   COALESCE(SUM(total_count), 0) AS total_events,
                   MAX(last_seen) AS newest_last_seen
            FROM templates
            """
        ).fetchone()
        return {
            "template_count": int(row["template_count"]),
            "total_events": int(row["total_events"]),
            "newest_last_seen": row["newest_last_seen"],
        }

    def hourly_counts(
        self, template_id: int, since: datetime
    ) -> list[tuple[str, int]]:
        """Return ``(hour_iso, count)`` pairs for ``template_id`` since ``since``."""
        since_hour = (
            self._to_utc(since)
            .replace(minute=0, second=0, microsecond=0)
            .isoformat()
        )
        rows = self._conn.execute(
            """
            SELECT hour, count
            FROM hourly_counts
            WHERE template_id = ? AND hour >= ?
            ORDER BY hour ASC
            """,
            (template_id, since_hour),
        ).fetchall()
        return [(str(row["hour"]), int(row["count"])) for row in rows]

    def save_source_state(
        self, path: str | Path, file_id: str | None, offset: int
    ) -> None:
        """Persist a tailer's ``(file_id, offset)`` state for ``path``."""
        updated_at = self.now_utc().isoformat()
        self._conn.execute(
            """
            INSERT INTO source_state (source_path, inode_or_id, byte_offset, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(source_path) DO UPDATE SET
                inode_or_id = excluded.inode_or_id,
                byte_offset = excluded.byte_offset,
                updated_at = excluded.updated_at
            """,
            (str(path), file_id, offset, updated_at),
        )

    def load_source_state(
        self, path: str | Path
    ) -> tuple[str | None, int] | None:
        """Load the saved ``(file_id, offset)`` for ``path``, or None if absent."""
        row = self._conn.execute(
            "SELECT inode_or_id, byte_offset FROM source_state WHERE source_path = ?",
            (str(path),),
        ).fetchone()
        if row is None:
            return None
        return (row["inode_or_id"], int(row["byte_offset"]))

    def add_alert(
        self,
        template_id: int | None,
        type: str,
        sent_at: datetime | None = None,
    ) -> int:
        """Record a sent alert and return its row id."""
        sent_iso = self._to_utc(sent_at).isoformat()
        cur = self._conn.execute(
            "INSERT INTO alerts (template_id, type, sent_at) VALUES (?, ?, ?)",
            (template_id, type, sent_iso),
        )
        assert cur.lastrowid is not None
        return int(cur.lastrowid)

    def last_alert_time(
        self, template_id: int | None, type: str
    ) -> datetime | None:
        """Return the most recent ``sent_at`` UTC datetime for ``(template_id, type)``."""
        if template_id is None:
            row = self._conn.execute(
                """
                SELECT sent_at FROM alerts
                WHERE template_id IS NULL AND type = ?
                ORDER BY sent_at DESC, id DESC LIMIT 1
                """,
                (type,),
            ).fetchone()
        else:
            row = self._conn.execute(
                """
                SELECT sent_at FROM alerts
                WHERE template_id = ? AND type = ?
                ORDER BY sent_at DESC, id DESC LIMIT 1
                """,
                (template_id, type),
            ).fetchone()
        if row is None:
            return None
        return datetime.fromisoformat(str(row["sent_at"]))

    def add_event(
        self, kind: str, detail: str, ts: datetime | None = None
    ) -> int:
        """Record a lifecycle/system event and return its row id."""
        ts_iso = self._to_utc(ts).isoformat()
        cur = self._conn.execute(
            "INSERT INTO events (kind, detail, ts) VALUES (?, ?, ?)",
            (kind, detail, ts_iso),
        )
        assert cur.lastrowid is not None
        return int(cur.lastrowid)

    def delete_samples_before(self, cutoff: datetime) -> int:
        """Delete sample rows older than ``cutoff`` and return deleted row count."""
        cutoff_iso = self._to_utc(cutoff).isoformat()
        cur = self._conn.execute(
            "DELETE FROM samples WHERE ts < ?",
            (cutoff_iso,),
        )
        return int(cur.rowcount)

    def commit(self) -> None:
        """Commit the current SQLite transaction."""
        self._conn.commit()

    def close(self) -> None:
        """Close the SQLite connection."""
        self._conn.close()

    def __enter__(self) -> "Store":
        """Enter context manager returning self."""
        return self

    def __exit__(self, *exc_info: object) -> None:
        """Close the database connection when exiting context."""
        self.close()
