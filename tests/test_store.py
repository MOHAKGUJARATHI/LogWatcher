"""Unit tests for store.db.Store."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

import pytest

from logwatch.store.db import Store


class FakeClock:
    """Deterministic UTC clock for Store tests."""

    def __init__(self, current: datetime) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current

    def advance(self, **kwargs: int) -> None:
        self.current = self.current + timedelta(**kwargs)


def test_wal_mode_user_version_and_higher_version_error(tmp_path: Path) -> None:
    """Verify WAL mode, user_version=1 on new DB, and RuntimeError when user_version > 1."""
    db_path = tmp_path / "nested" / "logwatch.db"
    with Store(db_path) as store:
        mode = store._conn.execute("PRAGMA journal_mode;").fetchone()[0]
        version = store._conn.execute("PRAGMA user_version;").fetchone()[0]
        assert str(mode).lower() == "wal"
        assert version == 1

    # Bump user_version > 1 and verify Store refuses to downgrade
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA user_version = 2;")
    conn.commit()
    conn.close()

    with pytest.raises(RuntimeError, match="Unsupported database schema version 2"):
        Store(db_path)

    conn = sqlite3.connect(str(db_path))
    assert conn.execute("PRAGMA user_version;").fetchone()[0] == 2
    conn.close()


def test_expandvars_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Store expands %APPDATA% environment variables in path."""
    appdata_dir = tmp_path / "AppDataRoaming"
    monkeypatch.setenv("APPDATA", str(appdata_dir))

    with Store("%APPDATA%\\logwatch\\logwatch.db") as store:
        assert store.path == appdata_dir / "logwatch" / "logwatch.db"
        assert store.path.exists()


def test_record_event_lifecycle_samples_cap_and_template_refresh(tmp_path: Path) -> None:
    """Verify record_event return value, counts, timestamps, template refresh, and 3-sample cap."""
    t0 = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(t0)

    with Store(tmp_path / "db.sqlite", clock=clock) as store:
        created1 = store.record_event(1, "DB timeout after <NUM>ms", "WARN", None, "line 1")
        clock.advance(minutes=5)
        created2 = store.record_event(1, "DB timeout after <*>ms", "WARN", None, "line 2")
        clock.advance(minutes=5)
        store.record_event(1, "DB timeout after <*>ms", "WARN", None, "line 3")
        clock.advance(minutes=5)
        store.record_event(1, "DB timeout after <*>ms", "WARN", None, "line 4 (dropped)")
        store.commit()

        assert created1 is True
        assert created2 is False

        tpl = store.get_template(1)
        assert tpl is not None
        assert tpl["template"] == "DB timeout after <*>ms"
        assert tpl["total_count"] == 4
        assert tpl["first_seen"] == t0.isoformat()
        assert tpl["last_seen"] == (t0 + timedelta(minutes=15)).isoformat()
        assert tpl["status"] == "new"

        samples = store._conn.execute(
            "SELECT raw_line_redacted FROM samples WHERE template_id = 1 ORDER BY id"
        ).fetchall()
        assert [r[0] for r in samples] == ["line 1", "line 2", "line 3"]


def test_hourly_counts_on_conflict_and_naive_datetime_to_utc(tmp_path: Path) -> None:
    """Verify ON CONFLICT hourly increments across hours and naive local-to-UTC conversion."""
    db_path = tmp_path / "hourly.db"
    h1_a = datetime(2026, 12, 17, 10, 15, 0, tzinfo=timezone.utc)
    h1_b = datetime(2026, 12, 17, 10, 45, 0, tzinfo=timezone.utc)
    h2 = datetime(2026, 12, 17, 11, 5, 0, tzinfo=timezone.utc)
    naive = datetime(2026, 12, 17, 14, 30, 0)
    expected_naive_utc = naive.astimezone().astimezone(timezone.utc)

    with Store(db_path) as store:
        store.record_event(7, "Cache miss", "INFO", h1_a)
        store.record_event(7, "Cache miss", "INFO", h1_b)
        store.record_event(7, "Cache miss", "INFO", h2)
        store.record_event(8, "Naive event", "INFO", naive)
        store.commit()

        counts = store.hourly_counts(7, since=datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc))
        assert counts == [
            ("2026-12-17T10:00:00+00:00", 2),
            ("2026-12-17T11:00:00+00:00", 1),
        ]

        naive_tpl = store.get_template(8)
        assert naive_tpl is not None
        assert naive_tpl["first_seen"] == expected_naive_utc.isoformat()


def test_level_keeps_highest_severity_and_status_is_preserved(tmp_path: Path) -> None:
    """Verify templates.level keeps highest severity (never overwritten by None) and status stays untouched."""
    t0 = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    with Store(tmp_path / "sev.db") as store:
        store.record_event(1, "Worker error", "DEBUG", t0)
        store.set_status(1, "known")

        store.record_event(1, "Worker error", "INFO", t0 + timedelta(seconds=1))
        store.record_event(1, "Worker error", "ERROR", t0 + timedelta(seconds=2))
        store.record_event(1, "Worker error", "WARN", t0 + timedelta(seconds=3))
        store.record_event(1, "Worker error", None, t0 + timedelta(seconds=4))
        store.commit()

        tpl = store.get_template(1)
        assert tpl is not None
        assert tpl["level"] == "ERROR"
        assert tpl["status"] == "known"

        store.record_event(1, "Worker error", "CRITICAL", t0 + timedelta(seconds=5))
        assert store.get_template(1)["level"] == "CRITICAL"


def test_set_status_get_template_and_list_templates_ordering(tmp_path: Path) -> None:
    """Verify ordering modes, KeyError/None on unknown id, and ValueError on bad order."""
    base = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    with Store(tmp_path / "order.db") as store:
        assert store.get_template(999) is None
        with pytest.raises(KeyError):
            store.set_status(999, "muted")

        # id=1: first_seen earliest, count=1, last_seen middle
        store.record_event(1, "tpl-1", "WARN", base)
        # id=2: first_seen middle, count=3, last_seen earliest (older than base+5m)
        store.record_event(2, "tpl-2", "ERROR", base + timedelta(minutes=1))
        store.record_event(2, "tpl-2", "ERROR", base + timedelta(minutes=2))
        store.record_event(2, "tpl-2", "ERROR", base + timedelta(minutes=3))
        # id=3: first_seen latest, count=2, last_seen latest
        store.record_event(3, "tpl-3", "INFO", base + timedelta(minutes=4))
        store.record_event(3, "tpl-3", "INFO", base + timedelta(minutes=5))
        store.set_status(3, "muted")
        store.commit()

        assert [r["id"] for r in store.list_templates(order="count")] == [2, 3, 1]
        assert [r["id"] for r in store.list_templates(order="recent")] == [3, 2, 1]
        assert [r["id"] for r in store.list_templates(order="first_seen")] == [1, 2, 3]
        assert len(store.list_templates(order="count", limit=2)) == 2
        assert store.get_template(3)["status"] == "muted"

        with pytest.raises(ValueError):
            store.list_templates(order="bogus")


def test_alerts_events_source_state_and_reopen_persistence(tmp_path: Path) -> None:
    """Verify alerts, events, source_state round-trip, and close/reopen persistence."""
    db_path = tmp_path / "persist.db"
    t0 = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(t0)

    with Store(db_path, clock=clock) as store:
        store.record_event(10, "Payment failed", "ERROR", t0, "raw line")
        assert store.last_alert_time(10, "new") is None

        store.add_alert(10, "new", t0)
        store.add_alert(10, "spike", t0 + timedelta(minutes=5))
        store.add_alert(None, "silence", t0 + timedelta(minutes=10))
        store.add_event("restart", "service restarted", t0 + timedelta(minutes=1))
        store.save_source_state("C:\\logs\\app.log", "123:456", 2048)
        store.commit()

    # Reopen and verify persistence
    with Store(db_path, clock=clock) as reopened:
        assert reopened.get_template(10)["total_count"] == 1
        assert reopened.last_alert_time(10, "new") == t0
        assert reopened.last_alert_time(10, "spike") == t0 + timedelta(minutes=5)
        assert reopened.last_alert_time(None, "silence") == t0 + timedelta(minutes=10)
        assert reopened.load_source_state("C:\\logs\\app.log") == ("123:456", 2048)
        assert reopened.load_source_state("missing.log") is None

        ev_row = reopened._conn.execute("SELECT kind, detail, ts FROM events").fetchone()
        assert tuple(ev_row) == (
            "restart",
            "service restarted",
            (t0 + timedelta(minutes=1)).isoformat(),
        )
