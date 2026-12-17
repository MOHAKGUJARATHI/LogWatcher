"""Unit tests for store.retention.purge_samples."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from logwatch.store.db import Store
from logwatch.store.retention import purge_samples


def test_purge_samples_removes_only_old_samples_and_keeps_other_tables(tmp_path: Path) -> None:
    """Verify purge_samples deletes old samples only while keeping templates, counts, and alerts."""
    now = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
    old_ts = now - timedelta(days=8)
    recent_ts = now - timedelta(days=2)

    with Store(tmp_path / "retention.db", clock=lambda: now) as store:
        store.record_event(1, "Old and new error", "ERROR", old_ts, "old sample 1")
        store.record_event(1, "Old and new error", "ERROR", old_ts + timedelta(minutes=1), "old sample 2")
        store.record_event(1, "Old and new error", "ERROR", recent_ts, "recent sample")
        store.add_alert(1, "new", old_ts)
        store.commit()

        deleted = purge_samples(store, older_than_days=7)
        assert deleted == 2

        remaining_samples = store._conn.execute(
            "SELECT raw_line_redacted FROM samples ORDER BY id"
        ).fetchall()
        assert [r[0] for r in remaining_samples] == ["recent sample"]

        tpl = store.get_template(1)
        assert tpl is not None
        assert tpl["total_count"] == 3

        counts = store.hourly_counts(1, since=old_ts - timedelta(hours=1))
        assert sum(c for _, c in counts) == 3

        assert store.last_alert_time(1, "new") == old_ts
