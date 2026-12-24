"""Unit and CLI tests for report, status, mute, ack, and watch lock guard."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3

import pytest
from typer.testing import CliRunner

from logwatch.cli import app
from logwatch.config import Settings
from logwatch.pipeline.detector import Detector
from logwatch.pipeline.runner import Outcome
from logwatch.store.db import Store

runner = CliRunner()


def _write_cfg(tmp_path: Path, db_path: Path) -> Path:
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(f"db_path: {str(db_path)!r}\n", encoding="utf-8")
    return cfg


def _seed_db(db_path: Path, now: datetime) -> None:
    """Seed a DB with templates spanning multiple hours, samples, statuses, and alerts."""
    with Store(db_path, clock=lambda: now) as store:
        # id=1: recent burst in current hour (count 5)
        for i in range(5):
            store.record_event(
                1,
                "DB timeout after <NUM>ms",
                "ERROR",
                now - timedelta(minutes=i),
                f"timeout sample {i}",
            )
        store.add_alert(1, "new", now - timedelta(minutes=5))
        store.add_alert(1, "spike", now - timedelta(minutes=1))

        # id=2: muted template with 2 events in current hour
        store.record_event(2, "Disk full warning", "WARN", now - timedelta(minutes=10), "disk sample")
        store.record_event(2, "Disk full warning", "WARN", now - timedelta(minutes=8))
        store.set_status(2, "muted")
        store.add_alert(2, "new", now - timedelta(minutes=10))

        # id=3: old template from 48 hours ago (should be hidden by --since 24h)
        old_ts = now - timedelta(hours=48)
        for _ in range(10):
            store.record_event(3, "Old archive error", "CRITICAL", old_ts, "old sample")
        store.add_alert(3, "new", old_ts)

        # id=4: template with Rich markup and ANSI ESC characters
        store.record_event(
            4,
            "[bold red]x[/] \x1b[31mboom",
            "ERROR",
            now - timedelta(minutes=2),
            "[italic]s[/] \x1b[32mline",
        )
        store.add_alert(4, "new", now - timedelta(minutes=2))
        store.commit()


def test_all_commands_missing_db_exit_1_with_message(tmp_path: Path) -> None:
    """Verify report, status, mute, and ack exit 1 with message when DB does not exist."""
    db_path = tmp_path / "missing" / "logwatch.db"
    cfg = _write_cfg(tmp_path, db_path)

    for args in (
        ["report", "--config", str(cfg)],
        ["status", "--config", str(cfg)],
        ["mute", "1", "--config", str(cfg)],
        ["ack", "1", "--config", str(cfg)],
    ):
        res = runner.invoke(app, args)
        assert res.exit_code == 1
        assert "No database yet. Run: logwatch watch <file>" in res.output
        assert not db_path.exists()
        assert not db_path.parent.exists()


def test_open_existing_read_only_and_wrong_user_version(tmp_path: Path) -> None:
    """Verify read_only sets query_only=ON and wrong user_version exits 1 cleanly."""
    db_path = tmp_path / "ro.db"
    with Store(db_path):
        pass

    with Store.open_existing(db_path, read_only=True) as ro_store:
        with pytest.raises(sqlite3.OperationalError):
            ro_store._conn.execute("UPDATE templates SET status = 'muted' WHERE id = 1")

    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA user_version = 2;")
    conn.commit()
    conn.close()

    cfg = _write_cfg(tmp_path, db_path)
    res = runner.invoke(app, ["report", "--config", str(cfg)])
    assert res.exit_code == 1
    assert "Database was created by a different version" in res.output


_FIXED_NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)


def _freeze_cli_datetime(monkeypatch: pytest.MonkeyPatch, fixed: datetime) -> None:
    """Freeze ``logwatch.cli.datetime.now`` to ``fixed``."""

    class _FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):  # type: ignore[override]
            return fixed if tz is None else fixed.astimezone(tz)

    monkeypatch.setattr("logwatch.cli.datetime", _FrozenDateTime)


def test_report_ordering_top_since_status_detail_and_sanitization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify report ordering, --top, --since (hour resolution), --status, --id, and markup escaping."""
    _freeze_cli_datetime(monkeypatch, _FIXED_NOW)
    now = _FIXED_NOW
    db_path = tmp_path / "rep.db"
    _seed_db(db_path, now)
    cfg = _write_cfg(tmp_path, db_path)

    # Default --since 24h hides id=3 (48h old), orders id=1 (5) before id=2 (2) and id=4 (1)
    res = runner.invoke(app, ["report", "--config", str(cfg)])
    assert res.exit_code == 0
    assert "DB timeout after <NUM>ms" in res.output
    assert "Old archive error" not in res.output
    assert res.output.index("DB timeout") < res.output.index("Disk full warning")
    # Markup and ESC rendered literally without ANSI escape sequence
    assert "[bold red]x[/]" in res.output
    assert "\x1b" not in res.output

    # --since 30m includes current hour's count
    res_30m = runner.invoke(app, ["report", "--since", "30m", "--config", str(cfg)])
    assert res_30m.exit_code == 0
    assert "DB timeout after <NUM>ms" in res_30m.output

    # --since 7d includes id=3 and puts it first (count=10)
    res_7d = runner.invoke(app, ["report", "--since", "7d", "--top", "1", "--config", str(cfg)])
    assert res_7d.exit_code == 0
    assert "Old archive error" in res_7d.output
    assert "DB timeout after <NUM>ms" not in res_7d.output

    # --status muted shows only id=2
    res_muted = runner.invoke(app, ["report", "--status", "muted", "--config", str(cfg)])
    assert res_muted.exit_code == 0
    assert "Disk full warning" in res_muted.output
    assert "DB timeout after <NUM>ms" not in res_muted.output

    # --id 1 detail view shows samples, hourly counts, and alerts
    res_detail = runner.invoke(app, ["report", "--id", "1", "--config", str(cfg)])
    assert res_detail.exit_code == 0
    assert "Template #1" in res_detail.output
    assert "timeout sample 0" in res_detail.output
    assert "Hourly Counts (last 24h)" in res_detail.output
    assert "Alert History" in res_detail.output
    assert "spike" in res_detail.output

    # --id unknown -> exit 1
    assert runner.invoke(app, ["report", "--id", "999", "--config", str(cfg)]).exit_code == 1


def test_report_user_errors_no_traceback(tmp_path: Path) -> None:
    """Verify invalid --since, --top < 1, invalid --status, and locked DB exit 1 cleanly."""
    now = _FIXED_NOW
    db_path = tmp_path / "err.db"
    _seed_db(db_path, now)
    cfg = _write_cfg(tmp_path, db_path)

    for bad_args in (
        ["report", "--since", "2w", "--config", str(cfg)],
        ["report", "--since", "0h", "--config", str(cfg)],
        ["report", "--top", "0", "--config", str(cfg)],
        ["report", "--status", "bogus", "--config", str(cfg)],
    ):
        res = runner.invoke(app, bad_args)
        assert res.exit_code != 0
        assert "Traceback" not in res.output


def test_database_locked_error_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify OperationalError('database is locked') prints friendly message and exits 1."""
    db_path = tmp_path / "locked.db"
    with Store(db_path):
        pass
    cfg = _write_cfg(tmp_path, db_path)

    def raise_locked(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(Store, "open_existing", classmethod(raise_locked))
    res = runner.invoke(app, ["status", "--config", str(cfg)])
    assert res.exit_code == 1
    assert "Database busy, try again in a moment" in res.output


def test_mute_ack_undo_and_live_detector_mute(tmp_path: Path) -> None:
    """Verify mute/ack/undo transitions, error cases, and live mute effect on Detector."""
    now = _FIXED_NOW
    db_path = tmp_path / "mute.db"
    _seed_db(db_path, now)
    cfg = _write_cfg(tmp_path, db_path)

    # ack on already-muted id=2 fails cleanly
    res_ack_muted = runner.invoke(app, ["ack", "2", "--config", str(cfg)])
    assert res_ack_muted.exit_code == 1
    assert "2 is muted; use mute --undo first" in res_ack_muted.output

    # unknown id fails cleanly
    assert runner.invoke(app, ["mute", "999", "--config", str(cfg)]).exit_code == 1
    assert runner.invoke(app, ["ack", "999", "--config", str(cfg)]).exit_code == 1

    # ack on new id=1 -> known
    assert runner.invoke(app, ["ack", "1", "--config", str(cfg)]).exit_code == 0
    with Store.open_existing(db_path, read_only=True) as s:
        assert s.get_template(1)["status"] == "known"

    # mute --undo on id=2 -> known
    assert runner.invoke(app, ["mute", "2", "--undo", "--config", str(cfg)]).exit_code == 0
    with Store.open_existing(db_path, read_only=True) as s:
        assert s.get_template(2)["status"] == "known"

    # Live mute via CLI while Detector is open on a separate Store connection
    with Store(db_path) as det_store:
        det_store.record_event(50, "Live mute target", "ERROR", now)
        det_store.commit()
        det = Detector(det_store, Settings(db_path=str(db_path)))

        assert runner.invoke(app, ["mute", "50", "--config", str(cfg)]).exit_code == 0
        assert det.observe(Outcome(50, "Live mute target", True, "ERROR", now)) == []


def test_status_alive_stale_and_corrupted_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify status output with alive, stale, empty, and corrupted watch.lock.json files."""
    _freeze_cli_datetime(monkeypatch, _FIXED_NOW)
    now = _FIXED_NOW
    db_path = tmp_path / "stat.db"
    lock_path = tmp_path / "watch.lock.json"
    _seed_db(db_path, now)
    cfg = _write_cfg(tmp_path, db_path)

    # Alive lock
    lock_path.write_text(
        json.dumps(
            {
                "pid": 4242,
                "file": "C:\\logs\\app.log",
                "started_at": now.isoformat(),
                "updated_at": now.isoformat(),
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("logwatch.cli.psutil.pid_exists", lambda pid: pid == 4242)
    res_alive = runner.invoke(app, ["status", "--config", str(cfg)])
    assert res_alive.exit_code == 0
    assert "running (pid 4242, file C:\\logs\\app.log, since " in res_alive.output
    assert "Last 5 Alerts" in res_alive.output
    assert "Templates: 4" in res_alive.output

    # Stale lock (dead PID)
    monkeypatch.setattr("logwatch.cli.psutil.pid_exists", lambda _pid: False)
    res_stale = runner.invoke(app, ["status", "--config", str(cfg)])
    assert res_stale.exit_code == 0
    assert "Watcher: not running" in res_stale.output

    # Empty and corrupted lock files -> not running (no crash)
    for bad_content in ("", "{not-json"):
        lock_path.write_text(bad_content, encoding="utf-8")
        res_bad = runner.invoke(app, ["status", "--config", str(cfg)])
        assert res_bad.exit_code == 0
        assert "Watcher: not running" in res_bad.output


def test_watch_lock_guard_refuses_second_overwrites_stale_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify watch refuses live lock, overwrites stale/corrupt lock, and removes lock on shutdown."""
    db_path = tmp_path / "guard.db"
    log_file = tmp_path / "app.log"
    log_file.write_text("2026-12-22T10:00:00Z ERROR boom\n", encoding="utf-8")
    cfg = _write_cfg(tmp_path, db_path)
    lock_path = tmp_path / "watch.lock.json"

    _freeze_cli_datetime(monkeypatch, _FIXED_NOW)
    now_iso = _FIXED_NOW.isoformat()
    lock_path.write_text(
        json.dumps(
            {
                "pid": 9999,
                "file": str(log_file),
                "started_at": now_iso,
                "updated_at": now_iso,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("logwatch.cli.psutil.pid_exists", lambda pid: pid == 9999)
    res_blocked = runner.invoke(
        app, ["watch", str(log_file), "--no-notify", "--config", str(cfg)]
    )
    assert res_blocked.exit_code == 1
    assert "Another watcher (pid 9999) is using this database" in res_blocked.output
    # Must NOT delete the live watcher's lock
    assert lock_path.exists()

    # Corrupted/stale lock is overwritten, and lock is removed on clean shutdown
    lock_path.write_text("{broken", encoding="utf-8")

    def stop_now(_sec: float) -> None:
        assert lock_path.exists()
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        assert data["pid"] == os.getpid()
        raise KeyboardInterrupt

    monkeypatch.setattr("logwatch.cli.time.sleep", stop_now)
    res_ok = runner.invoke(
        app, ["watch", str(log_file), "--from-start", "--no-notify", "--config", str(cfg)]
    )
    assert res_ok.exit_code == 0
    assert not lock_path.exists()


def test_write_lock_refresh_retries_and_skips_without_deleting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify lock refresh retries transient PermissionError twice then succeeds, and skips after 5 failures."""
    from logwatch.cli import _write_lock_refresh

    lock_path = tmp_path / "watch.lock.json"
    lock_path.write_text('{"pid": 1, "updated_at": "old"}', encoding="utf-8")

    real_replace = os.replace
    attempts = {"n": 0}
    waits: list[float] = []

    def flaky_replace(src, dst):
        attempts["n"] += 1
        if attempts["n"] <= 2:
            raise PermissionError(5, "Access is denied")
        return real_replace(src, dst)

    monkeypatch.setattr("logwatch.cli.os.replace", flaky_replace)
    _write_lock_refresh(lock_path, {"pid": 1, "updated_at": "new"}, sleep_fn=waits.append)
    assert attempts["n"] == 3
    assert waits == [0.02, 0.02]
    assert json.loads(lock_path.read_text(encoding="utf-8"))["updated_at"] == "new"

    # Persistent OSError: 5 attempts, never crashes, never deletes the lock
    attempts["n"] = 0
    waits.clear()

    def always_fail(src, dst):
        attempts["n"] += 1
        raise PermissionError(5, "Access is denied")

    monkeypatch.setattr("logwatch.cli.os.replace", always_fail)
    _write_lock_refresh(lock_path, {"pid": 1, "updated_at": "newer"}, sleep_fn=waits.append)
    assert attempts["n"] == 5
    assert waits == [0.02, 0.02, 0.02, 0.02]
    assert lock_path.exists()
    assert json.loads(lock_path.read_text(encoding="utf-8"))["updated_at"] == "new"
