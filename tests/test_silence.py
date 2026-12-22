"""Unit tests for pipeline.silence.SilenceMonitor and silence bundling."""

from datetime import datetime, timezone
from pathlib import Path
import time

import pytest

from logwatch.alerts.bundler import Bundler
from logwatch.cli import run_watch
from logwatch.config import Settings
from logwatch.pipeline.detector import Detection
from logwatch.pipeline.silence import SilenceMonitor


class FakeClock:
    """Deterministic float monotonic clock."""

    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class RecordingNotifier:
    """Fake notifier capturing sent notifications."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []

    def notify(self, title: str, message: str, severity: str) -> None:
        self.calls.append((title, message, severity))


def test_chatty_source_emits_once_and_rearms_on_new_line() -> None:
    """Verify 40 lines + silence emits once (no repeat), and a new line re-arms."""
    clk = FakeClock(0.0)
    settings = Settings(silence_minutes=10.0, silence_min_lines=30, silence_active_window_minutes=30)
    mon = SilenceMonitor(settings, source_name="app.log", clock=clk)

    for _ in range(40):
        mon.note_line()
        clk.advance(1.0)

    # Not silent enough yet (last note_line was at t=39.0, clock is now at t=40.0)
    clk.advance(598.0)
    assert mon.check() == []

    # Hits 10 min (639.0 - 39.0 == 600.0) -> emits exactly one silence detection
    clk.advance(1.0)
    dets = mon.check()
    assert len(dets) == 1
    assert dets[0].kind == "silence"
    assert dets[0].template_id == 0
    assert dets[0].severity == "medium"
    assert dets[0].level == "WARN"
    assert dets[0].template == "No log output from app.log for 10 min"
    assert dets[0].detail["lines_before"] == 40
    assert dets[0].detail["silent_seconds"] == pytest.approx(600.0)

    # Still silent -> no repeat
    clk.advance(20.0)
    assert mon.check() == []

    # New line re-arms (still 40+1 lines inside active window ending at last line)
    mon.note_line()
    for _ in range(60):
        clk.advance(10.0)
        if _ < 59:
            assert mon.check() == []
    dets2 = mon.check()
    assert len(dets2) == 1
    assert dets2[0].kind == "silence"


def test_guards_min_lines_never_seen_dead_and_disabled() -> None:
    """Verify silence alerts are suppressed for low volume, no lines, dead process, and disabled."""
    clk = FakeClock(0.0)
    settings = Settings(silence_minutes=5.0, silence_min_lines=30)

    # Never saw any line
    mon_empty = SilenceMonitor(settings, "empty.log", clock=clk)
    clk.advance(600.0)
    assert mon_empty.check() == []

    # Fewer than silence_min_lines
    mon_quiet = SilenceMonitor(settings, "quiet.log", clock=clk)
    for _ in range(29):
        mon_quiet.note_line()
    clk.advance(300.0)
    assert mon_quiet.check() == []

    # is_alive False
    alive = {"ok": False}
    mon_dead = SilenceMonitor(settings, "cmd", clock=clk, is_alive=lambda: alive["ok"])
    for _ in range(35):
        mon_dead.note_line()
    clk.advance(300.0)
    assert mon_dead.check() == []

    # silence_enabled False
    mon_off = SilenceMonitor(Settings(silence_enabled=False, silence_minutes=5.0, silence_min_lines=30), "off", clock=clk)
    for _ in range(35):
        mon_off.note_line()
    clk.advance(300.0)
    assert mon_off.check() == []


def test_suspend_stall_grace_shifts_last_line_forward() -> None:
    """Verify a 1-hour jump between check() calls suppresses immediate alert and shifts deadline."""
    clk = FakeClock(0.0)
    settings = Settings(silence_minutes=10.0, silence_min_lines=30, poll_interval_seconds=1.0)
    mon = SilenceMonitor(settings, "app.log", clock=clk)

    for _ in range(40):
        mon.note_line()
    assert mon.check() == []

    # Machine slept / loop stalled for 1 hour -> shifts last_line_time, no alert
    clk.advance(3600.0)
    assert mon.check() == []

    # Now tick normally in 10s steps for 10 minutes
    emitted = []
    for i in range(60):
        clk.advance(10.0)
        res = mon.check()
        if i < 59:
            assert res == []
        emitted.extend(res)
    assert len(emitted) == 1


def test_old_burst_2h_before_single_line_does_not_trigger_silence() -> None:
    """Verify active window ends at last line (40 lines, 2h gap, 1 line, silence -> no alert)."""
    clk = FakeClock(0.0)
    settings = Settings(silence_minutes=10.0, silence_min_lines=30, silence_active_window_minutes=30)
    mon = SilenceMonitor(settings, "app.log", clock=clk)

    for _ in range(40):
        mon.note_line()
    mon.check()

    # 2 hours later, a single line arrives -> ring buffer resets, lines_before == 1
    clk.advance(7200.0)
    mon.note_line()
    mon.check()

    # Tick normally past silence_minutes -> only 1 line in active window -> no alert
    for _ in range(65):
        clk.advance(10.0)
        assert mon.check() == []


def test_watch_never_alerts_when_file_never_produced_a_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify watch mode never emits a silence alert for an idle file with zero lines since start."""
    log_file = tmp_path / "silent.log"
    log_file.write_text("", encoding="utf-8")
    cfg_file = tmp_path / "cfg.yaml"
    cfg_file.write_text(
        f"db_path: {str(tmp_path / 's.db')!r}\n"
        "silence_minutes: 0.1\n"
        "silence_min_lines: 1\n"
        "poll_interval_seconds: 1.0\n",
        encoding="utf-8",
    )
    clk = FakeClock(0.0)
    ticks = {"n": 0}

    def fake_sleep(sec: float) -> None:
        ticks["n"] += 1
        clk.advance(sec)
        if ticks["n"] >= 30:
            raise KeyboardInterrupt

    run_watch(
        file=log_file,
        from_start=True,
        config=cfg_file,
        no_notify=True,
        sleep_fn=fake_sleep,
        clock=clk,
    )
    out = capsys.readouterr().out
    assert "silence" not in out.lower()


def test_bundler_formats_silence_and_orders_spike_silence_new() -> None:
    """Verify silence pop-up title/message and bundle ordering: spike > silence > new."""
    clk = FakeClock(0.0)
    notifier = RecordingNotifier()
    bundler = Bundler(notifier, Settings(bundle_window_seconds=5.0), clock=clk)
    now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    silence_det = Detection(
        kind="silence",  # type: ignore[arg-type]
        template_id=0,
        template="No log output from app.log for 10 min",
        level="WARN",
        severity="medium",
        ts=now,
        detail={"silent_seconds": 600.0, "lines_before": 40},
    )
    bundler.submit(silence_det)
    clk.advance(5.0)
    bundler.flush_due()
    assert notifier.calls == [
        ("Logwatch: logs went quiet", "No log output from app.log for 10 min", "medium")
    ]

    # Bundle ordering within same severity: spike > silence > new
    bundler.submit(Detection("new", 1, "new-err", "ERROR", "medium", now, {}))
    bundler.submit(silence_det)
    bundler.submit(
        Detection("spike", 2, "spike-err", "ERROR", "medium", now, {"window_count": 20, "observed_factor": 5.0})
    )
    clk.advance(5.0)
    bundler.flush_due()
    title, msg, sev = notifier.calls[-1]
    assert title == "Logwatch: 3 alerts"
    assert sev == "medium"
    assert msg.index("spike-err") < msg.index("No log output") < msg.index("new-err")


def test_note_line_100k_calls_under_half_second() -> None:
    """Verify note_line() is O(1) and handles 100,000 calls in under 0.5 seconds."""
    mon = SilenceMonitor(Settings(), "bench.log", clock=lambda: 123.4)
    start = time.perf_counter()
    for _ in range(100_000):
        mon.note_line()
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5
