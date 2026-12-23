"""Unit tests for alerts.desktop and alerts.bundler."""

from datetime import datetime, timezone
import threading
import time

import pytest

from logwatch.alerts.bundler import Bundler
from logwatch.alerts.desktop import (
    DesktopNotifier,
    MAX_MESSAGE_LEN,
    MAX_TITLE_LEN,
)
from logwatch.config import Settings
from logwatch.pipeline.detector import Detection


class FakeClock:
    """Deterministic float monotonic clock."""

    def __init__(self, now: float = 100.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeWallClock:
    """Deterministic local wall clock."""

    def __init__(self, dt: datetime) -> None:
        self.dt = dt

    def __call__(self) -> datetime:
        return self.dt


class RecordingNotifier:
    """Fake notifier that records all delivered notifications."""

    def __init__(self, fail: bool = False) -> None:
        self.calls: list[tuple[str, str, str]] = []
        self.fail = fail

    def notify(self, title: str, message: str, severity: str) -> None:
        if self.fail:
            raise RuntimeError("toast failed")
        self.calls.append((title, message, severity))


def _det(
    tid: int,
    template: str = "DB timeout",
    severity: str = "medium",
    kind: str = "new",
    detail: dict | None = None,
) -> Detection:
    return Detection(
        kind=kind,  # type: ignore[arg-type]
        template_id=tid,
        template=template,
        level="ERROR",
        severity=severity,
        ts=datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc),
        detail=detail or {},
    )


def test_single_detection_waits_for_window_and_formats_spike() -> None:
    """Verify single detection emits after bundle_window_seconds, none before, and formats spikes."""
    clk = FakeClock()
    notifier = RecordingNotifier()
    bundler = Bundler(notifier, Settings(bundle_window_seconds=5.0), clock=clk)

    bundler.submit(_det(1, "DB timeout", "medium", kind="new"))
    clk.advance(4.9)
    bundler.flush_due()
    assert notifier.calls == []

    clk.advance(0.1)
    bundler.flush_due()
    assert notifier.calls == [
        ("Logwatch: new error", "[medium] DB timeout. Run: logwatch explain 1", "medium")
    ]

    bundler.submit(
        _det(2, "API slow", "critical", kind="spike", detail={"window_count": 30, "observed_factor": 6.25})
    )
    clk.advance(5.0)
    bundler.flush_due()
    assert notifier.calls[-1] == (
        "Logwatch: error spike",
        "[critical] API slow x6.2 in 30 events. Run: logwatch explain 2",
        "critical",
    )


def test_ten_detections_bundle_with_ordering_and_highest_severity() -> None:
    """Verify 10 detections in window become 1 pop-up ordered severity > spike > arrival."""
    clk = FakeClock()
    notifier = RecordingNotifier()
    bundler = Bundler(notifier, Settings(bundle_window_seconds=5.0), clock=clk)

    bundler.submit(_det(1, "med-new-1", "medium", kind="new"))
    bundler.submit(_det(2, "crit-new-1", "critical", kind="new"))
    bundler.submit(_det(3, "med-spike-1", "medium", kind="spike", detail={"window_count": 20, "observed_factor": 5.0}))
    bundler.submit(_det(4, "crit-spike-1", "critical", kind="spike", detail={"window_count": 40, "observed_factor": 8.0}))
    bundler.submit(_det(5, "crit-spike-2", "critical", kind="spike", detail={"window_count": 25, "observed_factor": 5.5}))
    for i in range(6, 11):
        bundler.submit(_det(i, f"extra-{i}", "medium", kind="new"))

    clk.advance(5.0)
    bundler.flush_due()

    assert len(notifier.calls) == 1
    title, message, severity = notifier.calls[0]
    assert title == "Logwatch: 10 alerts"
    assert severity == "critical"
    assert "crit-spike-1 x8.0 in 40 events" in message
    assert "crit-spike-2 x5.5 in 25 events" in message
    assert "crit-new-1" in message
    assert message.index("crit-spike-1") < message.index("crit-spike-2") < message.index("crit-new-1")
    assert "and 7 more. Run: logwatch report" in message


def test_low_severity_filtered_and_counted() -> None:
    """Verify low severity sends no pop-up when min is medium and increments held_low."""
    clk = FakeClock()
    notifier = RecordingNotifier()
    bundler = Bundler(notifier, Settings(notify_min_severity="medium"), clock=clk)

    bundler.submit(_det(1, "warn msg", "low", kind="new"))
    bundler.submit(_det(2, "warn msg 2", "low", kind="new"))
    clk.advance(10.0)
    bundler.flush_due()
    assert notifier.calls == []
    assert bundler.held_low == 2


def test_rate_cap_holds_excess_bounds_memory_and_sends_one_summary_not_counted() -> None:
    """Verify 25 separate detections send 20 pop-ups, cap held list to 10, and send 1 free summary."""
    clk = FakeClock(0.0)
    notifier = RecordingNotifier()
    bundler = Bundler(
        notifier,
        Settings(bundle_window_seconds=5.0, max_popups_per_hour=20),
        clock=clk,
    )

    for i in range(35):
        sev = "critical" if i >= 30 else "medium"
        bundler.submit(_det(i, f"err-{i}", sev, kind="new"))
        clk.advance(10.0)
        bundler.flush_due()

    assert len(notifier.calls) == 20
    assert bundler._held_count == 15
    assert len(bundler._held_top) == 10

    # Advance past the rolling hour for the first pop-up
    clk.advance(3600.0)
    bundler.flush_due()
    assert len(notifier.calls) == 21
    title, message, severity = notifier.calls[-1]
    assert title == "Logwatch: held alerts"
    assert message == "15 more alerts held. Run: logwatch report"
    assert severity == "critical"
    # Summary does not consume a rate-cap slot
    assert len(bundler._sent_times) == 0


def test_quiet_hours_overnight_wrap_and_bad_format() -> None:
    """Verify overnight quiet hours (22:00-08:00) at 23:00, 03:00, and 12:00, and invalid format."""
    clk = FakeClock(0.0)
    wall = FakeWallClock(datetime(2026, 12, 22, 23, 0, 0))
    notifier = RecordingNotifier()
    bundler = Bundler(
        notifier,
        Settings(quiet_hours="22:00-08:00", bundle_window_seconds=5.0),
        clock=clk,
        wall_clock=wall,
    )

    bundler.submit(_det(1, "night-1", "medium"))
    clk.advance(5.0)
    bundler.flush_due()
    assert notifier.calls == []

    wall.dt = datetime(2026, 12, 23, 3, 0, 0)
    bundler.submit(_det(2, "night-2", "critical"))
    clk.advance(5.0)
    bundler.flush_due()
    assert notifier.calls == []

    wall.dt = datetime(2026, 12, 23, 12, 0, 0)
    bundler.flush_due()
    assert len(notifier.calls) == 1
    assert notifier.calls[0] == (
        "Logwatch: held alerts",
        "2 more alerts held. Run: logwatch report",
        "critical",
    )

    with pytest.raises(ValueError, match="Invalid quiet_hours"):
        Bundler(notifier, Settings(quiet_hours="25:99-08:00"))
    with pytest.raises(ValueError, match="Invalid quiet_hours"):
        Bundler(notifier, Settings(quiet_hours="bad-format"))


def test_shutdown_flush_drops_held_alerts() -> None:
    """Verify held alerts are dropped (not sent) on shutdown flush()."""
    clk = FakeClock(0.0)
    wall = FakeWallClock(datetime(2026, 12, 22, 23, 0, 0))
    notifier = RecordingNotifier()
    bundler = Bundler(
        notifier,
        Settings(quiet_hours="22:00-08:00", bundle_window_seconds=5.0),
        clock=clk,
        wall_clock=wall,
    )
    bundler.submit(_det(1, "quiet-alert", "critical"))
    bundler.flush()
    assert notifier.calls == []
    assert bundler._held_count == 0


def test_sanitize_truncate_and_raising_notifier() -> None:
    """Verify control chars/newlines sanitized, lengths capped, and raising notifier swallowed."""
    clk = FakeClock(0.0)
    notifier = RecordingNotifier()
    bundler = Bundler(notifier, Settings(bundle_window_seconds=5.0), clock=clk)

    dirty = "line1\nline2\x00with\tnull " + ("X" * 400)
    bundler.submit(_det(1, dirty, "medium"))
    clk.advance(5.0)
    bundler.flush_due()

    title, message, _ = notifier.calls[0]
    assert "\n" not in message
    assert "\x00" not in message
    assert len(title) <= MAX_TITLE_LEN
    assert len(message) <= MAX_MESSAGE_LEN
    assert "..." in message
    assert message.endswith(". Run: logwatch explain 1")

    # Raising notifier must not propagate
    failing_bundler = Bundler(RecordingNotifier(fail=True), Settings(bundle_window_seconds=5.0), clock=clk)
    failing_bundler.submit(_det(2, "boom", "critical"))
    clk.advance(5.0)
    failing_bundler.flush_due()


def test_desktop_notifier_non_blocking_queue_drop_and_drain() -> None:
    """Verify notify returns fast while worker waits, drops when full, and close drains."""
    started = threading.Event()
    release = threading.Event()
    delivered: list[str] = []

    def fake_plyer(title: str, message: str, app_name: str, timeout: int) -> None:
        if title == "first":
            started.set()
            release.wait(timeout=1.0)
        delivered.append(title)

    notifier = DesktopNotifier(max_queue_size=2, notify_fn=fake_plyer)

    t0 = time.perf_counter()
    notifier.notify("first", "m", "medium")
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.1
    assert started.wait(timeout=1.0)

    # Worker is blocked on "first"; fill queue (maxsize=2), then overflow
    notifier.notify("queued-1", "m", "medium")
    notifier.notify("queued-2", "m", "medium")
    t1 = time.perf_counter()
    notifier.notify("dropped-1", "m", "medium")
    assert (time.perf_counter() - t1) < 0.1
    assert notifier.dropped == 1

    release.set()
    notifier.close(timeout=2.0)
    assert delivered == ["first", "queued-1", "queued-2"]


def test_desktop_notifier_error_rate_limited_on_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify failing plyer writes at most one stderr line per minute."""
    clk = FakeClock(0.0)

    def failing_plyer(**_kwargs) -> None:
        raise RuntimeError("no dbus")

    notifier = DesktopNotifier(clock=clk, notify_fn=failing_plyer)
    notifier.notify("a", "b", "medium")
    notifier.notify("c", "d", "medium")
    notifier.close(timeout=2.0)

    err_lines = [line for line in capsys.readouterr().err.splitlines() if line.strip()]
    assert len(err_lines) == 1
