"""In-memory silence detection for active log sources."""

from collections.abc import Callable
from datetime import datetime, timezone
import time

from logwatch.config import Settings
from logwatch.pipeline.detector import Detection


class SilenceMonitor:
    """Detect when a previously chatty log source stops emitting lines.

    All state (last line timestamp and per-minute active-window counts) is
    kept in memory only and resets on restart. Nothing is written to the DB.
    Timing decisions use only the injected monotonic ``clock``.
    """

    def __init__(
        self,
        settings: Settings,
        source_name: str,
        clock: Callable[[], float] = time.monotonic,
        is_alive: Callable[[], bool] = lambda: True,
        ts_provider: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        """Initialize the silence monitor for ``source_name``."""
        self._settings = settings
        self._source_name = source_name
        self._clock = clock
        self._is_alive = is_alive
        self._ts_provider = ts_provider

        self._window_minutes = max(1, settings.silence_active_window_minutes)
        self._ring: list[int] = [0] * self._window_minutes
        self._ring_total: int = 0
        self._current_bucket: int | None = None

        self._last_line_time: float | None = None
        self._last_check_time: float | None = None
        self._alerted: bool = False
        self._grace_seconds = max(30.0, 10.0 * settings.poll_interval_seconds)

    def note_line(self) -> None:
        """Record arrival of one raw line in O(1) time before level filtering."""
        now = self._clock()
        self._last_line_time = now
        self._alerted = False

        bucket = int(now // 60.0)
        current = self._current_bucket
        if current is None:
            self._current_bucket = bucket
            self._ring[bucket % self._window_minutes] = 1
            self._ring_total = 1
            return

        if bucket == current:
            self._ring[bucket % self._window_minutes] += 1
            self._ring_total += 1
            return

        diff = bucket - current
        if diff >= self._window_minutes:
            self._ring = [0] * self._window_minutes
            self._ring_total = 0
        elif diff > 0:
            for step in range(1, diff + 1):
                idx = (current + step) % self._window_minutes
                self._ring_total -= self._ring[idx]
                self._ring[idx] = 0

        self._current_bucket = bucket
        self._ring[bucket % self._window_minutes] += 1
        self._ring_total += 1

    def check(self) -> list[Detection]:
        """Return a silence ``Detection`` if the active source has gone quiet."""
        now = self._clock()
        prev_check = self._last_check_time
        self._last_check_time = now

        if prev_check is not None:
            gap = now - prev_check
            if gap > self._grace_seconds:
                if self._last_line_time is not None:
                    self._last_line_time += gap
                return []

        if not self._settings.silence_enabled:
            return []
        if self._last_line_time is None or self._alerted:
            return []
        if not self._is_alive():
            return []
        if self._ring_total < self._settings.silence_min_lines:
            return []

        silent_seconds = now - self._last_line_time
        if silent_seconds < self._settings.silence_minutes * 60.0:
            return []

        self._alerted = True
        n_str = f"{self._settings.silence_minutes:g}"
        return [
            Detection(
                kind="silence",  # type: ignore[arg-type]
                template_id=0,
                template=f"No log output from {self._source_name} for {n_str} min",
                level="WARN",
                severity="medium",
                ts=self._ts_provider(),
                detail={
                    "silent_seconds": silent_seconds,
                    "lines_before": self._ring_total,
                },
            )
        ]
