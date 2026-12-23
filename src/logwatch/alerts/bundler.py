"""Alert bundling, cool-down, and muting."""

from collections import deque
from collections.abc import Callable
from datetime import datetime, time as dt_time
import re
import time

from logwatch.alerts.desktop import (
    MAX_MESSAGE_LEN,
    MAX_TITLE_LEN,
    Notifier,
    sanitize_text,
    truncate_text,
)
from logwatch.config import Settings
from logwatch.pipeline.detector import Detection

_SEVERITY_RANK: dict[str, int] = {"low": 0, "medium": 1, "critical": 2}
_QUIET_HOURS_RE = re.compile(r"^(\d{2}):(\d{2})-(\d{2}):(\d{2})$")
_MAX_HELD_TOP = 10
_HOUR_SECONDS = 3600.0


def _parse_quiet_hours(spec: str | None) -> tuple[dt_time, dt_time] | None:
    """Parse ``"HH:MM-HH:MM"`` quiet hours, raising ``ValueError`` on bad format."""
    if spec is None or spec.strip() == "":
        return None
    match = _QUIET_HOURS_RE.match(spec.strip())
    if match is None:
        raise ValueError(
            f"Invalid quiet_hours format: {spec!r}; expected 'HH:MM-HH:MM'"
        )
    sh, sm, eh, em = (int(g) for g in match.groups())
    if not (0 <= sh <= 23 and 0 <= sm <= 59 and 0 <= eh <= 23 and 0 <= em <= 59):
        raise ValueError(
            f"Invalid quiet_hours time value: {spec!r}; expected valid 24h HH:MM-HH:MM"
        )
    return dt_time(sh, sm), dt_time(eh, em)


_KIND_ORDER: dict[str, int] = {"spike": 0, "silence": 1, "new": 2}


def _sort_key(item: tuple[int, Detection]) -> tuple[int, int, int]:
    """Order by severity (critical > medium > low), spike > silence > new, then arrival order."""
    seq, det = item
    return (
        -_SEVERITY_RANK.get(det.severity, 0),
        _KIND_ORDER.get(det.kind, 2),
        seq,
    )


def _fit_text(text: str, limit: int) -> str:
    """Truncate already-sanitized ``text`` to at most ``limit`` chars."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3].rstrip() + "..."


def _format_single_alert_message(det: Detection) -> str:
    """Format a single new/spike alert without ever truncating the trailing explain hint."""
    suffix = f". Run: logwatch explain {det.template_id}"
    prefix = f"[{det.severity}] "
    spike_tail = ""
    if det.kind == "spike":
        wc = det.detail.get("window_count", "?")
        obs = det.detail.get("observed_factor")
        obs_str = f"{obs:.1f}" if isinstance(obs, (int, float)) else str(obs)
        spike_tail = f" x{obs_str} in {wc} events"

    conf = det.detail.get("confidence")
    raw_cause = det.detail.get("top_cause")
    show_cause = (
        conf in ("medium", "high")
        and isinstance(raw_cause, str)
        and bool(sanitize_text(raw_cause))
    )

    tpl_clean = sanitize_text(det.template)
    if not show_cause:
        budget = max(0, MAX_MESSAGE_LEN - len(prefix) - len(spike_tail) - len(suffix))
        return f"{prefix}{_fit_text(tpl_clean, budget)}{spike_tail}{suffix}"

    cause_clean = sanitize_text(raw_cause)  # type: ignore[arg-type]
    cause_label = ". Possible cause: "
    budget = max(
        0,
        MAX_MESSAGE_LEN
        - len(prefix)
        - len(spike_tail)
        - len(cause_label)
        - len(suffix),
    )
    if len(tpl_clean) + len(cause_clean) <= budget:
        tpl_fit, cause_fit = tpl_clean, cause_clean
    else:
        tpl_budget = budget // 2
        cause_budget = budget - tpl_budget
        if len(tpl_clean) < tpl_budget:
            cause_budget += tpl_budget - len(tpl_clean)
            tpl_budget = len(tpl_clean)
        elif len(cause_clean) < cause_budget:
            tpl_budget += cause_budget - len(cause_clean)
            cause_budget = len(cause_clean)
        tpl_fit = _fit_text(tpl_clean, tpl_budget)
        cause_fit = _fit_text(cause_clean, cause_budget)
    return f"{prefix}{tpl_fit}{spike_tail}{cause_label}{cause_fit}{suffix}"


def _format_detection_line(det: Detection) -> str:
    """Format a single detection line for single or bundled notifications."""
    if det.kind == "spike":
        wc = det.detail.get("window_count", "?")
        obs = det.detail.get("observed_factor")
        obs_str = f"{obs:.1f}" if isinstance(obs, (int, float)) else str(obs)
        return f"[{det.severity}] {det.template} x{obs_str} in {wc} events"
    return f"[{det.severity}] {det.template}"


class Bundler:
    """Bundle, rate-cap, and quiet-hour-gate desktop alert notifications.

    Held detections (due to quiet hours or ``max_popups_per_hour``) are NOT
    lost from history because every detection is already persisted in the
    SQLite ``alerts`` table. In memory, at most the top 10 held detections by
    severity are kept alongside a counter. On shutdown (``flush()``), any
    still-held alerts are dropped (not sent).
    """

    def __init__(
        self,
        notifier: Notifier,
        settings: Settings,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], datetime] = datetime.now,
    ) -> None:
        """Initialize the bundler and validate ``settings.quiet_hours``."""
        self._notifier = notifier
        self._settings = settings
        self._clock = clock
        self._wall_clock = wall_clock
        self._quiet_hours = _parse_quiet_hours(settings.quiet_hours)

        self._min_rank = _SEVERITY_RANK.get(settings.notify_min_severity, 1)
        self._seq: int = 0
        self._pending: list[tuple[int, Detection]] = []
        self._bundle_start: float | None = None
        self._sent_times: deque[float] = deque()

        self.held_low: int = 0
        self._held_count: int = 0
        self._held_top: list[tuple[int, Detection]] = []
        self._last_summary_time: float | None = None

    def _in_quiet_hours(self) -> bool:
        """Return True if local ``wall_clock()`` falls inside configured quiet hours."""
        if self._quiet_hours is None:
            return False
        start, end = self._quiet_hours
        now_t = self._wall_clock().time()
        if start <= end:
            return start <= now_t < end
        return now_t >= start or now_t < end

    def _prune_sent_times(self, now: float) -> None:
        """Drop sent timestamps older than one rolling hour."""
        while self._sent_times and (now - self._sent_times[0]) >= _HOUR_SECONDS:
            self._sent_times.popleft()

    def _hold_detections(self, items: list[tuple[int, Detection]]) -> None:
        """Increment held counter and keep only the top 10 detections in memory."""
        self._held_count += len(items)
        combined = self._held_top + items
        combined.sort(key=_sort_key)
        self._held_top = combined[:_MAX_HELD_TOP]

    def _highest_severity(self, items: list[tuple[int, Detection]]) -> str:
        """Return the highest severity present across ``items``."""
        best = "low"
        best_rank = -1
        for _, det in items:
            rank = _SEVERITY_RANK.get(det.severity, 0)
            if rank > best_rank:
                best_rank = rank
                best = det.severity
        return best

    def _safe_notify(
        self, title: str, message: str, severity: str, count_against_cap: bool, now: float
    ) -> None:
        """Sanitize, truncate, and deliver via notifier without propagating exceptions."""
        clean_title = truncate_text(title, MAX_TITLE_LEN)
        clean_message = truncate_text(message, MAX_MESSAGE_LEN)
        if count_against_cap:
            self._sent_times.append(now)
        try:
            self._notifier.notify(clean_title, clean_message, severity)
        except Exception:
            return

    def _format_bundle(self, items: list[tuple[int, Detection]]) -> tuple[str, str, str]:
        """Build ``(title, message, severity)`` for one or more detections."""
        ordered = sorted(items, key=_sort_key)
        severity = self._highest_severity(ordered)

        if len(ordered) == 1:
            det = ordered[0][1]
            if det.kind == "silence":
                return "Logwatch: logs went quiet", det.template, severity
            title = "Logwatch: error spike" if det.kind == "spike" else "Logwatch: new error"
            return title, _format_single_alert_message(det), severity

        title = f"Logwatch: {len(ordered)} alerts"
        top_lines = [_format_detection_line(det) for _, det in ordered[:3]]
        remaining = len(ordered) - 3
        if remaining > 0:
            top_lines.append(f"and {remaining} more. Run: logwatch report")
        return title, "; ".join(top_lines), severity

    def _maybe_send_held_summary(self, now: float) -> None:
        """Send at most one held-alerts summary per hour (not counted against rate cap)."""
        if self._held_count <= 0:
            return
        if (
            self._last_summary_time is not None
            and (now - self._last_summary_time) < _HOUR_SECONDS
        ):
            return
        if len(self._sent_times) >= self._settings.max_popups_per_hour:
            return

        severity = self._highest_severity(self._held_top) if self._held_top else "low"
        message = f"{self._held_count} more alerts held. Run: logwatch report"
        self._held_count = 0
        self._held_top = []
        self._last_summary_time = now
        self._safe_notify(
            "Logwatch: held alerts",
            message,
            severity,
            count_against_cap=False,
            now=now,
        )

    def submit(self, detection: Detection) -> None:
        """Submit a ``Detection`` to be bundled, held, or counted as low severity."""
        if _SEVERITY_RANK.get(detection.severity, 0) < self._min_rank:
            self.held_low += 1
            return

        if self._bundle_start is None:
            self._bundle_start = self._clock()
        self._seq += 1
        self._pending.append((self._seq, detection))

    def _drain_pending(self, now: float) -> None:
        """Emit or hold the currently pending bundle."""
        if not self._pending:
            return
        items = self._pending
        self._pending = []
        self._bundle_start = None

        if self._in_quiet_hours() or len(self._sent_times) >= self._settings.max_popups_per_hour:
            self._hold_detections(items)
            return

        title, message, severity = self._format_bundle(items)
        self._safe_notify(title, message, severity, count_against_cap=True, now=now)

    def flush_due(self) -> None:
        """Flush a pending bundle once ``bundle_window_seconds`` has elapsed, or send held summary."""
        now = self._clock()
        self._prune_sent_times(now)

        if self._in_quiet_hours():
            if (
                self._pending
                and self._bundle_start is not None
                and (now - self._bundle_start) >= self._settings.bundle_window_seconds
            ):
                self._drain_pending(now)
            return

        self._maybe_send_held_summary(now)

        if (
            self._pending
            and self._bundle_start is not None
            and (now - self._bundle_start) >= self._settings.bundle_window_seconds
        ):
            self._drain_pending(now)

    def flush(self) -> None:
        """Flush pending notifications on shutdown; any still-held alerts are dropped."""
        now = self._clock()
        self._prune_sent_times(now)
        if self._pending:
            self._drain_pending(now)
        self._held_count = 0
        self._held_top = []
