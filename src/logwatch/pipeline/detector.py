"""New, spike, and correlation anomaly detector."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from logwatch.config import Settings
from logwatch.pipeline.runner import Outcome
from logwatch.store.db import Store

_BASELINE_FLOOR_PER_MIN = 0.05
_SPIKE_HISTORY_MINUTES = 15
_MIN_TEMPLATE_AGE = timedelta(hours=1)
_OUT_OF_ORDER_CUTOFF = timedelta(minutes=15)


@dataclass(slots=True)
class Detection:
    """Anomaly detection emitted for a new or spiking log template."""

    kind: Literal["new", "spike"]
    template_id: int
    template: str
    level: str
    severity: str
    ts: datetime
    detail: dict[str, Any]


def _severity_for_level(level: str) -> str:
    """Map canonical log level to alert severity."""
    upper = level.upper()
    if upper == "CRITICAL":
        return "critical"
    if upper == "ERROR":
        return "medium"
    return "low"


def _to_utc(ts: datetime) -> datetime:
    """Ensure ``ts`` is a UTC-aware datetime without touching the wall clock."""
    if ts.tzinfo is None:
        return ts.astimezone().astimezone(timezone.utc)
    return ts.astimezone(timezone.utc)


class Detector:
    """Detect new templates and rate spikes from pipeline outcomes.

    The per-minute spike window is kept in memory and resets on restart.
    New-detection state is persisted in the SQLite ``alerts`` table so
    restarts and crashes do not re-announce previously alerted templates.
    Muted status is never cached; it is read from the DB right before
    emitting any detection so an external mute command takes effect live.
    """

    def __init__(self, store: Store, settings: Settings) -> None:
        """Initialize the detector with a ``Store`` and validated ``Settings``."""
        self._store = store
        self._settings = settings
        self._announced_new: set[int] = set()
        self._minute_counts: dict[int, dict[int, int]] = {}
        self._max_ts: dict[int, datetime] = {}
        self._last_spike_ts: dict[int, datetime] = {}

    def _record_minute(self, template_id: int, ts_utc: datetime) -> tuple[bool, int]:
        """Update the 15-minute UTC bucket window; return ``(accepted, window_count)``."""
        prev_max = self._max_ts.get(template_id)
        if prev_max is not None and (prev_max - ts_utc) > _OUT_OF_ORDER_CUTOFF:
            return False, 0

        if prev_max is None or ts_utc > prev_max:
            self._max_ts[template_id] = ts_utc
            max_ts = ts_utc
        else:
            max_ts = prev_max

        minute_bucket = int(ts_utc.timestamp()) // 60
        max_minute = int(max_ts.timestamp()) // 60
        buckets = self._minute_counts.setdefault(template_id, {})
        buckets[minute_bucket] = buckets.get(minute_bucket, 0) + 1

        prune_before = max_minute - _SPIKE_HISTORY_MINUTES
        stale = [m for m in buckets if m <= prune_before]
        for m in stale:
            del buckets[m]

        window_start = minute_bucket - self._settings.spike_window_minutes + 1
        window_count = sum(
            cnt for m, cnt in buckets.items() if window_start <= m <= minute_bucket
        )
        return True, window_count

    def _check_new(
        self, outcome: Outcome, ts_utc: datetime, severity: str
    ) -> Detection | None:
        """Check and emit a NEW detection at most once per template across restarts."""
        template_id = outcome.cluster_id
        if template_id in self._announced_new:
            return None

        if self._store.last_alert_time(template_id, "new") is not None:
            self._announced_new.add(template_id)
            return None

        tpl = self._store.get_template(template_id)
        if tpl is None or tpl["status"] == "muted":
            return None

        self._store.add_alert(template_id, "new", ts_utc)
        self._store.set_status(template_id, "known")
        self._announced_new.add(template_id)
        return Detection(
            kind="new",
            template_id=template_id,
            template=outcome.template,
            level=outcome.level,
            severity=severity,
            ts=ts_utc,
            detail={},
        )

    def _check_spike(
        self,
        outcome: Outcome,
        ts_utc: datetime,
        severity: str,
        window_count: int,
    ) -> Detection | None:
        """Evaluate cheap in-memory spike gates first, then query DB only when passed."""
        template_id = outcome.cluster_id
        if window_count < self._settings.spike_min_count:
            return None

        window_minutes = max(1, self._settings.spike_window_minutes)
        window_rate = window_count / window_minutes
        floor_threshold = self._settings.spike_factor * _BASELINE_FLOOR_PER_MIN
        if window_rate < floor_threshold:
            return None

        cooldown = timedelta(minutes=self._settings.spike_cooldown_minutes)
        last_mem_spike = self._last_spike_ts.get(template_id)
        if last_mem_spike is not None and (ts_utc - last_mem_spike) < cooldown:
            return None

        tpl = self._store.get_template(template_id)
        if tpl is None or tpl["status"] == "muted":
            return None

        first_seen = datetime.fromisoformat(str(tpl["first_seen"]))
        if (ts_utc - first_seen) < _MIN_TEMPLATE_AGE:
            return None

        current_hour = ts_utc.replace(minute=0, second=0, microsecond=0)
        first_seen_hour = first_seen.replace(minute=0, second=0, microsecond=0)
        elapsed_hours = int((current_hour - first_seen_hour).total_seconds() // 3600)
        span_hours = max(1, min(elapsed_hours, self._settings.baseline_hours))

        since_hour = current_hour - timedelta(hours=span_hours)
        rows = self._store.hourly_counts(template_id, since=since_hour)
        past_total = sum(
            count for hour_iso, count in rows if datetime.fromisoformat(hour_iso) < current_hour
        )
        baseline_per_min = past_total / (60.0 * span_hours)
        effective_baseline = max(baseline_per_min, _BASELINE_FLOOR_PER_MIN)

        if window_rate < (self._settings.spike_factor * effective_baseline):
            return None

        if last_mem_spike is None:
            db_last_spike = self._store.last_alert_time(template_id, "spike")
            if db_last_spike is not None:
                self._last_spike_ts[template_id] = db_last_spike
                if (ts_utc - db_last_spike) < cooldown:
                    return None

        self._store.add_alert(template_id, "spike", ts_utc)
        self._last_spike_ts[template_id] = ts_utc
        return Detection(
            kind="spike",
            template_id=template_id,
            template=outcome.template,
            level=outcome.level,
            severity=severity,
            ts=ts_utc,
            detail={
                "window_count": window_count,
                "baseline_per_min": baseline_per_min,
                "threshold_factor": self._settings.spike_factor,
                "observed_factor": window_rate / effective_baseline,
            },
        )

    def observe(self, outcome: Outcome) -> list[Detection]:
        """Inspect one stored ``Outcome`` and return any NEW or SPIKE detections."""
        ts_utc = _to_utc(outcome.ts)
        severity = _severity_for_level(outcome.level)
        detections: list[Detection] = []

        new_det = self._check_new(outcome, ts_utc, severity)
        if new_det is not None:
            detections.append(new_det)

        accepted, window_count = self._record_minute(outcome.cluster_id, ts_utc)
        if accepted:
            spike_det = self._check_spike(outcome, ts_utc, severity, window_count)
            if spike_det is not None:
                detections.append(spike_det)

        return detections
