"""Unit tests for pipeline.detector.Detector."""

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from logwatch.config import Settings
from logwatch.models import LogEvent
from logwatch.pipeline.detector import Detector
from logwatch.pipeline.miner import TemplateMiner
from logwatch.pipeline.multiline import MultilineJoiner
from logwatch.pipeline.runner import Outcome, Pipeline
from logwatch.store.db import Store


def _seed_hourly_history(
    store: Store,
    template_id: int,
    template: str,
    level: str,
    hours_with_counts: list[tuple[datetime, int]],
    first_seen: datetime,
) -> None:
    """Seed a template row and historical hourly_counts rows directly."""
    first_iso = first_seen.isoformat()
    last_ts = max(h for h, _ in hours_with_counts) if hours_with_counts else first_seen
    total = sum(c for _, c in hours_with_counts)
    store._conn.execute(
        """
        INSERT INTO templates (id, template, first_seen, last_seen, total_count, level, status)
        VALUES (?, ?, ?, ?, ?, ?, 'known')
        """,
        (template_id, template, first_iso, last_ts.isoformat(), total, level),
    )
    for hour_dt, count in hours_with_counts:
        hour_iso = hour_dt.replace(minute=0, second=0, microsecond=0).isoformat()
        store._conn.execute(
            "INSERT INTO hourly_counts (template_id, hour, count) VALUES (?, ?, ?)",
            (template_id, hour_iso, count),
        )
    store.add_alert(template_id, "new", first_seen)
    store.commit()


def test_new_fires_once_and_not_after_restart(tmp_path: Path) -> None:
    """Verify NEW fires once for repeated events and never re-announces after restart."""
    db_path = tmp_path / "det.db"
    settings = Settings(db_path=str(db_path))
    t0 = datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc)

    with Store(db_path) as store:
        store.record_event(1, "DB timeout", "ERROR", t0)
        store.commit()
        det = Detector(store, settings)
        d1 = det.observe(Outcome(1, "DB timeout", True, "ERROR", t0))
        d2 = det.observe(Outcome(1, "DB timeout", False, "ERROR", t0 + timedelta(seconds=10)))
        store.commit()
        assert [d.kind for d in d1] == ["new"]
        assert d2 == []
        assert store.get_template(1)["status"] == "known"

    # Restart with new Store and new Detector, even with is_new=True
    with Store(db_path) as store2:
        det2 = Detector(store2, settings)
        d3 = det2.observe(Outcome(1, "DB timeout", True, "ERROR", t0 + timedelta(minutes=2)))
        assert d3 == []


def test_muted_template_and_live_mute_from_second_connection(tmp_path: Path) -> None:
    """Verify muted templates emit nothing and live mute via a second Store takes effect immediately."""
    db_path = tmp_path / "mute.db"
    settings = Settings(db_path=str(db_path))
    base = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    with Store(db_path) as store1, Store(db_path) as store2:
        # Template 1: muted before NEW
        store1.record_event(1, "Muted new", "ERROR", base)
        store1.set_status(1, "muted")
        store1.commit()
        det = Detector(store1, settings)
        assert det.observe(Outcome(1, "Muted new", True, "ERROR", base)) == []

        # Template 2: 24h quiet history, muted via store2 right before burst
        first_seen = base - timedelta(hours=24)
        _seed_hourly_history(
            store1,
            2,
            "Burst template",
            "ERROR",
            [(base - timedelta(hours=h), 60) for h in range(1, 25)],
            first_seen,
        )
        store2.set_status(2, "muted")
        store2.commit()

        detections = []
        for i in range(60):
            ts = base + timedelta(seconds=i * 4)
            detections.extend(det.observe(Outcome(2, "Burst template", False, "ERROR", ts)))
        assert detections == []


def test_spike_burst_cooldown_and_post_cooldown(tmp_path: Path) -> None:
    """Verify 60 events in 5m on 1/min 24h history spikes once, respects cooldown, and spikes after."""
    db_path = tmp_path / "spike.db"
    settings = Settings(db_path=str(db_path))
    base = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    first_seen = base - timedelta(hours=24)

    with Store(db_path) as store:
        history = [(base - timedelta(hours=h), 60) for h in range(1, 25)]
        _seed_hourly_history(store, 1, "DB timeout", "ERROR", history, first_seen)
        det = Detector(store, settings)

        # First burst: 60 events in 5 minutes (12/min vs 1.0/min baseline)
        burst1 = []
        for i in range(60):
            ts = base + timedelta(seconds=i * 4)
            burst1.extend(det.observe(Outcome(1, "DB timeout", False, "ERROR", ts)))
        assert len(burst1) == 1
        assert burst1[0].kind == "spike"
        assert burst1[0].detail["baseline_per_min"] == 1.0
        assert burst1[0].detail["window_count"] >= 25
        assert burst1[0].detail["threshold_factor"] == settings.spike_factor
        assert burst1[0].detail["observed_factor"] >= settings.spike_factor
        spike_ts = burst1[0].ts

        # Second burst inside 30-min cooldown -> no spike
        burst2 = []
        inside_cd = spike_ts + timedelta(minutes=15)
        for i in range(30):
            burst2.extend(
                det.observe(Outcome(1, "DB timeout", False, "ERROR", inside_cd + timedelta(seconds=i)))
            )
        assert burst2 == []

        # Third burst after 30-min cooldown -> spikes again
        burst3 = []
        after_cd = spike_ts + timedelta(minutes=31)
        for i in range(30):
            burst3.extend(
                det.observe(Outcome(1, "DB timeout", False, "ERROR", after_cd + timedelta(seconds=i)))
            )
        assert len(burst3) == 1
        assert burst3[0].kind == "spike"


def test_sparse_2_of_24_hours_uses_elapsed_24h_baseline(tmp_path: Path) -> None:
    """Verify quiet hours count as zero in baseline span rather than only active hours."""
    db_path = tmp_path / "sparse.db"
    settings = Settings(db_path=str(db_path))
    base = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    first_seen = base - timedelta(hours=24)

    with Store(db_path) as store:
        # Active in only 2 of the previous 24 hours with 120 events each (total 240).
        # Active-hours baseline would be 240/(60*2)=2.0/min (threshold 10/min -> misses 25/5m = 5/min).
        # Elapsed 24h baseline is 240/(60*24)=0.1667/min (threshold 0.833/min -> 5/min SPIKES).
        history = [
            (base - timedelta(hours=20), 120),
            (base - timedelta(hours=5), 120),
        ]
        _seed_hourly_history(store, 1, "Sparse error", "ERROR", history, first_seen)
        det = Detector(store, settings)

        dets = []
        for i in range(25):
            dets.extend(det.observe(Outcome(1, "Sparse error", False, "ERROR", base + timedelta(seconds=i))))
        assert len(dets) == 1
        assert dets[0].kind == "spike"
        assert abs(dets[0].detail["baseline_per_min"] - (240 / (60.0 * 24))) < 1e-6


def test_age_min_count_and_baseline_excludes_current_hour(tmp_path: Path) -> None:
    """Verify <1h templates never spike, <spike_min_count never spikes, and current hour is excluded."""
    db_path = tmp_path / "guards.db"
    settings = Settings(db_path=str(db_path), spike_min_count=20)
    base = datetime(2026, 12, 22, 12, 10, 0, tzinfo=timezone.utc)

    with Store(db_path) as store:
        det = Detector(store, settings)

        # Template 1: younger than 1 hour -> never spikes even with 50 events
        store.record_event(1, "Young", "ERROR", base - timedelta(minutes=30))
        store.commit()
        young_dets = []
        for i in range(50):
            young_dets.extend(det.observe(Outcome(1, "Young", False, "ERROR", base + timedelta(seconds=i))))
        assert [d.kind for d in young_dets] == ["new"]

        # Template 2: 24h old with huge count in CURRENT hour, low count in previous 24h
        first_seen = base.replace(minute=0, second=0) - timedelta(hours=24)
        history = [(base.replace(minute=0, second=0) - timedelta(hours=h), 60) for h in range(1, 25)]
        history.append((base.replace(minute=0, second=0), 50000))  # current hour MUST be excluded
        _seed_hourly_history(store, 2, "Old", "ERROR", history, first_seen)

        # Window count 19 < spike_min_count (20) -> no spike
        for i in range(19):
            assert det.observe(Outcome(2, "Old", False, "ERROR", base + timedelta(seconds=i))) == []

        # Event 20 crosses min_count=20, baseline excludes current hour's 50000 -> baseline == 1.0? Wait: 20/5=4 < 5*1.0
        # Add 5 more events (25/5 = 5.0 >= 5*1.0) -> spikes with baseline == 1.0!
        dets = []
        for i in range(19, 25):
            dets.extend(det.observe(Outcome(2, "Old", False, "ERROR", base + timedelta(seconds=i))))
        assert len(dets) == 1
        assert dets[0].kind == "spike"
        assert dets[0].detail["baseline_per_min"] == 1.0


def test_out_of_order_event_older_than_15m_ignored_for_spike_window(tmp_path: Path) -> None:
    """Verify events more than 15 minutes behind newest ts do not enter the spike window."""
    db_path = tmp_path / "ooo.db"
    settings = Settings(db_path=str(db_path), spike_min_count=20)
    base = datetime(2026, 12, 22, 12, 30, 0, tzinfo=timezone.utc)
    first_seen = base - timedelta(hours=24)

    with Store(db_path) as store:
        _seed_hourly_history(
            store, 1, "OOO", "ERROR", [(base - timedelta(hours=h), 6) for h in range(1, 25)], first_seen
        )
        det = Detector(store, settings)

        # Seed 19 current events at 12:30 (below spike_min_count=20)
        for i in range(19):
            assert det.observe(Outcome(1, "OOO", False, "ERROR", base + timedelta(seconds=i))) == []

        # Feed 50 old events from 16 minutes earlier -> ignored for spike window
        old_ts = base - timedelta(minutes=16)
        for i in range(50):
            assert det.observe(Outcome(1, "OOO", False, "ERROR", old_ts + timedelta(seconds=i))) == []

        # Window count is still 19 (not 20+); verify 1 more event at 12:30 triggers with window_count==20
        dets = det.observe(Outcome(1, "OOO", False, "ERROR", base + timedelta(seconds=20)))
        assert len(dets) == 1
        assert dets[0].detail["window_count"] == 20


def test_severity_mapping(tmp_path: Path) -> None:
    """Verify CRITICAL -> critical, ERROR -> medium, WARN -> low, other -> low."""
    db_path = tmp_path / "sev.db"
    settings = Settings(db_path=str(db_path))
    ts = datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc)

    with Store(db_path) as store:
        det = Detector(store, settings)
        cases = [
            (1, "CRITICAL", "critical"),
            (2, "ERROR", "medium"),
            (3, "WARN", "low"),
            (4, "INFO", "low"),
        ]
        for tid, level, expected in cases:
            store.record_event(tid, f"msg-{tid}", level, ts)
            store.commit()
            dets = det.observe(Outcome(tid, f"msg-{tid}", True, level, ts))
            assert len(dets) == 1
            assert dets[0].severity == expected


def test_noisy_10k_events_in_one_minute_only_new_and_one_lookup_per_template(
    tmp_path: Path,
) -> None:
    """Verify 10,000 events across 5 templates emit NEW only, zero SPIKE, and <=1 last_alert_time per template."""
    db_path = tmp_path / "noisy.db"
    settings = Settings(db_path=str(db_path))
    base = datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc)

    with Store(db_path) as store:
        for tid in range(1, 6):
            store.record_event(tid, f"tpl-{tid}", "ERROR", base)
        store.commit()

        lookup_counts: Counter[int] = Counter()
        orig_last_alert = store.last_alert_time

        def counting_last_alert(template_id, type):  # noqa: A002
            lookup_counts[template_id] += 1
            return orig_last_alert(template_id, type)

        store.last_alert_time = counting_last_alert  # type: ignore[method-assign]
        det = Detector(store, settings)

        detections = []
        for i in range(10_000):
            tid = (i % 5) + 1
            ts = base + timedelta(seconds=i % 60)
            detections.extend(det.observe(Outcome(tid, f"tpl-{tid}", i < 5, "ERROR", ts)))

        assert [d.kind for d in detections] == ["new"] * 5
        assert all(count <= 1 for count in lookup_counts.values())
        assert len(lookup_counts) == 5


def test_pipeline_outcome_ts_matches_recorded_event_ts(tmp_path: Path) -> None:
    """Verify Pipeline populates Outcome.ts matching Store first_seen/last_seen."""
    db_file = tmp_path / "p.db"
    drain_file = tmp_path / "d.bin"
    settings = Settings(db_path=str(db_file), state_path=str(drain_file))
    expected_ts = datetime(2026, 12, 22, 10, 5, 0, tzinfo=timezone.utc)

    with Store(db_file, clock=lambda: expected_ts) as store:
        pipeline = Pipeline(
            store=store,
            miner=TemplateMiner(state_path=drain_file),
            joiner=MultilineJoiner(),
            settings=settings,
        )
        pipeline.process(LogEvent(None, None, "2026-12-22T10:05:00Z ERROR hello", "app.log"))
        outcomes = pipeline.close()
        assert len(outcomes) == 1
        assert outcomes[0].ts == expected_ts
        assert store.get_template(outcomes[0].cluster_id)["last_seen"] == expected_ts.isoformat()
