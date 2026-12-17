"""Unit tests for config and pipeline.runner.Pipeline."""

import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import zlib

import pytest

from logwatch.config import Settings, load_config
from logwatch.models import LogEvent
from logwatch.pipeline.miner import TemplateMiner
from logwatch.pipeline.multiline import MultilineJoiner
from logwatch.pipeline.runner import Outcome, Pipeline
from logwatch.store.db import Store

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class FakeClock:
    """Deterministic float monotonic clock."""

    def __init__(self, now: float = 100.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _make_pipeline(
    tmp_path: Path,
    clock: FakeClock | None = None,
    state_path: Path | None = None,
    retention_days: int = 7,
    store_clock_dt: datetime | None = None,
) -> tuple[Pipeline, Store, Path]:
    """Create a Pipeline wired to temp Store and TemplateMiner."""
    clk = clock or FakeClock()
    db_file = tmp_path / "test.db"
    drain_file = state_path or (tmp_path / "drain3_state.bin")
    settings = Settings(
        db_path=str(db_file),
        state_path=str(drain_file),
        retention_days=retention_days,
        commit_interval_seconds=1.0,
    )
    dt = store_clock_dt or datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    store = Store(db_file, clock=lambda: dt)
    miner = TemplateMiner(state_path=drain_file)
    joiner = MultilineJoiner(clock=clk)
    pipeline = Pipeline(store=store, miner=miner, joiner=joiner, settings=settings, clock=clk)
    return pipeline, store, drain_file


def test_load_config_defaults_env_expansion_and_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify load_config expands env vars, defaults state_path next to db, and reads YAML."""
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    monkeypatch.chdir(tmp_path)

    defaults = load_config(None)
    assert defaults.db_path == str(tmp_path / "Roaming" / "logwatch" / "logwatch.db")
    assert defaults.state_path == str(tmp_path / "Roaming" / "logwatch" / "drain3_state.bin")

    cfg_file = tmp_path / "custom.yaml"
    cfg_file.write_text(
        "db_path: '%APPDATA%\\custom\\app.db'\n"
        "level_filter:\n  - ERROR\n"
        "poll_interval_seconds: 0.5\n"
        "extra_redact_patterns:\n  - ['INT-\\d+', 'internal']\n",
        encoding="utf-8",
    )
    loaded = load_config(cfg_file)
    assert loaded.db_path == str(tmp_path / "Roaming" / "custom" / "app.db")
    assert loaded.state_path == str(tmp_path / "Roaming" / "custom" / "drain3_state.bin")
    assert loaded.level_filter == ["ERROR"]
    assert loaded.poll_interval_seconds == 0.5
    assert loaded.extra_redact_patterns == [(r"INT-\d+", "internal")]


def test_repeated_db_timeouts_collapse_and_info_dropped(tmp_path: Path) -> None:
    """Verify repeated DB-timeout variants collapse to one template and INFO lines are dropped."""
    pipeline, store, _ = _make_pipeline(tmp_path)
    try:
        lines = [
            "2026-12-17T10:00:00Z ERROR DB timeout after 3021ms for user 8841",
            "2026-12-17T10:00:01Z INFO User 8841 clicked button",
            "2026-12-17T10:00:02Z ERROR DB timeout after 2987ms for user 1203",
            "2026-12-17T10:00:03Z INFO Healthcheck ok",
            "2026-12-17T10:00:04Z ERROR DB timeout after 3110ms for user 552",
        ]
        outcomes: list[Outcome] = []
        for line in lines:
            outcomes.extend(pipeline.process(LogEvent(None, None, line, "app.log")))
        outcomes.extend(pipeline.close())

        assert len(outcomes) == 3
        assert [o.is_new for o in outcomes] == [True, False, False]
        assert len({o.cluster_id for o in outcomes}) == 1
        tpl = store.get_template(outcomes[0].cluster_id)
        assert tpl is not None
        assert tpl["total_count"] == 3
        assert tpl["template"] == "DB timeout after <NUM>ms for user <NUM>"
    finally:
        store.close()


def test_secrets_never_reach_db_text_columns_or_decoded_drain3_state(tmp_path: Path) -> None:
    """Verify secret token, email, and IPv4 appear nowhere in DB text columns or decoded Drain3 state."""
    pipeline, store, state_file = _make_pipeline(tmp_path)
    secret_tok = "abc123FAKEvalue"
    fake_email = "alice.bob@example.com"
    fake_ip = "10.20.30.40"

    try:
        lines = [
            f"2026-12-17T10:01:00Z ERROR Auth failed token={secret_tok}",
            f"2026-12-17T10:02:00Z WARN Mail bounce for {fake_email}",
            f"2026-12-17T10:03:00Z ERROR Upstream refused from {fake_ip}",
        ]
        for line in lines:
            pipeline.process(LogEvent(None, None, line, "app.log"))
        pipeline.close()
    finally:
        store.close()

    # Check every TEXT column in every table of the SQLite DB
    conn = sqlite3.connect(str(tmp_path / "test.db"))
    tables = [
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    ]
    all_db_text: list[str] = []
    for table in tables:
        cols = [
            c[1]
            for c in conn.execute(f"PRAGMA table_info({table})").fetchall()
            if "TEXT" in str(c[2]).upper()
        ]
        if not cols:
            continue
        for row in conn.execute(f"SELECT {', '.join(cols)} FROM {table}").fetchall():
            for val in row:
                if val is not None:
                    all_db_text.append(str(val))
    conn.close()

    combined_db = "\n".join(all_db_text)
    for forbidden in (secret_tok, fake_email, fake_ip):
        assert forbidden not in combined_db

    # Decompress Drain3 state and verify secrets are absent there too
    decoded_state = zlib.decompress(base64.b64decode(state_file.read_bytes())).decode("utf-8")
    for forbidden in (secret_tok, fake_email, fake_ip):
        assert forbidden not in decoded_state


def test_python_traceback_fixture_produces_exception_signature_without_frames(
    tmp_path: Path,
) -> None:
    """Verify Python traceback fixture joins into one event and excludes frame lines from template."""
    pipeline, store, _ = _make_pipeline(tmp_path)
    try:
        tb_lines = (FIXTURES_DIR / "python_traceback.log").read_text(encoding="utf-8").splitlines()
        # Only feed the traceback block (before the trailing INFO line)
        outcomes: list[Outcome] = []
        for line in tb_lines:
            outcomes.extend(pipeline.process(LogEvent(None, None, line, "tb.log")))
        outcomes.extend(pipeline.close())

        assert len(outcomes) == 1
        tpl = store.get_template(outcomes[0].cluster_id)
        assert tpl is not None
        assert "ValueError: invalid literal for int() with base <NUM>: 'abc'" in tpl["template"]
        assert "parse_payload" not in tpl["template"]
        assert 'File "' not in tpl["template"]
    finally:
        store.close()


def test_pipeline_error_increments_counter_rate_limits_stderr_and_continues(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify miner exception increments pipeline.errors, rate-limits stderr, and keeps processing."""
    clock = FakeClock(10.0)
    pipeline, store, _ = _make_pipeline(tmp_path, clock=clock)
    orig_mine = pipeline._miner.mine
    calls = {"n": 0}

    def flaky_mine(sig: str):
        calls["n"] += 1
        if calls["n"] in (1, 2):
            raise RuntimeError("boom")
        return orig_mine(sig)

    pipeline._miner.mine = flaky_mine  # type: ignore[method-assign]
    try:
        pipeline.process(LogEvent(None, None, "2026-12-17T10:00:00Z ERROR first bad", "a.log"))
        clock.advance(2.0)  # within 10s cooldown -> second error suppressed on stderr
        pipeline.process(LogEvent(None, None, "2026-12-17T10:00:01Z ERROR second bad", "a.log"))
        pipeline.process(LogEvent(None, None, "2026-12-17T10:00:02Z ERROR third good", "a.log"))
        outcomes = pipeline.close()

        assert pipeline.errors == 2
        assert len(outcomes) == 1
        assert outcomes[0].template == "third good"

        err_lines = [line for line in capsys.readouterr().err.splitlines() if line.strip()]
        assert len(err_lines) == 1
    finally:
        store.close()


def test_tick_runs_hourly_purge_samples_with_fake_clock(tmp_path: Path) -> None:
    """Verify Pipeline.tick() runs purge_samples once per hour using injected clock."""
    mono_clock = FakeClock(0.0)
    now_dt = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
    pipeline, store, _ = _make_pipeline(
        tmp_path, clock=mono_clock, retention_days=7, store_clock_dt=now_dt
    )
    try:
        old_ts = now_dt - timedelta(days=9)
        store.record_event(1, "Old error", "ERROR", old_ts, "old sample")
        store.commit()

        # Before 1 hour -> sample remains
        mono_clock.advance(3500.0)
        pipeline.tick()
        assert store._conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 1

        # After 1 hour -> purge_samples runs from tick()
        mono_clock.advance(100.0)
        pipeline.tick()
        assert store._conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 0
    finally:
        store.close()
