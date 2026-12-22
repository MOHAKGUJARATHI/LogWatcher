"""End-to-end tests for FileTailer + Pipeline + Store + logwatch watch."""

from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from logwatch.cli import app, run_watch
from logwatch.config import Settings
from logwatch.pipeline.miner import TemplateMiner
from logwatch.pipeline.multiline import MultilineJoiner
from logwatch.pipeline.runner import Pipeline
from logwatch.sources.file_tailer import FileTailer
from logwatch.store.db import Store


class FakeClock:
    """Deterministic float clock for e2e tests."""

    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _run_tailer_batch(
    log_file: Path,
    db_file: Path,
    state_file: Path,
    from_start: bool,
    clock: FakeClock,
) -> dict[str, int]:
    """Run one watch session draining currently available lines and closing cleanly."""
    settings = Settings(db_path=str(db_file), state_path=str(state_file), commit_interval_seconds=1.0)
    source_key = str(log_file.resolve())

    with Store(db_file) as store:
        initial_state = None if from_start else store.load_source_state(source_key)
        tailer = FileTailer(log_file, from_start=from_start, initial_state=initial_state)
        miner = TemplateMiner(state_path=state_file)
        joiner = MultilineJoiner(clock=clock)
        pipeline = Pipeline(
            store=store,
            miner=miner,
            joiner=joiner,
            settings=settings,
            clock=clock,
            state_provider=lambda: (source_key, *tailer.state()),
        )
        for ev in tailer.read_available():
            pipeline.process(ev)
        clock.advance(2.0)
        pipeline.tick()
        pipeline.close()
        tailer.close()
        return {row["template"]: int(row["total_count"]) for row in store.list_templates()}


def test_restart_resumes_from_saved_state_without_double_counting(tmp_path: Path) -> None:
    """Verify splitting a log across two sessions yields exact counts of a single full run."""
    log_lines = [
        "2026-12-17T10:00:00Z ERROR DB timeout after 100ms for user 1",
        "2026-12-17T10:00:01Z WARN Disk usage at 85%",
        "2026-12-17T10:00:02Z INFO Ignored info noise",
        "2026-12-17T10:00:03Z ERROR DB timeout after 200ms for user 2",
        "2026-12-17T10:00:04Z ERROR Payment failed for order 99",
        "2026-12-17T10:00:05Z WARN Disk usage at 91%",
    ]

    # Single full run baseline
    full_log = tmp_path / "full.log"
    full_log.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    full_counts = _run_tailer_batch(
        full_log, tmp_path / "full.db", tmp_path / "full_drain.bin", True, FakeClock()
    )

    # Two-phase restart run
    part_log = tmp_path / "part.log"
    part_db = tmp_path / "part.db"
    part_drain = tmp_path / "part_drain.bin"
    part_log.write_text("\n".join(log_lines[:3]) + "\n", encoding="utf-8")
    clock = FakeClock()
    _run_tailer_batch(part_log, part_db, part_drain, True, clock)

    with open(part_log, "a", encoding="utf-8") as f:
        f.write("\n".join(log_lines[3:]) + "\n")

    resumed_counts = _run_tailer_batch(part_log, part_db, part_drain, False, clock)
    assert resumed_counts == full_counts


def test_rotation_mid_run_counts_new_file_lines(tmp_path: Path) -> None:
    """Verify rotating the log file mid-run reads and counts the new file's lines."""
    log_file = tmp_path / "app.log"
    rotated_file = tmp_path / "app.log.1"
    db_file = tmp_path / "rot.db"
    state_file = tmp_path / "rot_drain.bin"
    clock = FakeClock()
    settings = Settings(db_path=str(db_file), state_path=str(state_file))
    source_key = str(log_file.resolve())

    log_file.write_text("2026-12-17T10:00:00Z ERROR DB timeout after 100ms\n", encoding="utf-8")

    with Store(db_file) as store:
        tailer = FileTailer(log_file, from_start=True)
        pipeline = Pipeline(
            store=store,
            miner=TemplateMiner(state_path=state_file),
            joiner=MultilineJoiner(clock=clock),
            settings=settings,
            clock=clock,
            state_provider=lambda: (source_key, *tailer.state()),
        )
        for ev in tailer.read_available():
            pipeline.process(ev)

        # Rotate mid-run
        log_file.rename(rotated_file)
        log_file.write_text(
            "2026-12-17T10:00:05Z ERROR DB timeout after 250ms\n"
            "2026-12-17T10:00:06Z ERROR New rotated error\n",
            encoding="utf-8",
        )
        for ev in tailer.read_available():
            pipeline.process(ev)
        pipeline.close()
        tailer.close()

        counts = {row["template"]: int(row["total_count"]) for row in store.list_templates()}
        assert counts["DB timeout after <NUM>ms"] == 2
        assert counts["New rotated error"] == 1


def test_watch_waits_for_missing_file_and_prints_summary_table(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify run_watch waits for missing file, processes once created, and exits cleanly on Ctrl+C."""
    log_file = tmp_path / "delayed.log"
    cfg_file = tmp_path / "cfg.yaml"
    db_file = tmp_path / "watch.db"
    cfg_file.write_text(
        f"db_path: {str(db_file)!r}\npoll_interval_seconds: 0.1\n",
        encoding="utf-8",
    )

    clock = FakeClock()
    polls = {"n": 0}

    def fake_sleep(seconds: float) -> None:
        polls["n"] += 1
        clock.advance(seconds)
        if polls["n"] == 1:
            log_file.write_text(
                "2026-12-17T10:00:00Z ERROR Delayed failure 1\n"
                "2026-12-17T10:00:01Z ERROR Delayed failure 2\n",
                encoding="utf-8",
            )
        elif polls["n"] >= 3:
            raise KeyboardInterrupt

    console = Console(record=True, width=100)
    run_watch(
        file=log_file,
        from_start=True,
        config=cfg_file,
        no_notify=True,
        sleep_fn=fake_sleep,
        clock=clock,
        console=console,
    )

    captured = capsys.readouterr()
    assert f"Waiting for {log_file}..." in captured.out
    assert "NEW #1 Delayed failure <NUM>" in captured.out
    table_text = console.export_text()
    assert "Top Templates" in table_text
    assert "Delayed failure <NUM>" in table_text

    with Store(db_file) as store:
        assert store.get_template(1)["total_count"] == 2
        assert store.load_source_state(str(log_file.resolve())) is not None


def test_cli_watch_command_exits_zero_on_ctrl_c(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify `logwatch watch` Typer CLI exits 0 on KeyboardInterrupt."""
    log_file = tmp_path / "cli.log"
    log_file.write_text("2026-12-17T10:00:00Z ERROR CLI error 7\n", encoding="utf-8")
    cfg_file = tmp_path / "cfg.yaml"
    cfg_file.write_text(f"db_path: {str(tmp_path / 'cli.db')!r}\n", encoding="utf-8")

    def stop_immediately(_seconds: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("logwatch.cli.time.sleep", stop_immediately)
    runner = CliRunner()
    result = runner.invoke(
        app, ["watch", str(log_file), "--from-start", "--no-notify", "--config", str(cfg_file)]
    )
    assert result.exit_code == 0
    assert "NEW #1 CLI error <NUM>" in result.output
