"""CLI entrypoint for logwatch."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from enum import Enum
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import threading
import time
from typing import Any

import psutil
from rich.console import Console
from rich.table import Table
from rich.text import Text
import typer

from logwatch.alerts.bundler import Bundler
from logwatch.alerts.desktop import ConsoleNotifier, DesktopNotifier
from logwatch.config import ConfigError, Settings, load_config
from logwatch.explain.evidence import EvidenceRunner
from logwatch.explain.explainer import explain_template
from logwatch.explain.redact import redact
from logwatch.explain.rules import KnowledgeBase, KnowledgeBaseError, load_default_kb
from logwatch.models import LogEvent
from logwatch.pipeline.detector import Detector
from logwatch.pipeline.miner import TemplateMiner
from logwatch.pipeline.multiline import MultilineJoiner
from logwatch.pipeline.runner import Outcome, Pipeline
from logwatch.pipeline.silence import SilenceMonitor
from logwatch.sources.command_wrapper import CommandWrapper
from logwatch.sources.file_tailer import FileTailer
from logwatch.store.db import Store
from logwatch.store.retention import purge_samples

app = typer.Typer(help="Local-first log monitoring agent.")

_LOCK_FILENAME = "watch.lock.json"
_LOCK_STALE_SECONDS = 60.0
_LOCK_REFRESH_SECONDS = 10.0
_LOCK_REPLACE_RETRIES = 5
_LOCK_REPLACE_WAIT_SECONDS = 0.02
_SINCE_RE = re.compile(r"^([1-9]\d*)([mhd])$")
_CTRL_SPACE_RE = re.compile(r"[\r\n\t]+")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_CTRL_KEEP_NEWLINE_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
_REPORT_CONSOLE_WIDTH = 120


class TemplateStatus(str, Enum):
    """Allowed template statuses for CLI filtering."""

    new = "new"
    known = "known"
    muted = "muted"
    resolved = "resolved"


def _safe_text(value: object, preserve_newlines: bool = False) -> Text:
    """Strip control characters (including ESC) and wrap as literal Rich ``Text``."""
    raw = str(value) if value is not None else ""
    if preserve_newlines:
        cleaned = _CTRL_KEEP_NEWLINE_RE.sub("", raw)
    else:
        cleaned = _CTRL_SPACE_RE.sub(" ", raw)
        cleaned = _CTRL_CHARS_RE.sub("", cleaned)
    return Text(cleaned)


def _make_console(console: Console | None = None) -> Console:
    """Return a width-stable Rich Console so CLI/test output is consistent."""
    return console or Console(width=_REPORT_CONSOLE_WIDTH, no_color=True, legacy_windows=False)


def _parse_since(spec: str, now_utc: datetime | None = None) -> datetime:
    """Parse ``<int>m|h|d`` into a UTC datetime floored to the start of its hour."""
    match = _SINCE_RE.match(spec.strip())
    if match is None:
        raise ValueError(f"Invalid --since value: {spec!r}. Expected e.g. 30m, 6h, 7d.")
    amount = int(match.group(1))
    unit = match.group(2)
    now = now_utc or datetime.now(timezone.utc)
    if unit == "m":
        delta = timedelta(minutes=amount)
    elif unit == "h":
        delta = timedelta(hours=amount)
    else:
        delta = timedelta(days=amount)
    return (now - delta).replace(minute=0, second=0, microsecond=0)


def _lock_path_for(db_path: str | Path) -> Path:
    """Return the watch lock file path beside ``db_path``."""
    return Path(db_path).parent / _LOCK_FILENAME


def _read_lock(lock_path: Path) -> dict[str, Any] | None:
    """Read and parse ``watch.lock.json``, returning None if missing or invalid."""
    try:
        raw = lock_path.read_text(encoding="utf-8").strip()
        if not raw:
            return None
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None
        return data
    except (OSError, json.JSONDecodeError):
        return None


def _is_lock_alive(lock_data: dict[str, Any] | None, now_utc: datetime) -> bool:
    """Return True if the lock references a living PID updated within 60 seconds."""
    if not lock_data:
        return False
    pid = lock_data.get("pid")
    updated_raw = lock_data.get("updated_at")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if not isinstance(updated_raw, str):
        return False
    try:
        updated_dt = datetime.fromisoformat(updated_raw)
        if updated_dt.tzinfo is None:
            updated_dt = updated_dt.replace(tzinfo=timezone.utc)
        else:
            updated_dt = updated_dt.astimezone(timezone.utc)
    except ValueError:
        return False
    age = (now_utc - updated_dt).total_seconds()
    return age < _LOCK_STALE_SECONDS and psutil.pid_exists(pid)


def _write_lock_refresh(
    lock_path: Path,
    payload: dict[str, Any],
    sleep_fn: Callable[[float], None] = time.sleep,
) -> None:
    """Atomically overwrite ``watch.lock.json``, retrying transient Windows replace errors."""
    tmp_path = lock_path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(payload), encoding="utf-8")
    for attempt in range(_LOCK_REPLACE_RETRIES):
        try:
            os.replace(tmp_path, lock_path)
            return
        except OSError:
            if attempt + 1 < _LOCK_REPLACE_RETRIES:
                sleep_fn(_LOCK_REPLACE_WAIT_SECONDS)
    # All retries failed: skip this refresh and try again at the next interval.


def _acquire_watch_lock(lock_path: Path, watched_file: str) -> dict[str, Any]:
    """Atomically create ``watch.lock.json``, overwriting a stale lock once if needed."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.isoformat()
    payload = {
        "pid": os.getpid(),
        "file": watched_file,
        "started_at": now_iso,
        "updated_at": now_iso,
    }
    encoded = json.dumps(payload).encode("utf-8")

    for attempt in range(2):
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, encoded)
            finally:
                os.close(fd)
            return payload
        except FileExistsError:
            existing = _read_lock(lock_path)
            if _is_lock_alive(existing, now_utc):
                pid = existing["pid"]  # type: ignore[index]
                typer.echo(f"Another watcher (pid {pid}) is using this database")
                raise typer.Exit(code=1)
            if attempt == 0:
                lock_path.unlink(missing_ok=True)
                continue
            typer.echo("Another watcher is using this database")
            raise typer.Exit(code=1)

    raise typer.Exit(code=1)


def _load_config_or_exit(config: Path | None) -> Settings:
    """Load configuration or print a one-line error to stderr and exit 1."""
    try:
        return load_config(config)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)


def _load_kb_or_exit(settings: Settings) -> KnowledgeBase:
    """Load the default (and optional extra) KB or print a one-line error and exit 1."""
    try:
        return load_default_kb(settings)
    except KnowledgeBaseError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)


def _open_store_or_exit(
    config: Path | None, read_only: bool, settings: Settings | None = None
) -> tuple[Store, Path]:
    """Load config and open an existing DB, printing concise errors and exiting 1 on failure."""
    resolved = settings if settings is not None else _load_config_or_exit(config)
    db_path = Path(resolved.db_path)
    try:
        store = Store.open_existing(db_path, read_only=read_only)
    except FileNotFoundError:
        typer.echo("No database yet. Run: logwatch watch <file>")
        raise typer.Exit(code=1)
    except RuntimeError as exc:
        typer.echo(str(exc))
        raise typer.Exit(code=1)
    except sqlite3.OperationalError as exc:
        if "locked" in str(exc).lower():
            typer.echo("Database busy, try again in a moment")
        else:
            typer.echo(f"Database error: {exc}")
        raise typer.Exit(code=1)
    return store, db_path


def _handle_outcomes(
    detector: Detector,
    bundler: Bundler,
    outcomes: list[Outcome],
    store: Store | None = None,
    kb: KnowledgeBase | None = None,
    pipeline: Pipeline | None = None,
) -> None:
    """Print new-template lines, enrich NEW/SPIKE detections (rules only), and submit to bundler."""
    for outcome in outcomes:
        if outcome.is_new:
            typer.echo(f"NEW #{outcome.cluster_id} {outcome.template}")
        for det in detector.observe(outcome):
            if store is not None and kb is not None and det.kind in ("new", "spike"):
                try:
                    exp = explain_template(store, kb, det.template_id, cache=True)
                    if exp is not None:
                        top_cause = exp.hypotheses[0]["cause"] if exp.hypotheses else None
                        det.detail["top_cause"] = top_cause
                        det.detail["confidence"] = exp.confidence
                    else:
                        det.detail["top_cause"] = None
                        det.detail["confidence"] = "low"
                except Exception as exc:
                    det.detail["top_cause"] = None
                    det.detail["confidence"] = "low"
                    if pipeline is not None:
                        pipeline.record_error(exc)
            typer.echo(f"ALERT [{det.severity}] {det.kind} #{det.template_id} {det.template}")
            bundler.submit(det)


def _handle_silence(bundler: Bundler, detections: list[Any]) -> None:
    """Print silence detections and submit them to the bundler."""
    for det in detections:
        typer.echo(f"ALERT [{det.severity}] {det.kind} {det.template}")
        bundler.submit(det)


def _print_summary_table(store: Store, console: Console) -> None:
    """Render a Rich table of the top 20 templates by count."""
    table = Table(title="Top Templates")
    table.add_column("ID", justify="right", style="cyan")
    table.add_column("Count", justify="right", style="magenta")
    table.add_column("Level", style="yellow")
    table.add_column("Template", overflow="fold")

    for row in store.list_templates(order="count", limit=20):
        table.add_row(
            str(row["id"]),
            str(row["total_count"]),
            str(row["level"] or ""),
            _safe_text(row["template"]),
        )
    console.print(table)


def run_watch(
    file: Path,
    from_start: bool = False,
    config: Path | None = None,
    no_notify: bool = False,
    sleep_fn: Callable[[float], None] | None = None,
    clock: Callable[[], float] | None = None,
    console: Console | None = None,
) -> None:
    """Tail ``file`` through the logwatch pipeline until interrupted."""
    sleep = sleep_fn or time.sleep
    clk = clock or time.monotonic
    settings = _load_config_or_exit(config)
    kb = _load_kb_or_exit(settings)
    resolved_path = file.resolve()
    source_key = str(resolved_path)
    out_console = console or Console()

    lock_path = _lock_path_for(settings.db_path)
    lock_payload = _acquire_watch_lock(lock_path, source_key)
    last_lock_refresh = clk()
    notifier: ConsoleNotifier | DesktopNotifier | None = None
    tailer: FileTailer | None = None

    try:
        if no_notify or not settings.notify_enabled:
            notifier = ConsoleNotifier()
        else:
            notifier = DesktopNotifier(
                timeout_critical=settings.notify_timeout_critical,
                timeout_medium=settings.notify_timeout_medium,
                clock=clk,
            )
        bundler = Bundler(notifier=notifier, settings=settings, clock=clk)

        with Store(settings.db_path) as store:
            purge_samples(store, older_than_days=settings.retention_days)
            miner = TemplateMiner(state_path=settings.state_path)
            joiner = MultilineJoiner(clock=clk)
            detector = Detector(store=store, settings=settings)
            silence = SilenceMonitor(
                settings=settings,
                source_name=file.name,
                clock=clk,
                is_alive=lambda: True,
            )

            initial_state = None if from_start else store.load_source_state(source_key)
            tailer = FileTailer(
                resolved_path,
                from_start=from_start,
                poll_interval=settings.poll_interval_seconds,
                initial_state=initial_state,
            )
            pipeline = Pipeline(
                store=store,
                miner=miner,
                joiner=joiner,
                settings=settings,
                clock=clk,
                state_provider=lambda: (source_key, *tailer.state()),  # type: ignore[union-attr]
            )

            if not resolved_path.exists():
                typer.echo(f"Waiting for {file}...")

            try:
                while True:
                    for event in tailer.read_available():
                        silence.note_line()
                        _handle_outcomes(
                            detector,
                            bundler,
                            pipeline.process(event),
                            store=store,
                            kb=kb,
                            pipeline=pipeline,
                        )
                    _handle_outcomes(
                        detector,
                        bundler,
                        pipeline.tick(),
                        store=store,
                        kb=kb,
                        pipeline=pipeline,
                    )
                    _handle_silence(bundler, silence.check())
                    bundler.flush_due()
                    now_mono = clk()
                    if (now_mono - last_lock_refresh) >= _LOCK_REFRESH_SECONDS:
                        lock_payload["updated_at"] = datetime.now(timezone.utc).isoformat()
                        _write_lock_refresh(lock_path, lock_payload)
                        last_lock_refresh = now_mono
                    sleep(settings.poll_interval_seconds)
            except KeyboardInterrupt:
                _handle_outcomes(
                    detector,
                    bundler,
                    pipeline.close(),
                    store=store,
                    kb=kb,
                    pipeline=pipeline,
                )
                store.commit()
                bundler.flush()
                notifier.close()
                if pipeline.ignored > 0:
                    print(
                        f"logwatch: ignored {pipeline.ignored} events",
                        file=sys.stderr,
                    )
                _print_summary_table(store, out_console)
    finally:
        if notifier is not None:
            notifier.close()
        if tailer is not None:
            tailer.close()
        lock_path.unlink(missing_ok=True)


@app.command()
def watch(
    file: Path = typer.Argument(..., help="Log file to tail."),
    from_start: bool = typer.Option(
        False, "--from-start", help="Read from the beginning of the file."
    ),
    config: Path | None = typer.Option(
        None, "--config", help="Path to YAML configuration file."
    ),
    no_notify: bool = typer.Option(
        False, "--no-notify", help="Print notifications to stdout instead of desktop pop-ups."
    ),
) -> None:
    """Tail a log file and track error templates."""
    run_watch(file=file, from_start=from_start, config=config, no_notify=no_notify)


@app.command()
def report(
    top: int = typer.Option(20, "--top", help="Maximum number of templates to show."),
    since: str = typer.Option(
        "24h",
        "--since",
        help="Time window with hour resolution (e.g. 30m, 6h, 7d).",
    ),
    status_filter: TemplateStatus | None = typer.Option(
        None, "--status", help="Filter by template status."
    ),
    template_id: int | None = typer.Option(
        None, "--id", help="Show detailed view for one template ID."
    ),
    config: Path | None = typer.Option(
        None, "--config", help="Path to YAML configuration file."
    ),
) -> None:
    """Show patterns and counts (or details for one template with --id)."""
    if top < 1:
        typer.echo("--top must be at least 1")
        raise typer.Exit(code=1)

    since_dt: datetime | None = None
    if template_id is None:
        try:
            since_dt = _parse_since(since)
        except ValueError as exc:
            typer.echo(str(exc))
            raise typer.Exit(code=1)

    console = _make_console()
    store, _ = _open_store_or_exit(config, read_only=True)
    try:
        if template_id is not None:
            tpl = store.get_template(template_id)
            if tpl is None:
                typer.echo(f"Template {template_id} not found")
                raise typer.Exit(code=1)

            console.print(Text(f"Template #{tpl['id']}"))
            console.print(_safe_text(tpl["template"], preserve_newlines=False))
            console.print(
                Text(
                    f"Status: {tpl['status']}  Level: {tpl['level'] or ''}  "
                    f"Total: {tpl['total_count']}"
                )
            )
            console.print(
                Text(f"First seen: {tpl['first_seen']}  Last seen: {tpl['last_seen']}")
            )

            samples = store.get_samples(template_id, limit=3)
            sample_table = Table(title="Samples (redacted)")
            sample_table.add_column("Time")
            sample_table.add_column("Sample", overflow="fold")
            for s in samples:
                sample_table.add_row(
                    str(s["ts"]), _safe_text(s["raw_line_redacted"], preserve_newlines=True)
                )
            console.print(sample_table)

            since_24h = datetime.now(timezone.utc) - timedelta(hours=24)
            hourly = store.hourly_counts(template_id, since=since_24h)
            hourly_table = Table(title="Hourly Counts (last 24h)")
            hourly_table.add_column("Hour")
            hourly_table.add_column("Count", justify="right")
            for hour_iso, count in hourly:
                hourly_table.add_row(hour_iso, str(count))
            console.print(hourly_table)

            alerts = store.get_alerts(template_id=template_id, limit=50)
            alert_table = Table(title="Alert History")
            alert_table.add_column("Type")
            alert_table.add_column("Time")
            for a in alerts:
                alert_table.add_row(str(a["type"]), str(a["sent_at"]))
            console.print(alert_table)
            console.print(Text(f"Explain: logwatch explain {template_id}"))
            return

        status_val = status_filter.value if status_filter is not None else None
        rows = store.report_templates(since=since_dt, status=status_val, limit=top)
        table = Table(title="Templates Report")
        table.add_column("ID", justify="right")
        table.add_column("Count", justify="right")
        table.add_column("Level")
        table.add_column("Status")
        table.add_column("Last Seen")
        table.add_column("Template", overflow="fold")
        for row in rows:
            table.add_row(
                str(row["id"]),
                str(row["window_count"]),
                str(row["level"] or ""),
                str(row["status"]),
                str(row["last_seen"]),
                _safe_text(row["template"]),
            )
        console.print(table)
    except sqlite3.OperationalError as exc:
        if "locked" in str(exc).lower():
            typer.echo("Database busy, try again in a moment")
        else:
            typer.echo(f"Database error: {exc}")
        raise typer.Exit(code=1)
    finally:
        store.close()


@app.command()
def status(
    config: Path | None = typer.Option(
        None, "--config", help="Path to YAML configuration file."
    ),
) -> None:
    """Show running state and recent alerts."""
    console = _make_console()
    store, db_path = _open_store_or_exit(config, read_only=True)
    try:
        stats = store.summary_stats()
        size_bytes = db_path.stat().st_size if db_path.exists() else 0
        lock_data = _read_lock(_lock_path_for(db_path))
        now_utc = datetime.now(timezone.utc)
        if _is_lock_alive(lock_data, now_utc):
            watcher_text = (
                f"running (pid {lock_data['pid']}, "  # type: ignore[index]
                f"file {lock_data['file']}, "  # type: ignore[index]
                f"since {lock_data['started_at']})"  # type: ignore[index]
            )
        else:
            watcher_text = "not running"

        console.print(Text(f"DB: {db_path} ({size_bytes} bytes)"))
        console.print(
            Text(
                f"Templates: {stats['template_count']}  "
                f"Total events: {stats['total_events']}  "
                f"Newest: {stats['newest_last_seen'] or '-'}"
            )
        )
        console.print(_safe_text(f"Watcher: {watcher_text}"))

        alert_table = Table(title="Last 5 Alerts")
        alert_table.add_column("Type")
        alert_table.add_column("Template", overflow="fold")
        alert_table.add_column("Time")
        for a in store.get_alerts(limit=5):
            alert_table.add_row(
                str(a["type"]),
                _safe_text(a["template"] or "-"),
                str(a["sent_at"]),
            )
        console.print(alert_table)
    except sqlite3.OperationalError as exc:
        if "locked" in str(exc).lower():
            typer.echo("Database busy, try again in a moment")
        else:
            typer.echo(f"Database error: {exc}")
        raise typer.Exit(code=1)
    finally:
        store.close()


@app.command()
def mute(
    template_id: int = typer.Argument(..., help="Template ID to mute or unmute."),
    undo: bool = typer.Option(False, "--undo", help="Unmute and set status back to known."),
    config: Path | None = typer.Option(
        None, "--config", help="Path to YAML configuration file."
    ),
) -> None:
    """Mute (or unmute with --undo) alerts for a template."""
    target_status = "known" if undo else "muted"
    store, _ = _open_store_or_exit(config, read_only=False)
    try:
        store.set_status(template_id, target_status)
        store.commit()
        typer.echo(f"Template {template_id} set to {target_status}")
    except KeyError:
        typer.echo(f"Template {template_id} not found")
        raise typer.Exit(code=1)
    except sqlite3.OperationalError as exc:
        if "locked" in str(exc).lower():
            typer.echo("Database busy, try again in a moment")
        else:
            typer.echo(f"Database error: {exc}")
        raise typer.Exit(code=1)
    finally:
        store.close()


@app.command()
def ack(
    template_id: int = typer.Argument(..., help="Template ID to acknowledge."),
    config: Path | None = typer.Option(
        None, "--config", help="Path to YAML configuration file."
    ),
) -> None:
    """Acknowledge a template alert (sets status to known unless muted)."""
    store, _ = _open_store_or_exit(config, read_only=False)
    try:
        tpl = store.get_template(template_id)
        if tpl is None:
            typer.echo(f"Template {template_id} not found")
            raise typer.Exit(code=1)
        if tpl["status"] == "muted":
            typer.echo(f"{template_id} is muted; use mute --undo first")
            raise typer.Exit(code=1)
        store.set_status(template_id, "known")
        store.commit()
        typer.echo(f"Template {template_id} acknowledged (known)")
    except sqlite3.OperationalError as exc:
        if "locked" in str(exc).lower():
            typer.echo("Database busy, try again in a moment")
        else:
            typer.echo(f"Database error: {exc}")
        raise typer.Exit(code=1)
    finally:
        store.close()


def _try_add_event(store: Store, kind: str, detail: str) -> bool:
    """Insert an event row if permitted by the DB CHECK constraint; return success."""
    try:
        store.add_event(kind, detail)
        return True
    except sqlite3.IntegrityError:
        return False


def _feed_raw_line(
    source_name: str,
    raw_line: bytes,
    pipeline: Pipeline,
    detector: Detector,
    bundler: Bundler,
    store: Store | None = None,
    kb: KnowledgeBase | None = None,
) -> None:
    """Decode one raw line and feed it through Pipeline, Detector, and Bundler."""
    text = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
    if "\r" in text:
        text = text.rsplit("\r", 1)[-1]
    event = LogEvent(timestamp=None, level=None, message=text, source=source_name)
    _handle_outcomes(
        detector,
        bundler,
        pipeline.process(event),
        store=store,
        kb=kb,
        pipeline=pipeline,
    )


def run_command_wrapper(
    args: list[str],
    config: Path | None = None,
    no_notify: bool = False,
    stop_event: threading.Event | None = None,
    clock: Callable[[], float] | None = None,
    stdout_buf: Any = None,
    stderr_buf: Any = None,
    child_wait_timeout: float = 5.0,
    terminate_wait_timeout: float = 3.0,
    kill_wait_timeout: float = 1.0,
    reader_join_timeout: float = 2.0,
) -> int:
    """Run ``args`` under logwatch monitoring and return the exit code."""
    if not args:
        typer.echo("No command provided. Usage: logwatch run -- <command>", err=True)
        return 1

    clk = clock or time.monotonic
    settings = _load_config_or_exit(config)
    kb = _load_kb_or_exit(settings)
    cmd_name = Path(args[0]).name
    source_name = f"run:{cmd_name}"
    lock_path = _lock_path_for(settings.db_path)
    lock_payload = _acquire_watch_lock(lock_path, f"run: {cmd_name}")
    last_lock_refresh = clk()

    notifier: ConsoleNotifier | DesktopNotifier | None = None
    wrapper: CommandWrapper | None = None
    wrapper_closed = False
    interrupted = False

    try:
        if no_notify or not settings.notify_enabled:
            notifier = ConsoleNotifier()
        else:
            notifier = DesktopNotifier(
                timeout_critical=settings.notify_timeout_critical,
                timeout_medium=settings.notify_timeout_medium,
                clock=clk,
            )
        bundler = Bundler(notifier=notifier, settings=settings, clock=clk)

        with Store(settings.db_path) as store:
            purge_samples(store, older_than_days=settings.retention_days)
            miner = TemplateMiner(state_path=settings.state_path)
            joiner = MultilineJoiner(clock=clk)
            detector = Detector(store=store, settings=settings)
            silence = SilenceMonitor(
                settings=settings,
                source_name=cmd_name,
                clock=clk,
                is_alive=lambda: wrapper is not None and wrapper.poll() is None,
            )
            pipeline = Pipeline(
                store=store,
                miner=miner,
                joiner=joiner,
                settings=settings,
                clock=clk,
            )

            try:
                wrapper = CommandWrapper(
                    args,
                    queue_size=settings.run_queue_size,
                    max_lines_per_second=settings.max_lines_per_second,
                    stdout_buf=stdout_buf,
                    stderr_buf=stderr_buf,
                    reader_join_timeout=reader_join_timeout,
                )
            except FileNotFoundError as exc:
                typer.echo(str(exc), err=True)
                return 127

            redacted_cmd = redact(
                " ".join(args),
                extra_patterns=settings.extra_redact_patterns or None,
            )
            if not _try_add_event(store, "process_start", redacted_cmd):
                _try_add_event(store, "restart", redacted_cmd)
            store.commit()

            try:
                while True:
                    if stop_event is not None and stop_event.is_set():
                        interrupted = True
                        break

                    item = wrapper.get_item(timeout=settings.poll_interval_seconds)
                    if item is not None:
                        _, raw_line, _ = item
                        silence.note_line()
                        _feed_raw_line(
                            source_name,
                            raw_line,
                            pipeline,
                            detector,
                            bundler,
                            store=store,
                            kb=kb,
                        )

                    _handle_outcomes(
                        detector,
                        bundler,
                        pipeline.tick(),
                        store=store,
                        kb=kb,
                        pipeline=pipeline,
                    )
                    _handle_silence(bundler, silence.check())
                    bundler.flush_due()

                    now_mono = clk()
                    if (now_mono - last_lock_refresh) >= _LOCK_REFRESH_SECONDS:
                        lock_payload["updated_at"] = datetime.now(timezone.utc).isoformat()
                        _write_lock_refresh(lock_path, lock_payload)
                        last_lock_refresh = now_mono

                    if wrapper.poll() is not None and item is None:
                        break
            except KeyboardInterrupt:
                interrupted = True

            if interrupted:
                try:
                    wrapper.proc.wait(timeout=child_wait_timeout)
                except Exception:
                    wrapper.terminate_tree(
                        wait_seconds=terminate_wait_timeout,
                        kill_wait_seconds=kill_wait_timeout,
                    )
                wrapper.close()
                wrapper_closed = True
                exit_code = 130
            else:
                wrapper.wait_readers(timeout=reader_join_timeout)
                wrapper_closed = True
                exit_code = wrapper.poll()
                if exit_code is None:
                    exit_code = 0

            for _, raw_line, _ in wrapper.drain_nowait():
                _feed_raw_line(
                    source_name,
                    raw_line,
                    pipeline,
                    detector,
                    bundler,
                    store=store,
                    kb=kb,
                )

            _handle_outcomes(
                detector,
                bundler,
                pipeline.close(),
                store=store,
                kb=kb,
                pipeline=pipeline,
            )
            bundler.flush()
            notifier.close()

            stats = wrapper.stats()
            dropped = stats["queue_full"] + stats["rate_limit"] + stats["low_priority"]
            if dropped > 0:
                summary = (
                    f"logwatch: analyzed {stats['analyzed']} lines, dropped {dropped} "
                    f"(queue_full {stats['queue_full']}, rate_limit {stats['rate_limit']}, "
                    f"low_priority {stats['low_priority']})"
                )
                print(summary, file=sys.stderr)
                _try_add_event(store, "flood", summary)

            _try_add_event(store, "process_exit", f"code {exit_code}")
            store.commit()
            if pipeline.ignored > 0:
                print(
                    f"logwatch: ignored {pipeline.ignored} events",
                    file=sys.stderr,
                )
            return int(exit_code)
    finally:
        if notifier is not None:
            notifier.close()
        if wrapper is not None and not wrapper_closed:
            wrapper.close()
        lock_path.unlink(missing_ok=True)


@app.command(
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True}
)
def run(
    ctx: typer.Context,
    config: Path | None = typer.Option(
        None, "--config", help="Path to YAML configuration file."
    ),
    no_notify: bool = typer.Option(
        False, "--no-notify", help="Print notifications to stdout instead of desktop pop-ups."
    ),
) -> None:
    """Launch a command and watch its output.

    Pass the command after ``--``, e.g. ``logwatch run -- python app.py``.
    """
    raw_args = list(ctx.args)
    if raw_args and raw_args[0] == "--":
        raw_args = raw_args[1:]
    code = run_command_wrapper(args=raw_args, config=config, no_notify=no_notify)
    raise typer.Exit(code=code)


@app.command()
def explain(
    template_id: int = typer.Argument(..., help="Template ID to explain."),
    config: Path | None = typer.Option(
        None, "--config", help="Path to YAML configuration file."
    ),
    project: Path | None = typer.Option(
        None, "--project", help="Project root folder for local git/frame evidence checks."
    ),
    no_evidence: bool = typer.Option(
        False, "--no-evidence", help="Skip local machine evidence checks (rules only)."
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Print explanation JSON and nothing else."
    ),
) -> None:
    """Explain likely causes and read-only checks for a template."""
    settings = _load_config_or_exit(config)
    kb = _load_kb_or_exit(settings)
    store, _ = _open_store_or_exit(config, read_only=True, settings=settings)
    try:
        tpl = store.get_template(template_id)
        if tpl is None:
            typer.echo(f"Template {template_id} not found")
            raise typer.Exit(code=1)

        runner: EvidenceRunner | None = None
        if not no_evidence and settings.evidence_enabled:
            project_root = (
                str(project) if project is not None else settings.project_root
            )
            runner = EvidenceRunner(settings=settings, project_root=project_root)

        explanation = explain_template(
            store, kb, template_id, cache=False, evidence=runner
        )
        if explanation is None:
            typer.echo(f"Template {template_id} not found")
            raise typer.Exit(code=1)

        if as_json:
            typer.echo(json.dumps(explanation.to_dict(), indent=2))
            return

        console = _make_console()
        console.print(Text(f"Template #{explanation.template_id}"))
        console.print(_safe_text(tpl["template"], preserve_newlines=False))
        console.print(
            Text(
                f"Severity: {explanation.severity}  Confidence: {explanation.confidence}"
            )
        )

        hyp_table = Table(title="Hypotheses")
        hyp_table.add_column("Likelihood")
        hyp_table.add_column("Cause", overflow="fold")
        hyp_table.add_column("How to verify", overflow="fold")
        if explanation.hypotheses:
            for hyp in explanation.hypotheses:
                hyp_table.add_row(
                    _safe_text(hyp.get("likelihood", "")),
                    _safe_text(hyp.get("cause", "")),
                    _safe_text(hyp.get("how_to_verify", "")),
                )
                for ev in hyp.get("evidence", []):
                    hyp_table.add_row(
                        Text(""),
                        _safe_text(f"  - {ev}"),
                        Text(""),
                    )
        else:
            hyp_table.add_row(Text("-"), Text("No matching rule hypotheses"), Text("-"))
        console.print(hyp_table)

        console.print(Text("What I could not see:"))
        if explanation.what_i_could_not_see:
            for item in explanation.what_i_could_not_see:
                console.print(_safe_text(f"  - {item}"))
        else:
            console.print(Text("  - (none)"))

        console.print(Text("Matched rules:"))
        if explanation.matched_rules:
            for rule in explanation.matched_rules:
                reasons = ", ".join(str(r) for r in rule.get("reasons", []))
                console.print(
                    _safe_text(
                        f"  - {rule.get('id', '')} (specificity {rule.get('specificity', 0)}): {reasons}"
                    )
                )
        else:
            console.print(Text("  - (none)"))

        if (
            explanation.evidence_outcome == "checked"
            and explanation.evidence_checked_at is not None
        ):
            console.print(
                Text(
                    f"Evidence checked {explanation.evidence_checked_at}. "
                    "Checks describe THIS machine only."
                )
            )
        elif explanation.evidence_outcome == "unknown":
            console.print(
                Text("Local checks could not run (see 'What I could not see').")
            )
        elif explanation.evidence_outcome == "none":
            console.print(Text("No local checks apply to this error."))
    except sqlite3.OperationalError as exc:
        if "locked" in str(exc).lower():
            typer.echo("Database busy, try again in a moment")
        else:
            typer.echo(f"Database error: {exc}")
        raise typer.Exit(code=1)
    finally:
        store.close()


@app.command()
def doctor() -> None:
    """Check configuration, access, and database health."""
    typer.echo("not implemented")


@app.command()
def demo() -> None:
    """Replay the demo sample log."""
    typer.echo("not implemented")
