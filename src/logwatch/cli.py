"""CLI entrypoint for logwatch."""

from collections.abc import Callable
from pathlib import Path
import time

from rich.console import Console
from rich.table import Table
import typer

from logwatch.alerts.bundler import Bundler
from logwatch.alerts.desktop import ConsoleNotifier, DesktopNotifier
from logwatch.config import load_config
from logwatch.pipeline.detector import Detector
from logwatch.pipeline.miner import TemplateMiner
from logwatch.pipeline.multiline import MultilineJoiner
from logwatch.pipeline.runner import Outcome, Pipeline
from logwatch.sources.file_tailer import FileTailer
from logwatch.store.db import Store
from logwatch.store.retention import purge_samples

app = typer.Typer(help="Local-first log monitoring agent.")


def _handle_outcomes(
    detector: Detector, bundler: Bundler, outcomes: list[Outcome]
) -> None:
    """Print new-template lines, detector alerts, and submit detections to bundler."""
    for outcome in outcomes:
        if outcome.is_new:
            typer.echo(f"NEW #{outcome.cluster_id} {outcome.template}")
        for det in detector.observe(outcome):
            typer.echo(f"ALERT [{det.severity}] {det.kind} #{det.template_id} {det.template}")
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
            str(row["template"]),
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
    settings = load_config(config)
    resolved_path = file.resolve()
    source_key = str(resolved_path)
    out_console = console or Console()

    if no_notify or not settings.notify_enabled:
        notifier: ConsoleNotifier | DesktopNotifier = ConsoleNotifier()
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
            state_provider=lambda: (source_key, *tailer.state()),
        )

        if not resolved_path.exists():
            typer.echo(f"Waiting for {file}...")

        try:
            while True:
                for event in tailer.read_available():
                    _handle_outcomes(detector, bundler, pipeline.process(event))
                _handle_outcomes(detector, bundler, pipeline.tick())
                bundler.flush_due()
                sleep(settings.poll_interval_seconds)
        except KeyboardInterrupt:
            _handle_outcomes(detector, bundler, pipeline.close())
            store.commit()
            bundler.flush()
            notifier.close()
            _print_summary_table(store, out_console)
        finally:
            notifier.close()
            tailer.close()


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
def run() -> None:
    """Launch a command and watch its output."""
    typer.echo("not implemented")


@app.command()
def report() -> None:
    """Show patterns and counts."""
    typer.echo("not implemented")


@app.command()
def status() -> None:
    """Show running state and recent alerts."""
    typer.echo("not implemented")


@app.command()
def mute() -> None:
    """Mute alerts for a template."""
    typer.echo("not implemented")


@app.command()
def ack() -> None:
    """Acknowledge a template alert."""
    typer.echo("not implemented")


@app.command()
def doctor() -> None:
    """Check configuration, access, and database health."""
    typer.echo("not implemented")


@app.command()
def demo() -> None:
    """Replay the demo sample log."""
    typer.echo("not implemented")
