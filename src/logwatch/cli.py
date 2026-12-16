"""CLI entrypoint for logwatch."""

import typer

app = typer.Typer(help="Local-first log monitoring agent.")


@app.command()
def watch() -> None:
    """Tail a log file."""
    typer.echo("not implemented")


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
