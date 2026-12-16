"""Sanity tests for package import and CLI entrypoint."""

import shutil
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

import logwatch
from logwatch.cli import app


def test_import_logwatch() -> None:
    """Verify the logwatch package imports cleanly."""
    assert logwatch is not None


def test_cli_help_exits_zero() -> None:
    """Verify `logwatch --help` exits with code 0."""
    runner = CliRunner()
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0

    venv_logwatch = Path(sys.executable).with_name("logwatch.exe")
    cmd = str(venv_logwatch) if venv_logwatch.exists() else shutil.which("logwatch")
    assert cmd is not None, "logwatch executable not found"
    proc = subprocess.run([cmd, "--help"], capture_output=True, text=True, check=False)
    assert proc.returncode == 0
