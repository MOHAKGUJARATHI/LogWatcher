"""Tests for ConfigError handling across config.py and all 6 CLI commands."""

from pathlib import Path
import sys

import pytest
from typer.testing import CliRunner

from logwatch.cli import app
from logwatch.config import ConfigError, Settings, load_config

runner = CliRunner()


def _command_args(command: str, cfg: Path, log_file: Path) -> list[str]:
    if command == "watch":
        return ["watch", str(log_file), "--no-notify", "--config", str(cfg)]
    if command == "run":
        return ["run", "--no-notify", "--config", str(cfg), "--", sys.executable, "-c", "pass"]
    if command in ("report", "status"):
        return [command, "--config", str(cfg)]
    return [command, "1", "--config", str(cfg)]


def test_repo_config_yaml_and_missing_optional_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify repo config.yaml loads cleanly and missing optional ./config.yaml uses defaults."""
    loaded = load_config(Path("config.yaml"))
    assert isinstance(loaded, Settings)

    monkeypatch.chdir(tmp_path)
    defaults = load_config(None)
    assert isinstance(defaults, Settings)

    non_map = tmp_path / "list.yaml"
    non_map.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="top level must be a mapping"):
        load_config(non_map)


@pytest.mark.parametrize("command", ["watch", "run", "report", "status", "mute", "ack"])
@pytest.mark.parametrize(
    ("case", "content", "expected_substr"),
    [
        ("missing", None, "Config file not found"),
        ("invalid_yaml", "poll_interval_seconds: [unclosed\n", "Invalid YAML"),
        ("unknown_key", "silence_minute: 5\n", "silence_minute"),
        ("wrong_type", "poll_interval_seconds: abc\n", "poll_interval_seconds"),
    ],
    ids=["missing", "invalid_yaml", "unknown_key", "wrong_type"],
)
def test_all_commands_report_config_errors_cleanly(
    tmp_path: Path,
    command: str,
    case: str,
    content: str | None,
    expected_substr: str,
) -> None:
    """Verify all 6 commands exit 1 with a one-line message and no traceback on config errors."""
    cfg = tmp_path / f"{command}_{case}.yaml"
    if content is not None:
        cfg.write_text(content, encoding="utf-8")
    log_file = tmp_path / "dummy.log"

    res = runner.invoke(app, _command_args(command, cfg, log_file))
    assert res.exit_code == 1
    assert expected_substr in res.output
    assert "Traceback" not in res.output
