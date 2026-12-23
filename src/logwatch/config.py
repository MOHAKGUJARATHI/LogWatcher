"""Configuration loading and validation."""

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
import yaml

from logwatch.explain.rules import validate_safe_regex


class ConfigError(Exception):
    """Raised when configuration cannot be read, parsed, or validated."""


class Settings(BaseModel):
    """Validated runtime settings for logwatch."""

    model_config = ConfigDict(extra="forbid")

    db_path: str = "%APPDATA%\\logwatch\\logwatch.db"
    level_filter: list[str] = Field(default_factory=lambda: ["WARN", "ERROR", "CRITICAL"])
    poll_interval_seconds: float = 1.0
    retention_days: int = 7
    state_path: str | None = None
    commit_interval_seconds: float = 1.0
    extra_redact_patterns: list[tuple[str, str]] = Field(default_factory=list)
    ignore_patterns: list[str] = Field(default_factory=list)
    spike_window_minutes: int = 5
    spike_factor: float = 5.0
    spike_min_count: int = 20
    spike_cooldown_minutes: int = 30
    baseline_hours: int = 24
    notify_enabled: bool = True
    notify_min_severity: Literal["low", "medium", "critical"] = "medium"
    bundle_window_seconds: float = 5.0
    max_popups_per_hour: int = 20
    quiet_hours: str | None = None
    notify_timeout_critical: int = 30
    notify_timeout_medium: int = 8
    run_queue_size: int = 10000
    max_lines_per_second: int = 5000
    silence_enabled: bool = True
    silence_minutes: float = 10.0
    silence_min_lines: int = 30
    silence_active_window_minutes: int = 30
    project_root: str | None = None
    extra_kb_path: str | None = None
    evidence_enabled: bool = True
    evidence_timeout_seconds: float = 5.0

    @field_validator("ignore_patterns")
    @classmethod
    def _validate_ignore_patterns(cls, patterns: list[str]) -> list[str]:
        """Validate all ignore regexes for length, syntax, and backtracking safety."""
        for pat in patterns:
            try:
                validate_safe_regex(pat)
            except ValueError as exc:
                raise ValueError(f"Invalid ignore pattern {pat!r}: {exc}") from exc
        return patterns

    @model_validator(mode="after")
    def _resolve_paths(self) -> "Settings":
        """Expand environment variables in paths and default state_path next to db_path."""
        self.db_path = str(Path(os.path.expandvars(self.db_path)))
        if self.state_path is None:
            self.state_path = str(Path(self.db_path).with_name("drain3_state.bin"))
        else:
            self.state_path = str(Path(os.path.expandvars(self.state_path)))
        if self.project_root is not None:
            self.project_root = str(Path(os.path.expandvars(self.project_root)))
        if self.extra_kb_path is not None:
            self.extra_kb_path = str(Path(os.path.expandvars(self.extra_kb_path)))
        return self


def _load_from_file(config_file: Path) -> Settings:
    """Read, parse, and validate settings from ``config_file``."""
    if not config_file.is_file():
        raise ConfigError(f"Config file not found: {config_file}")

    try:
        raw_text = config_file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        raise ConfigError(f"Cannot read config file {config_file}: {reason}") from exc

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        reason = str(exc).splitlines()[0] if str(exc) else "parse error"
        raise ConfigError(f"Invalid YAML in {config_file}: {reason}") from exc

    if parsed is None:
        raw_data: dict[str, object] = {}
    elif isinstance(parsed, dict):
        raw_data = parsed
    else:
        raise ConfigError(f"Invalid config {config_file}: top level must be a mapping")

    try:
        return Settings.model_validate(raw_data)
    except ValidationError as exc:
        parts: list[str] = []
        for err in exc.errors()[:3]:
            loc = ".".join(str(p) for p in err.get("loc", ())) or "<root>"
            parts.append(f"{loc}: {err.get('msg', 'invalid value')}")
        raise ConfigError(f"Invalid config {config_file}: {'; '.join(parts)}") from exc


def load_config(path: str | Path | None = None) -> Settings:
    """Load settings from YAML at ``path`` or ``./config.yaml`` if present, else defaults."""
    if path is not None:
        return _load_from_file(Path(os.path.expandvars(str(path))))

    default_file = Path("config.yaml")
    if default_file.is_file():
        return _load_from_file(default_file)

    return Settings()
