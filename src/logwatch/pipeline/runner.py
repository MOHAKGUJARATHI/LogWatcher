"""End-to-end log processing pipeline runner."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import re
import sys
import time

from logwatch.config import Settings
from logwatch.explain.redact import redact
from logwatch.explain.rules import validate_safe_regex
from logwatch.models import LogEvent
from logwatch.pipeline.miner import TemplateMiner
from logwatch.pipeline.multiline import MultilineJoiner
from logwatch.pipeline.normalizer import build_signature
from logwatch.pipeline.parser import parse_event
from logwatch.store.db import Store
from logwatch.store.retention import purge_samples

_EXCEPTION_LINE_RE = re.compile(
    r"^(?:Caused by:\s+.+|"
    r"(?!(?:TRACE|DEBUG|INFO|WARN|WARNING|ERR|ERROR|CRITICAL|FATAL)\b)"
    r"[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Interrupt|Exit|Warning|Fault)(?::.*)?$)"
)
_PURGE_INTERVAL_SECONDS = 3600.0
_ERROR_LOG_COOLDOWN_SECONDS = 10.0
_MAX_IGNORE_MATCH_LEN = 2000


@dataclass(slots=True)
class Outcome:
    """Result produced for a single processed and stored log event."""

    cluster_id: int
    template: str
    is_new: bool
    level: str
    ts: datetime


class Pipeline:
    """Orchestrate parsing, joining, filtering, redacting, mining, and storing events."""

    def __init__(
        self,
        store: Store,
        miner: TemplateMiner,
        joiner: MultilineJoiner,
        settings: Settings,
        clock: Callable[[], float] = time.monotonic,
        state_provider: Callable[[], tuple[str, str | None, int]] | None = None,
    ) -> None:
        """Initialize the pipeline runner."""
        self._store = store
        self._miner = miner
        self._joiner = joiner
        self._settings = settings
        self._clock = clock
        self._state_provider = state_provider

        self._allowed_levels = {lvl.upper() for lvl in settings.level_filter}
        self._ignore_regexes = [
            validate_safe_regex(pat) for pat in settings.ignore_patterns
        ]
        now = self._clock()
        self._last_commit_time = now
        self._last_purge_time = now
        self._last_error_log_time: float | None = None
        self.errors: int = 0
        self.ignored: int = 0

    def _effective_level(self, event: LogEvent) -> str | None:
        """Return effective level if the event passes the filter, else None."""
        if event.level is not None:
            upper = event.level.upper()
            return upper if upper in self._allowed_levels else None

        msg = event.message
        if "Traceback (most recent call last)" in msg:
            return "ERROR"
        for line in msg.splitlines():
            if _EXCEPTION_LINE_RE.match(line):
                return "ERROR"
        return None

    def record_error(self, exc: Exception) -> None:
        """Increment error count and rate-limit stderr diagnostics to once per 10 seconds."""
        self.errors += 1
        now = self._clock()
        if (
            self._last_error_log_time is None
            or (now - self._last_error_log_time) >= _ERROR_LOG_COOLDOWN_SECONDS
        ):
            print(f"logwatch pipeline error: {exc}", file=sys.stderr)
            self._last_error_log_time = now

    def _record_error(self, exc: Exception) -> None:
        """Backward-compatible wrapper around ``record_error``."""
        self.record_error(exc)

    def _handle_completed(self, events: list[LogEvent]) -> list[Outcome]:
        """Filter, redact, normalize, mine, and store completed events."""
        outcomes: list[Outcome] = []
        for ev in events:
            try:
                effective_level = self._effective_level(ev)
                if effective_level is None:
                    continue

                redacted_msg = redact(
                    ev.message,
                    extra_patterns=self._settings.extra_redact_patterns or None,
                )
                if self._ignore_regexes:
                    ignore_haystack = redacted_msg[:_MAX_IGNORE_MATCH_LEN]
                    if any(rx.search(ignore_haystack) for rx in self._ignore_regexes):
                        self.ignored += 1
                        continue
                signature = build_signature(redacted_msg)
                mined = self._miner.mine(signature)
                event_ts = (
                    (
                        ev.timestamp.astimezone()
                        if ev.timestamp.tzinfo is None
                        else ev.timestamp
                    ).astimezone(timezone.utc)
                    if ev.timestamp is not None
                    else self._store.now_utc()
                )
                self._store.record_event(
                    cluster_id=mined.cluster_id,
                    template=mined.template,
                    level=effective_level,
                    ts=event_ts,
                    sample_line=redacted_msg,
                )
                outcomes.append(
                    Outcome(
                        cluster_id=mined.cluster_id,
                        template=mined.template,
                        is_new=mined.is_new,
                        level=effective_level,
                        ts=event_ts,
                    )
                )
            except Exception as exc:
                self._record_error(exc)
        return outcomes

    def _commit_with_state(self) -> None:
        """Persist source position (if configured) and commit the SQLite transaction."""
        # Note: lines still buffered in the joiner at crash time are lost (acceptable).
        if self._state_provider is not None:
            source_path, file_id, offset = self._state_provider()
            self._store.save_source_state(source_path, file_id, offset)
        self._store.commit()
        self._last_commit_time = self._clock()

    def process(self, event: LogEvent) -> list[Outcome]:
        """Parse and feed one raw LogEvent through the pipeline."""
        parsed = parse_event(event)
        completed = self._joiner.feed(parsed)
        return self._handle_completed(completed)

    def tick(self) -> list[Outcome]:
        """Flush idle multi-line blocks, commit on interval, and run hourly retention."""
        outcomes = self._handle_completed(self._joiner.flush_if_idle())
        now = self._clock()
        if (now - self._last_commit_time) >= self._settings.commit_interval_seconds:
            self._commit_with_state()
        if (now - self._last_purge_time) >= _PURGE_INTERVAL_SECONDS:
            purge_samples(self._store, older_than_days=self._settings.retention_days)
            self._last_purge_time = now
        return outcomes

    def close(self) -> list[Outcome]:
        """Flush remaining buffered events and commit final state."""
        outcomes = self._handle_completed(self._joiner.flush())
        self._commit_with_state()
        return outcomes
