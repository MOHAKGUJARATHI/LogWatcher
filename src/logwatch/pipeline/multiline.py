"""Multi-line log event joiner."""

from collections.abc import Callable
import re
import time

from logwatch.models import LogEvent

_CONTINUATION_PREFIXES = (
    "Traceback (most recent call last)",
    "Caused by:",
    "During handling of the above exception",
    "The above exception was the direct cause",
)
_PENDING_ONLY_PREFIXES = (
    "During handling of the above exception",
    "The above exception was the direct cause",
)
_DOTS_MORE_RE = re.compile(r"^\.\.\.\s+\d+\s+more\b")
_PYTHON_EXC_RE = re.compile(
    r"^(?!(?:TRACE|DEBUG|INFO|WARN|WARNING|ERR|ERROR|CRITICAL|FATAL)\b)"
    r"[A-Za-z_][A-Za-z0-9_.]*(?::.*|(?:Error|Exception|Interrupt|Exit|Warning))$"
)


class MultilineJoiner:
    """Join multi-line stack traces and indented continuations into one LogEvent.

    Callers must invoke ``flush_if_idle()`` periodically to emit pending blocks
    after ``idle_timeout`` seconds, and ``flush()`` on shutdown so the final
    pending event is not lost.
    """

    def __init__(
        self,
        max_lines: int = 200,
        idle_timeout: float = 2.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Initialize the multi-line joiner.

        Args:
            max_lines: Maximum lines allowed in a single joined event before truncating.
            idle_timeout: Seconds of inactivity before ``flush_if_idle()`` emits pending.
            clock: Monotonic clock callable returning seconds as float.
        """
        self.max_lines = max_lines
        self.idle_timeout = idle_timeout
        self._clock = clock

        self._pending: LogEvent | None = None
        self._lines: list[str] = []
        self._last_line_time: float = 0.0
        self._in_traceback: bool = False
        self._last_was_indented: bool = False
        self._truncated: bool = False

    def _is_continuation(self, message: str) -> bool:
        """Return True if ``message`` continues the currently pending event."""
        if self._pending is None:
            return False

        if message == "":
            return self._in_traceback

        if message.startswith((" ", "\t")):
            return True

        if message.startswith(_CONTINUATION_PREFIXES) or _DOTS_MORE_RE.match(message):
            return True

        if self._in_traceback and self._last_was_indented and _PYTHON_EXC_RE.match(message):
            return True

        return False

    def _start_pending(self, event: LogEvent) -> None:
        """Start a new pending block from ``event``."""
        msg = event.message
        self._pending = event
        self._lines = [msg]
        self._last_line_time = self._clock()
        self._in_traceback = msg.startswith("Traceback (most recent call last)")
        self._last_was_indented = msg.startswith((" ", "\t"))
        self._truncated = False

    def _append_continuation(self, message: str) -> None:
        """Append a continuation line to the current pending block."""
        self._last_line_time = self._clock()

        if message.startswith(("Traceback (most recent call last)", *_PENDING_ONLY_PREFIXES, "Caused by:")) or _DOTS_MORE_RE.match(message):
            self._in_traceback = True

        self._last_was_indented = message.startswith((" ", "\t"))

        if self._truncated:
            return

        if len(self._lines) >= self.max_lines:
            self._lines.append("... truncated")
            self._truncated = True
            return

        self._lines.append(message)

    def _emit_pending(self) -> list[LogEvent]:
        """Finalize and clear the pending block, returning it in a list."""
        if self._pending is None:
            return []
        joined = LogEvent(
            timestamp=self._pending.timestamp,
            level=self._pending.level,
            message="\n".join(self._lines),
            source=self._pending.source,
        )
        self._pending = None
        self._lines = []
        self._in_traceback = False
        self._last_was_indented = False
        self._truncated = False
        return [joined]

    def feed(self, event: LogEvent) -> list[LogEvent]:
        """Feed one LogEvent and return any completed events."""
        msg = event.message

        if self._pending is None:
            if msg == "":
                return []
            self._start_pending(event)
            return []

        if self._is_continuation(msg):
            self._append_continuation(msg)
            return []

        completed = self._emit_pending()
        if msg != "":
            self._start_pending(event)
        return completed

    def flush(self) -> list[LogEvent]:
        """Emit any pending event immediately."""
        return self._emit_pending()

    def flush_if_idle(self) -> list[LogEvent]:
        """Emit the pending event if ``idle_timeout`` has elapsed since the last line."""
        if self._pending is None:
            return []
        if (self._clock() - self._last_line_time) >= self.idle_timeout:
            return self._emit_pending()
        return []
