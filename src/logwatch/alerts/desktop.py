"""Desktop notification sender."""

from collections.abc import Callable
import queue
import re
import sys
import threading
import time
from typing import Protocol

MAX_TITLE_LEN = 64
MAX_MESSAGE_LEN = 256
_ERROR_COOLDOWN_SECONDS = 60.0
_CONTROL_WHITESPACE_RE = re.compile(r"[\r\n\t]+")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_MULTISPACE_RE = re.compile(r"\s+")


def sanitize_text(text: str) -> str:
    """Remove control characters/newlines and collapse repeated whitespace."""
    cleaned = _CONTROL_WHITESPACE_RE.sub(" ", text)
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    return _MULTISPACE_RE.sub(" ", cleaned).strip()


def truncate_text(text: str, limit: int) -> str:
    """Sanitize ``text`` and truncate to ``limit`` characters using ``...``."""
    cleaned = sanitize_text(text)
    if len(cleaned) > limit:
        return cleaned[: max(0, limit - 3)] + "..."
    return cleaned


class Notifier(Protocol):
    """Protocol implemented by notification backends."""

    def notify(self, title: str, message: str, severity: str) -> None:
        """Deliver a notification with ``title``, ``message``, and ``severity``."""


class ConsoleNotifier:
    """Notifier that prints sanitized notifications to stdout."""

    def notify(self, title: str, message: str, severity: str) -> None:
        """Print a single formatted notification line to stdout."""
        clean_title = truncate_text(title, MAX_TITLE_LEN)
        clean_message = truncate_text(message, MAX_MESSAGE_LEN)
        print(f"[{severity}] {clean_title}: {clean_message}")

    def close(self, timeout: float = 2.0) -> None:
        """No-op close for compatibility with DesktopNotifier."""


class DesktopNotifier:
    """Non-blocking desktop toast notifier backed by a single daemon worker thread.

    Notifications are passed as plain ``(title, message, severity)`` strings
    over a bounded ``queue.Queue``. If the queue is full, new notifications are
    dropped and counted in ``dropped`` so the watch loop never blocks.
    """

    def __init__(
        self,
        timeout_critical: int = 30,
        timeout_medium: int = 8,
        clock: Callable[[], float] = time.monotonic,
        max_queue_size: int = 50,
        notify_fn: Callable[..., None] | None = None,
    ) -> None:
        """Initialize the notifier and start its background worker thread."""
        self._timeout_critical = timeout_critical
        self._timeout_medium = timeout_medium
        self._clock = clock
        self._notify_fn = notify_fn
        self._queue: queue.Queue[tuple[str, str, str] | None] = queue.Queue(
            maxsize=max_queue_size
        )
        self._closed = False
        self._last_error_time: float | None = None
        self._error_lock = threading.Lock()
        self.dropped: int = 0

        self._worker = threading.Thread(
            target=self._run_worker,
            name="logwatch-notifier",
            daemon=True,
        )
        self._worker.start()

    def _log_error(self, exc: Exception) -> None:
        """Write one stderr line at most once per minute when delivery fails."""
        with self._error_lock:
            now = self._clock()
            if (
                self._last_error_time is None
                or (now - self._last_error_time) >= _ERROR_COOLDOWN_SECONDS
            ):
                print(f"logwatch notify error: {exc}", file=sys.stderr)
                self._last_error_time = now

    def _send(self, title: str, message: str, severity: str) -> None:
        """Send one toast via plyer (or injected ``notify_fn``), swallowing errors."""
        timeout = (
            self._timeout_critical if severity == "critical" else self._timeout_medium
        )
        try:
            if self._notify_fn is not None:
                self._notify_fn(
                    title=title,
                    message=message,
                    app_name="Logwatch",
                    timeout=timeout,
                )
            else:
                from plyer import notification  # type: ignore[import-untyped]

                notification.notify(
                    title=title,
                    message=message,
                    app_name="Logwatch",
                    timeout=timeout,
                )
        except Exception as exc:
            self._log_error(exc)

    def _run_worker(self) -> None:
        """Consume plain string tuples from the queue until the None sentinel."""
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                title, message, severity = item
                self._send(title, message, severity)
            finally:
                self._queue.task_done()

    def notify(self, title: str, message: str, severity: str) -> None:
        """Enqueue a sanitized, truncated notification without blocking."""
        if self._closed:
            self.dropped += 1
            return
        clean_title = truncate_text(title, MAX_TITLE_LEN)
        clean_message = truncate_text(message, MAX_MESSAGE_LEN)
        try:
            self._queue.put_nowait((clean_title, clean_message, severity))
        except queue.Full:
            self.dropped += 1

    def close(self, timeout: float = 2.0) -> None:
        """Signal shutdown, drain pending notifications, and join the worker thread."""
        self._closed = True
        deadline = time.monotonic() + max(0.0, timeout)
        while self._worker.is_alive():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                self._queue.put(None, timeout=min(0.1, remaining))
                break
            except queue.Full:
                continue
        remaining = deadline - time.monotonic()
        if remaining > 0:
            self._worker.join(timeout=remaining)
