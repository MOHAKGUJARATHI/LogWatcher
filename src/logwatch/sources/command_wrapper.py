"""Command output wrapper source with byte-exact passthrough and flood protection."""

from collections.abc import Iterator
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, BinaryIO

import psutil

from logwatch.models import LogEvent
from logwatch.sources.base import Source

_READ_CHUNK_SIZE = 65536
_MAX_ANALYSIS_LINE_BYTES = 65536
_IMPORTANT_BYTES_RE = re.compile(
    rb"(?i)(?:WARN(?:ING)?|ERROR|ERR|CRITICAL|FATAL|Traceback|Exception|Caused by)"
)


def _write_bytes_to_target(target: Any, data: bytes) -> None:
    """Write raw bytes to a binary buffer (or decoded text fallback)."""
    buf = getattr(target, "buffer", target)
    try:
        buf.write(data)
    except TypeError:
        buf.write(data.decode("utf-8", errors="replace"))


def _flush_target(target: Any) -> None:
    """Flush target output stream if it exposes ``flush``."""
    buf = getattr(target, "buffer", target)
    flush = getattr(buf, "flush", None)
    if flush is not None:
        flush()


def terminate_process_tree(
    pid: int, wait_seconds: float = 3.0, kill_wait_seconds: float = 1.0
) -> None:
    """Terminate ``pid`` and all recursive children, killing survivors after ``wait_seconds``."""
    try:
        parent = psutil.Process(pid)
    except psutil.NoSuchProcess:
        return

    try:
        children = parent.children(recursive=True)
    except psutil.Error:
        children = []

    targets = children + [parent]
    for proc in targets:
        try:
            proc.terminate()
        except psutil.Error:
            pass

    _, alive = psutil.wait_procs(targets, timeout=wait_seconds)
    for proc in alive:
        try:
            proc.kill()
        except psutil.Error:
            pass
    if alive:
        psutil.wait_procs(alive, timeout=kill_wait_seconds)


class CommandWrapper(Source):
    """Run a child command, passing raw bytes straight through and queuing lines for analysis.

    Reader threads never touch ``Store``, ``Miner``, ``Pipeline``, or ``Detector``.
    All analysis happens in the main thread draining ``get_item()`` / ``drain_nowait()``.
    """

    def __init__(
        self,
        args: list[str],
        queue_size: int = 10000,
        max_lines_per_second: int = 5000,
        stdout_buf: BinaryIO | Any = None,
        stderr_buf: BinaryIO | Any = None,
        reader_join_timeout: float = 2.0,
    ) -> None:
        """Resolve ``args[0]`` and spawn the child command with piped stdout/stderr."""
        if not args:
            raise ValueError("Command arguments must not be empty.")

        resolved = shutil.which(args[0])
        if resolved is None:
            raise FileNotFoundError(f"Command not found: {args[0]}")

        self.args = list(args)
        self.command_name = os.path.basename(args[0])
        self._reader_join_timeout = reader_join_timeout
        self._queue_size = max(1, queue_size)
        self._half_queue = self._queue_size // 2
        self._max_lps = float(max(1, max_lines_per_second))
        self._queue: queue.Queue[tuple[str, bytes, float]] = queue.Queue(
            maxsize=self._queue_size
        )

        self._stdout_target = stdout_buf if stdout_buf is not None else sys.stdout
        self._stderr_target = stderr_buf if stderr_buf is not None else sys.stderr
        self._write_lock = threading.Lock()
        self._stats_lock = threading.Lock()
        self._stop_event = threading.Event()

        self._tokens: float = self._max_lps
        self._last_refill: float = time.monotonic()

        self.analyzed: int = 0
        self.dropped_queue_full: int = 0
        self.dropped_rate_limit: int = 0
        self.dropped_low_priority: int = 0
        self.max_qsize: int = 0

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        self.proc = subprocess.Popen(
            [resolved, *args[1:]],
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=None,
            env=env,
        )

        self._readers: list[threading.Thread] = [
            threading.Thread(
                target=self._reader_loop,
                args=("stdout", self.proc.stdout, self._stdout_target),
                name="logwatch-run-stdout",
                daemon=True,
            ),
            threading.Thread(
                target=self._reader_loop,
                args=("stderr", self.proc.stderr, self._stderr_target),
                name="logwatch-run-stderr",
                daemon=True,
            ),
        ]
        for thread in self._readers:
            thread.start()

    def _offer_line(self, stream: str, line_bytes: bytes) -> None:
        """Apply cheap token-bucket and 50%-queue flood checks, then enqueue non-blocking."""
        now = time.monotonic()
        with self._stats_lock:
            elapsed = max(0.0, now - self._last_refill)
            self._tokens = min(self._max_lps, self._tokens + elapsed * self._max_lps)
            self._last_refill = now

            qsize = self._queue.qsize()
            if qsize > self.max_qsize:
                self.max_qsize = qsize

            overloaded = (qsize > self._half_queue) or (self._tokens < 1.0)
            if overloaded:
                is_important = line_bytes.startswith((b" ", b"\t")) or (
                    _IMPORTANT_BYTES_RE.search(line_bytes) is not None
                )
                if not is_important:
                    self.dropped_low_priority += 1
                    return

            if self._tokens < 1.0:
                self.dropped_rate_limit += 1
                return

            self._tokens -= 1.0
            try:
                self._queue.put_nowait((stream, line_bytes, now))
                self.analyzed += 1
                new_qsize = self._queue.qsize()
                if new_qsize > self.max_qsize:
                    self.max_qsize = new_qsize
            except queue.Full:
                self.dropped_queue_full += 1

    def _reader_loop(self, stream: str, pipe: Any, target: Any) -> None:
        """Read raw chunks for immediate passthrough and split capped lines for analysis."""
        fd = pipe.fileno()
        passthrough_alive = True
        tail = bytearray()
        tail_truncated = False

        try:
            while not self._stop_event.is_set():
                try:
                    chunk = os.read(fd, _READ_CHUNK_SIZE)
                except OSError:
                    break
                if not chunk:
                    break

                if passthrough_alive:
                    with self._write_lock:
                        try:
                            _write_bytes_to_target(target, chunk)
                            if len(chunk) < _READ_CHUNK_SIZE:
                                _flush_target(target)
                        except (BrokenPipeError, OSError):
                            passthrough_alive = False

                start = 0
                chunk_len = len(chunk)
                while start < chunk_len:
                    nl_idx = chunk.find(b"\n", start)
                    if nl_idx == -1:
                        part = chunk[start:]
                        if not tail_truncated:
                            remaining_cap = _MAX_ANALYSIS_LINE_BYTES - len(tail)
                            if len(part) > remaining_cap:
                                tail.extend(part[:remaining_cap])
                                tail_truncated = True
                            else:
                                tail.extend(part)
                        break

                    part = chunk[start:nl_idx]
                    if not tail_truncated:
                        remaining_cap = _MAX_ANALYSIS_LINE_BYTES - len(tail)
                        if len(part) > remaining_cap:
                            tail.extend(part[:remaining_cap])
                        else:
                            tail.extend(part)
                    self._offer_line(stream, bytes(tail))
                    tail.clear()
                    tail_truncated = False
                    start = nl_idx + 1

            if tail:
                self._offer_line(stream, bytes(tail))
        finally:
            if passthrough_alive:
                with self._write_lock:
                    try:
                        _flush_target(target)
                    except (BrokenPipeError, OSError):
                        pass

    def get_item(self, timeout: float) -> tuple[str, bytes, float] | None:
        """Pop one queued ``(stream, line_bytes, monotonic_ts)`` or return None on timeout."""
        try:
            return self._queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def drain_nowait(self) -> list[tuple[str, bytes, float]]:
        """Drain all currently queued items without blocking."""
        items: list[tuple[str, bytes, float]] = []
        while True:
            try:
                items.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return items

    def poll(self) -> int | None:
        """Return child exit code if terminated, else None."""
        return self.proc.poll()

    def wait_readers(self, timeout: float | None = None) -> None:
        """Wait up to ``timeout`` seconds total for reader threads to finish."""
        limit = self._reader_join_timeout if timeout is None else timeout
        deadline = time.monotonic() + max(0.0, limit)
        for thread in self._readers:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            thread.join(timeout=remaining)

    def terminate_tree(
        self, wait_seconds: float = 3.0, kill_wait_seconds: float = 1.0
    ) -> None:
        """Terminate the child process and all descendants, killing survivors."""
        terminate_process_tree(
            self.proc.pid,
            wait_seconds=wait_seconds,
            kill_wait_seconds=kill_wait_seconds,
        )

    def stats(self) -> dict[str, int]:
        """Return snapshot of analysis and drop counters."""
        with self._stats_lock:
            return {
                "analyzed": self.analyzed,
                "queue_full": self.dropped_queue_full,
                "rate_limit": self.dropped_rate_limit,
                "low_priority": self.dropped_low_priority,
                "max_qsize": self.max_qsize,
            }

    def read(self) -> Iterator[LogEvent]:
        """Yield decoded ``LogEvent`` items while the child runs and queue drains."""
        source_name = f"run:{self.command_name}"
        while not self._stop_event.is_set():
            item = self.get_item(timeout=0.1)
            if item is not None:
                _, raw_line, _ = item
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                yield LogEvent(timestamp=None, level=None, message=text, source=source_name)
                continue
            if self.proc.poll() is not None:
                break
        self.wait_readers(timeout=self._reader_join_timeout)
        for _, raw_line, _ in self.drain_nowait():
            text = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            yield LogEvent(timestamp=None, level=None, message=text, source=source_name)

    def close(self) -> None:
        """Signal readers to stop and join briefly."""
        self._stop_event.set()
        self.wait_readers(timeout=self._reader_join_timeout)
