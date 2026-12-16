"""File tailer with rotation and saved position tracking."""

from collections.abc import Iterator
import os
from pathlib import Path
from threading import Event

from logwatch.models import LogEvent
from logwatch.sources.base import Source

FileState = tuple[str | None, int]


def _stat_file_id(st: os.stat_result) -> str:
    """Build a stable file identifier string from os.stat_result."""
    return f"{st.st_dev}:{st.st_ino}"


class FileTailer(Source):
    """Tail a text log file with rotation, truncation, and state recovery."""

    def __init__(
        self,
        path: str | Path,
        from_start: bool = False,
        poll_interval: float = 1.0,
        initial_state: FileState | None = None,
    ) -> None:
        """Initialize a file tailer for ``path``.

        Args:
            path: Target log file path.
            from_start: If True and no initial_state is given, start at offset 0.
            poll_interval: Seconds between polls in ``read()``.
            initial_state: Optional ``(file_id, offset)`` tuple to restore.
        """
        self.path = Path(path)
        self.from_start = from_start
        self.poll_interval = poll_interval
        self._stop_event = Event()
        self._file_id: str | None
        self._offset: int

        if initial_state is not None:
            self._file_id, self._offset = initial_state
            return

        try:
            with open(self.path, "rb") as f:
                st = os.fstat(f.fileno())
            self._file_id = _stat_file_id(st)
            self._offset = 0 if from_start else st.st_size
        except FileNotFoundError:
            self._file_id = None
            self._offset = 0

    def state(self) -> FileState:
        """Return the current ``(file_id, offset)`` tuple for persistence."""
        return (self._file_id, self._offset)

    def read_available(self) -> list[LogEvent]:
        """Read all complete newly appended lines without blocking."""
        try:
            with open(self.path, "rb") as f:
                st = os.fstat(f.fileno())
                current_id = _stat_file_id(st)

                if self._file_id is None:
                    self._file_id = current_id
                    self._offset = 0
                elif current_id != self._file_id:
                    self._file_id = current_id
                    self._offset = 0
                elif st.st_size < self._offset:
                    self._offset = 0

                if st.st_size == self._offset:
                    return []

                f.seek(self._offset)
                data = f.read()
        except FileNotFoundError:
            return []

        last_newline = data.rfind(b"\n")
        if last_newline == -1:
            return []

        complete_bytes = data[: last_newline + 1]
        self._offset += len(complete_bytes)

        source_str = str(self.path)
        raw_lines = complete_bytes[:-1].split(b"\n")
        return [
            LogEvent(
                timestamp=None,
                level=None,
                message=raw_line.decode("utf-8", errors="replace").rstrip("\r\n"),
                source=source_str,
            )
            for raw_line in raw_lines
        ]

    def read(self) -> Iterator[LogEvent]:
        """Block and yield LogEvent items every ``poll_interval`` until stopped."""
        while not self._stop_event.is_set():
            for event in self.read_available():
                if self._stop_event.is_set():
                    return
                yield event
            if self._stop_event.wait(self.poll_interval):
                break

    def stop(self) -> None:
        """Signal the blocking ``read()`` generator to stop."""
        self._stop_event.set()

    def close(self) -> None:
        """Stop tailing and release resources."""
        self.stop()
