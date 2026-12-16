"""Unit tests for LogEvent, Source, and FileTailer."""

from pathlib import Path
import threading
import time

from logwatch.models import LogEvent
from logwatch.sources.base import Source
from logwatch.sources.file_tailer import FileTailer


def test_file_tailer_is_source_and_sets_event_fields(tmp_path: Path) -> None:
    """Verify LogEvent fields and Source subclassing."""
    log_file = tmp_path / "app.log"
    log_file.write_text("hello world  \r\n", encoding="utf-8")

    tailer = FileTailer(log_file, from_start=True)
    assert isinstance(tailer, Source)

    events = tailer.read_available()
    assert events == [
        LogEvent(
            timestamp=None,
            level=None,
            message="hello world  ",
            source=str(log_file),
        )
    ]


def test_start_at_end_vs_from_start(tmp_path: Path) -> None:
    """Verify from_start=False skips existing lines while from_start=True reads them."""
    log_file = tmp_path / "app.log"
    log_file.write_text("old-1\nold-2\n", encoding="utf-8")

    tailer_end = FileTailer(log_file, from_start=False)
    assert tailer_end.read_available() == []

    tailer_start = FileTailer(log_file, from_start=True)
    events = tailer_start.read_available()
    assert [e.message for e in events] == ["old-1", "old-2"]


def test_appended_lines(tmp_path: Path) -> None:
    """Verify newly appended complete lines are emitted incrementally."""
    log_file = tmp_path / "app.log"
    log_file.write_text("initial\n", encoding="utf-8")

    tailer = FileTailer(log_file, from_start=False)
    assert tailer.read_available() == []

    with open(log_file, "a", encoding="utf-8") as f:
        f.write("line-1\nline-2\n")

    assert [e.message for e in tailer.read_available()] == ["line-1", "line-2"]
    assert tailer.read_available() == []

    with open(log_file, "a", encoding="utf-8") as f:
        f.write("line-3\n")

    assert [e.message for e in tailer.read_available()] == ["line-3"]


def test_partial_line_held_back_then_emitted(tmp_path: Path) -> None:
    """Verify partial line without trailing newline is held back without advancing offset."""
    log_file = tmp_path / "app.log"
    log_file.write_text("first\npart", encoding="utf-8")

    tailer = FileTailer(log_file, from_start=True)
    events = tailer.read_available()
    assert [e.message for e in events] == ["first"]

    state_before = tailer.state()
    assert tailer.read_available() == []
    assert tailer.state() == state_before

    with open(log_file, "a", encoding="utf-8") as f:
        f.write("-completed\n")

    events = tailer.read_available()
    assert [e.message for e in events] == ["part-completed"]


def test_truncation_restarts_from_zero(tmp_path: Path) -> None:
    """Verify file truncation (size < offset) restarts reading at offset 0."""
    log_file = tmp_path / "app.log"
    log_file.write_text("line-one-long\nline-two-long\n", encoding="utf-8")

    tailer = FileTailer(log_file, from_start=True)
    assert [e.message for e in tailer.read_available()] == [
        "line-one-long",
        "line-two-long",
    ]

    # Truncate to shorter content
    log_file.write_text("new\n", encoding="utf-8")
    events = tailer.read_available()
    assert [e.message for e in events] == ["new"]


def test_rotation_rename_and_new_file(tmp_path: Path) -> None:
    """Verify rotating via rename and creating a new file reads new file from offset 0."""
    log_file = tmp_path / "app.log"
    rotated_file = tmp_path / "app.log.1"
    log_file.write_text("before-rotate-1\nbefore-rotate-2\n", encoding="utf-8")

    tailer = FileTailer(log_file, from_start=True)
    assert [e.message for e in tailer.read_available()] == [
        "before-rotate-1",
        "before-rotate-2",
    ]
    old_file_id, _ = tailer.state()

    log_file.rename(rotated_file)
    log_file.write_text("after-rotate-1\n", encoding="utf-8")

    events = tailer.read_available()
    assert [e.message for e in events] == ["after-rotate-1"]
    new_file_id, _ = tailer.state()
    assert new_file_id != old_file_id


def test_missing_file_appears_later(tmp_path: Path) -> None:
    """Verify missing file does not crash and reads from 0 once created."""
    log_file = tmp_path / "missing.log"

    tailer = FileTailer(log_file, from_start=False)
    assert tailer.state() == (None, 0)
    assert tailer.read_available() == []

    log_file.write_text("appeared-1\nappeared-2\n", encoding="utf-8")
    events = tailer.read_available()
    assert [e.message for e in events] == ["appeared-1", "appeared-2"]
    file_id, offset = tailer.state()
    assert file_id is not None
    assert offset > 0


def test_restore_matching_initial_state_does_not_reemit(tmp_path: Path) -> None:
    """Verify restoring matching initial_state resumes without re-emitting old lines."""
    log_file = tmp_path / "app.log"
    log_file.write_text("old-1\nold-2\n", encoding="utf-8")

    first_tailer = FileTailer(log_file, from_start=True)
    assert [e.message for e in first_tailer.read_available()] == ["old-1", "old-2"]
    saved_state = first_tailer.state()

    with open(log_file, "a", encoding="utf-8") as f:
        f.write("new-3\n")

    restored_tailer = FileTailer(log_file, from_start=True, initial_state=saved_state)
    events = restored_tailer.read_available()
    assert [e.message for e in events] == ["new-3"]
    assert restored_tailer.read_available() == []


def test_restore_mismatched_initial_state_reads_new_file_from_zero(tmp_path: Path) -> None:
    """Verify initial_state with a different file_id (rotated offline) reads new file from 0."""
    log_file = tmp_path / "app.log"
    rotated_file = tmp_path / "app.log.1"
    log_file.write_text("old-1\nold-2\n", encoding="utf-8")

    first_tailer = FileTailer(log_file, from_start=True)
    assert [e.message for e in first_tailer.read_available()] == ["old-1", "old-2"]
    saved_state = first_tailer.state()

    # Simulate rotation while tailer was down; make new file larger than old offset too
    log_file.rename(rotated_file)
    log_file.write_text("rotated-new-1\nrotated-new-2\nrotated-new-3\n", encoding="utf-8")

    restored_tailer = FileTailer(log_file, from_start=False, initial_state=saved_state)
    events = restored_tailer.read_available()
    assert [e.message for e in events] == [
        "rotated-new-1",
        "rotated-new-2",
        "rotated-new-3",
    ]


def test_utf8_replace_and_blocking_read_stop(tmp_path: Path) -> None:
    """Verify invalid UTF-8 bytes are replaced and read() stops cleanly on stop()."""
    log_file = tmp_path / "app.log"
    log_file.write_bytes(b"bad-\xff-utf8\n")

    tailer = FileTailer(log_file, from_start=True, poll_interval=0.02)
    collected: list[str] = []

    def _consume() -> None:
        for event in tailer.read():
            collected.append(event.message)
            if len(collected) >= 2:
                tailer.stop()

    worker = threading.Thread(target=_consume, daemon=True)
    worker.start()

    time.sleep(0.05)
    with open(log_file, "ab") as f:
        f.write(b"second-line\n")

    worker.join(timeout=2.0)
    assert not worker.is_alive()
    assert collected == ["bad-\ufffd-utf8", "second-line"]
