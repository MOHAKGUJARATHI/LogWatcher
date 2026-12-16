"""Unit tests for pipeline.multiline.MultilineJoiner."""

from datetime import datetime
from pathlib import Path

from logwatch.models import LogEvent
from logwatch.pipeline.multiline import MultilineJoiner
from logwatch.pipeline.parser import parse_event

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class FakeClock:
    """Deterministic monotonic clock for testing idle timeouts without sleeping."""

    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _feed_fixture(path: Path, joiner: MultilineJoiner) -> list[LogEvent]:
    """Read, parse, and feed all lines from a fixture file through ``joiner``."""
    out: list[LogEvent] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        ev = parse_event(LogEvent(timestamp=None, level=None, message=line, source=str(path)))
        out.extend(joiner.feed(ev))
    out.extend(joiner.flush())
    return out


def test_standalone_python_traceback_waits_for_flush_idle_or_next_line() -> None:
    """Verify SomeError: message joins the block without closing it prematurely."""
    clock = FakeClock()
    joiner = MultilineJoiner(idle_timeout=2.0, clock=clock)

    tb_lines = [
        "2026-12-16 10:01:02 ERROR Unhandled exception",
        "Traceback (most recent call last):",
        '  File "app.py", line 10, in main',
        "    run()",
        "ValueError: bad input",
    ]
    emitted: list[LogEvent] = []
    for line in tb_lines:
        emitted.extend(joiner.feed(parse_event(LogEvent(None, None, line, "app.log"))))

    # SomeError: message does NOT close the block by itself
    assert emitted == []

    # Not idle yet
    clock.advance(1.5)
    assert joiner.flush_if_idle() == []

    # Idle timeout reached -> emits the joined traceback with first line's metadata
    clock.advance(0.5)
    flushed = joiner.flush_if_idle()
    assert len(flushed) == 1
    assert flushed[0].level == "ERROR"
    assert flushed[0].timestamp == datetime(2026, 12, 16, 10, 1, 2)
    assert flushed[0].message.splitlines() == [
        "Unhandled exception",
        "Traceback (most recent call last):",
        '  File "app.py", line 10, in main',
        "    run()",
        "ValueError: bad input",
    ]

    # Also verify flush() emits a standalone traceback starting directly at Traceback(...)
    joiner2 = MultilineJoiner(clock=clock)
    for line in tb_lines[1:]:
        assert joiner2.feed(LogEvent(None, None, line, "app.log")) == []
    flushed2 = joiner2.flush()
    assert len(flushed2) == 1
    assert flushed2[0].message.endswith("ValueError: bad input")


def test_normal_line_after_traceback_closes_it_and_starts_new_event() -> None:
    """Verify feeding a normal line after a Python traceback closes it and starts the next event."""
    events = _feed_fixture(FIXTURES_DIR / "python_traceback.log", MultilineJoiner())

    assert len(events) == 2
    assert events[0].level == "ERROR"
    assert events[0].timestamp == datetime(2026, 12, 16, 10, 1, 2, 123000)
    assert "Traceback (most recent call last):" in events[0].message
    assert "ValueError: invalid literal for int() with base 10: 'abc'" in events[0].message

    assert events[1].level == "INFO"
    assert events[1].timestamp == datetime(2026, 12, 16, 10, 1, 3, 5000)
    assert events[1].message == "Worker ready for next job"


def test_java_stacktrace_with_caused_by_and_more() -> None:
    """Verify Java stack trace with Caused by: and '... N more' joins into one event."""
    events = _feed_fixture(FIXTURES_DIR / "java_stacktrace.log", MultilineJoiner())

    assert len(events) == 2
    assert events[0].level == "ERROR"
    assert "com.example.ApiException: Failed to handle request" in events[0].message
    assert "\t... 12 more" in events[0].message
    assert "Caused by: java.net.ConnectException: Connection refused" in events[0].message
    assert "... 5 more" in events[0].message

    assert events[1].level == "WARN"
    assert events[1].message == "Retrying connection"


def test_chained_python_exception_is_single_event_with_blank_lines() -> None:
    """Verify chained Python exception (with blank lines) produces ONE event containing all tracebacks."""
    events = _feed_fixture(FIXTURES_DIR / "chained_python_exception.log", MultilineJoiner())

    assert len(events) == 2
    chained = events[0]
    assert chained.level == "ERROR"
    assert chained.timestamp == datetime(2026, 12, 16, 10, 10, 0)
    assert "ConnectionError: socket closed" in chained.message
    assert "During handling of the above exception, another exception occurred:" in chained.message
    assert "ValueError: unable to load user profile" in chained.message
    assert "The above exception was the direct cause of the following exception:" in chained.message
    assert "RuntimeError: startup failed" in chained.message
    assert "\n\nDuring handling of the above exception" in chained.message

    assert events[1].level == "INFO"
    assert events[1].message == "Shutdown complete"


def test_blank_lines_ignored_when_no_pending_event() -> None:
    """Verify blank lines with no pending event are ignored and not emitted."""
    joiner = MultilineJoiner()
    assert joiner.feed(LogEvent(None, None, "", "app.log")) == []
    assert joiner.flush() == []

    assert joiner.feed(LogEvent(None, "INFO", "hello", "app.log")) == []
    # Blank line after a normal (non-traceback) event closes it and is not itself buffered
    completed = joiner.feed(LogEvent(None, None, "", "app.log"))
    assert [e.message for e in completed] == ["hello"]
    assert joiner.flush() == []


def test_during_handling_and_direct_cause_continue_any_pending_event() -> None:
    """Verify chained-exception connector lines continue whenever any event is pending."""
    joiner = MultilineJoiner()
    assert joiner.feed(LogEvent(None, "ERROR", "outer error", "app.log")) == []
    assert joiner.feed(LogEvent(None, None, "During handling of the above exception, another exception occurred:", "app.log")) == []
    assert joiner.feed(LogEvent(None, None, "The above exception was the direct cause of the following exception:", "app.log")) == []
    events = joiner.flush()
    assert len(events) == 1
    assert len(events[0].message.splitlines()) == 3


def test_max_lines_truncates_and_adds_marker() -> None:
    """Verify exceeding max_lines stops appending and adds '... truncated' once."""
    joiner = MultilineJoiner(max_lines=3)
    assert joiner.feed(LogEvent(None, "ERROR", "header", "app.log")) == []
    assert joiner.feed(LogEvent(None, None, "  frame 1", "app.log")) == []
    assert joiner.feed(LogEvent(None, None, "  frame 2", "app.log")) == []
    assert joiner.feed(LogEvent(None, None, "  frame 3 (exceeds)", "app.log")) == []
    assert joiner.feed(LogEvent(None, None, "  frame 4 (still ignored)", "app.log")) == []

    events = joiner.feed(LogEvent(None, "INFO", "next event", "app.log"))
    assert len(events) == 1
    assert events[0].message.splitlines() == [
        "header",
        "  frame 1",
        "  frame 2",
        "... truncated",
    ]
    assert [e.message for e in joiner.flush()] == ["next event"]
