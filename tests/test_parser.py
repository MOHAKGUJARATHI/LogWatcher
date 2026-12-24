"""Unit tests for pipeline.parser."""

from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from logwatch.models import LogEvent
from logwatch.pipeline.parser import parse_event

FIXTURES_DIR = Path(__file__).parent / "fixtures"
_FIXED_NOW = datetime(2026, 12, 20, 12, 0, 0)
_FIXED_TODAY = date(2026, 12, 20)


@pytest.fixture(autouse=True)
def _freeze_parser_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Freeze parser clock so syslog/bare-time tests never depend on current date."""

    class _FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):  # type: ignore[override]
            return _FIXED_NOW if tz is None else _FIXED_NOW.astimezone(tz)

    class _FrozenDate(date):
        @classmethod
        def today(cls):  # type: ignore[override]
            return _FIXED_TODAY

    monkeypatch.setattr("logwatch.pipeline.parser.datetime", _FrozenDateTime)
    monkeypatch.setattr("logwatch.pipeline.parser.date", _FrozenDate)


def _ev(line: str) -> LogEvent:
    """Create a raw LogEvent for parser tests."""
    return LogEvent(timestamp=None, level=None, message=line, source="test.log")


def test_parse_plain_lines_fixture() -> None:
    """Verify ISO, syslog, bare time, level normalization, and fallback on plain lines fixture."""
    lines = (FIXTURES_DIR / "plain_lines.log").read_text(encoding="utf-8").splitlines()
    parsed = [parse_event(_ev(line)) for line in lines]

    # 1. ISO 8601 with offset + bracketed INFO
    assert parsed[0].timestamp == datetime.fromisoformat("2026-12-16T10:20:00.123000+05:30")
    assert parsed[0].level == "INFO"
    assert parsed[0].message == "Server listening on port 8080"

    # 2. ISO 8601 with space and comma millis + WARN -
    assert parsed[1].timestamp == datetime(2026, 12, 16, 10, 20, 1, 500000)
    assert parsed[1].level == "WARN"
    assert parsed[1].message == "Slow query detected (1200ms)"

    # 3. Syslog "Dec 16 10:20:02" (frozen year) + [critical] -> CRITICAL
    assert parsed[2].timestamp == datetime(2026, 12, 16, 10, 20, 2)
    assert parsed[2].level == "CRITICAL"
    assert parsed[2].message == "Service heartbeat missed"

    # 4. Bare HH:MM:SS (frozen today) + DEBUG:
    assert parsed[3].timestamp == datetime(2026, 12, 20, 10, 20, 3)
    assert parsed[3].level == "DEBUG"
    assert parsed[3].message == "Cache hit for key session"

    # 5. Level before timestamp
    assert parsed[4].timestamp == datetime(2026, 12, 16, 10, 20, 4)
    assert parsed[4].level == "ERROR"
    assert parsed[4].message == "Connection reset by peer"

    # 6. Plain line without timestamp/level keeps full message and does not match "info" inside prose
    assert parsed[5].timestamp is None
    assert parsed[5].level is None
    assert parsed[5].message == "Plain line with info word inside and no timestamp or level"

    # 7. "Traceback" must NOT match TRACE level
    assert parsed[6].timestamp is None
    assert parsed[6].level is None
    assert parsed[6].message == "Traceback (most recent call last):"


def test_parse_json_logs_fixture() -> None:
    """Verify JSON log field aliases, missing key fallback, and invalid JSON fallback."""
    lines = (FIXTURES_DIR / "json_logs.log").read_text(encoding="utf-8").splitlines()
    parsed = [parse_event(_ev(line)) for line in lines]

    assert parsed[0].timestamp == datetime(2026, 12, 16, 10, 15, 0, tzinfo=timezone.utc)
    assert parsed[0].level == "WARN"
    assert parsed[0].message == "Disk usage at 85%"

    assert parsed[1].timestamp == datetime(2026, 12, 16, 10, 15, 1, 250000)
    assert parsed[1].level == "ERROR"
    assert parsed[1].message == "Failed to write cache"

    assert parsed[2].timestamp == datetime(2026, 12, 16, 10, 15, 2)
    assert parsed[2].level == "CRITICAL"
    assert parsed[2].message == "Out of memory"

    assert parsed[3].timestamp == datetime(2026, 12, 20, 10, 15, 3)
    assert parsed[3].level == "TRACE"
    assert parsed[3].message == "Entering loop"

    # Missing message/level/timestamp keys fall back to raw line and None
    assert parsed[4].timestamp is None
    assert parsed[4].level is None
    assert parsed[4].message == '{"extra": "no message or level keys"}'

    # Invalid JSON falls back to plain text parsing
    assert parsed[5].timestamp is None
    assert parsed[5].level is None
    assert parsed[5].message == "{not valid json at all"


def test_parse_level_aliases_and_preserves_indentation() -> None:
    """Verify WARNING/ERR/FATAL aliases and leading indentation preservation when unmatched."""
    assert parse_event(_ev("[warning] low disk")).level == "WARN"
    assert parse_event(_ev("err: timeout")).level == "ERROR"
    assert parse_event(_ev("FATAL panic")).level == "CRITICAL"

    indented = parse_event(_ev('  File "app.py", line 10, in main'))
    assert indented.timestamp is None
    assert indented.level is None
    assert indented.message == '  File "app.py", line 10, in main'


def test_parse_preserves_source_and_returns_new_event() -> None:
    """Verify parse_event returns a new LogEvent and preserves event.source."""
    raw = LogEvent(timestamp=None, level=None, message="2026-12-16T10:01:02Z INFO ok", source="/var/log/app.log")
    parsed = parse_event(raw)
    assert parsed is not raw
    assert parsed.source == "/var/log/app.log"
    assert raw.timestamp is None
    assert raw.level is None


def test_requested_parser_edge_cases() -> None:
    """Verify specific timestamp, level, JSON, ordering, and word-boundary cases."""
    # 1. "Traceback (most recent call last):" -> level None (must NOT match TRACE)
    ev1 = parse_event(_ev("Traceback (most recent call last):"))
    assert ev1.level is None

    # 2. Syslog "Dec 16 10:01:02 host ERROR boom" -> timestamp with frozen year, level ERROR
    ev2 = parse_event(_ev("Dec 16 10:01:02 host ERROR boom"))
    assert ev2.timestamp == datetime(2026, 12, 16, 10, 1, 2)
    assert ev2.level == "ERROR"

    # 3. Bare "10:01:02 WARNING disk low" -> frozen today's date, level WARN
    ev3 = parse_event(_ev("10:01:02 WARNING disk low"))
    assert ev3.timestamp == datetime(2026, 12, 20, 10, 1, 2)
    assert ev3.level == "WARN"
    assert ev3.message == "disk low"

    # 4. "2026-12-16T10:01:02Z [ERROR] x" -> tz-aware UTC timestamp, level ERROR, message "x"
    ev4 = parse_event(_ev("2026-12-16T10:01:02Z [ERROR] x"))
    assert ev4.timestamp == datetime(2026, 12, 16, 10, 1, 2, tzinfo=timezone.utc)
    assert ev4.level == "ERROR"
    assert ev4.message == "x"

    # 5. "2026-12-16 10:01:02,123 +0530 ..." offset variant parses
    ev5 = parse_event(_ev("2026-12-16 10:01:02,123 +0530 INFO started"))
    assert ev5.timestamp == datetime.fromisoformat("2026-12-16 10:01:02.123000+05:30")
    assert ev5.level == "INFO"
    assert ev5.message == "started"

    # 6. "{bad json" -> plain-text path, message unchanged
    ev6 = parse_event(_ev("{bad json"))
    assert ev6.timestamp is None
    assert ev6.level is None
    assert ev6.message == "{bad json"

    # 7. JSON line with missing keys -> falls back to raw message
    raw_json = '{"foo": "bar"}'
    ev7 = parse_event(_ev(raw_json))
    assert ev7.timestamp is None
    assert ev7.level is None
    assert ev7.message == raw_json

    # 8. "LEVEL TIMESTAMP msg" order ("ERROR 2026-12-16 10:01:02 y")
    ev8 = parse_event(_ev("ERROR 2026-12-16 10:01:02 y"))
    assert ev8.level == "ERROR"
    assert ev8.timestamp == datetime(2026, 12, 16, 10, 1, 2)
    assert ev8.message == "y"

    # 9. Word-boundary: "ERRORS in module" and "information" -> level None
    assert parse_event(_ev("ERRORS in module")).level is None
    assert parse_event(_ev("information")).level is None

    # 10. Bare uppercase without timestamp / past first 5 tokens -> level None
    ev10 = parse_event(_ev("Got ERROR code from vendor"))
    assert ev10.level is None
    assert ev10.message == "Got ERROR code from vendor"
    assert parse_event(_ev("2026-12-16 10:01:02 one two three four five ERROR six")).level is None
