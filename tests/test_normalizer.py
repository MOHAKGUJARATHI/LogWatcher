"""Unit tests for pipeline.normalizer."""

from pathlib import Path

import pytest

from logwatch.models import LogEvent
from logwatch.pipeline.multiline import MultilineJoiner
from logwatch.pipeline.normalizer import build_signature, normalize
from logwatch.pipeline.parser import parse_event

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Connecting to postgres://admin:s3cr3t@db.internal:5432/prod", "Connecting to <URL>"),
        ("User alice.bob+1@example.com logged in", "User <EMAIL> logged in"),
        ("request_id=550e8400-e29b-41d4-a716-446655440000", "request_id=<UUID>"),
        ("ping 192.168.1.5 ok", "ping <IP> ok"),
        ("dial 10.20.30.40:5432 failed", "dial <IP> failed"),
        ("ptr=0xDEADBEEF", "ptr=<HEX>"),
        ("trace=4f9c2a1b8e7d6c5a", "trace=<HEX>"),
        ("retrying after 2026-12-16T10:01:02.123Z backoff", "retrying after <TS> backoff"),
        (r"failed opening C:\Users\Mohak\app.py", "failed opening <PATH>"),
        (r"reading \\server\share\logs\app.log failed", "reading <PATH> failed"),
        ("reading /var/log/app.log failed", "reading <PATH> failed"),
        ("retry 2 times", "retry <NUM> times"),
        ("delta=-3", "delta=<NUM>"),
        ("temp=-12.5", "temp=<NUM>"),
    ],
    ids=[
        "credentialed_url",
        "email",
        "uuid",
        "ipv4",
        "ipv4_port",
        "hex_0x",
        "hex_16plus",
        "iso_timestamp",
        "windows_path",
        "unc_path",
        "unix_path",
        "number",
        "negative",
        "decimal",
    ],
)
def test_normalize_masks(raw: str, expected: str) -> None:
    """Verify each individual mask type."""
    assert normalize(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("DB timeout after 3021ms", "DB timeout after <NUM>ms"),
        ("allocated 5MB buffer", "allocated <NUM>MB buffer"),
    ],
    ids=["ms_unit", "mb_unit"],
)
def test_normalize_keeps_attached_units(raw: str, expected: str) -> None:
    """Verify attached unit suffixes are preserved when numbers are masked."""
    assert normalize(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("and/or", "and/or"),
        ("utf8", "utf8"),
        ("a/b", "a/b"),
        (
            "GET https://api.example.com/items/42 returned ok",
            "GET https://api.example.com/items/<NUM> returned ok",
        ),
    ],
    ids=["and_or", "utf8", "slash_words", "plain_url_keeps_host"],
)
def test_normalize_unchanged_cases(raw: str, expected: str) -> None:
    """Verify non-path slashes, alphanumeric tokens, and plain URL hosts stay intact."""
    assert normalize(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("1.2.3", "<NUM>.<NUM>.<NUM>"),
        ("1234567890123456", "<NUM>"),
        ("user 8841", "user <NUM>"),
        ("a   b\t\tc", "a b c"),
    ],
    ids=["multi_dot_version", "16_digit_decimal", "user_id", "collapse_whitespace"],
)
def test_normalize_edge_cases(raw: str, expected: str) -> None:
    """Verify multi-dot versions, 16-digit decimals, user IDs, and whitespace collapsing."""
    assert normalize(raw) == expected


def _load_first_joined_message(fixture_name: str) -> str:
    """Parse and multiline-join a fixture file and return the first joined message."""
    path = FIXTURES_DIR / fixture_name
    joiner = MultilineJoiner()
    events: list[LogEvent] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        events.extend(joiner.feed(parse_event(LogEvent(None, None, line, str(path)))))
    events.extend(joiner.flush())
    return events[0].message


def test_build_signature_single_line() -> None:
    """Verify single-line signature matches normalize()."""
    assert build_signature("DB timeout after 3021ms for user 8841") == (
        "DB timeout after <NUM>ms for user <NUM>"
    )


def test_build_signature_multiline_without_exception_returns_first_line() -> None:
    """Verify multi-line message without an exception line returns only normalized first line."""
    msg = "Request 42 failed for user 99\n  detail line 1\n  detail line 2"
    assert build_signature(msg) == "Request <NUM> failed for user <NUM>"


def test_build_signature_python_traceback_fixture() -> None:
    """Verify build_signature excludes frame lines on Python traceback fixture."""
    py_msg = _load_first_joined_message("python_traceback.log")
    py_sig = build_signature(py_msg)
    assert py_sig == (
        "Unhandled exception in worker | "
        "ValueError: invalid literal for int() with base <NUM>: 'abc'"
    )
    assert 'File "' not in py_sig
    assert "parse_payload" not in py_sig


def test_build_signature_java_stacktrace_fixture() -> None:
    """Verify build_signature excludes frame lines on Java stacktrace fixture."""
    java_msg = _load_first_joined_message("java_stacktrace.log")
    java_sig = build_signature(java_msg)
    assert java_sig == (
        "com.example.ApiException: Failed to handle request | "
        "Caused by: java.net.ConnectException: Connection refused"
    )
    assert "Controller.handle" not in java_sig
    assert "DbClient.open" not in java_sig
