"""Unit tests for explain.signals."""

import time

import pytest

from logwatch.explain.signals import Signals, extract_signals, merge_signals


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Upstream returned HTTP 502 Bad Gateway", Signals(http_status=502)),
        ("response status_code=401 unauthorized", Signals(http_status=401)),
        ("status code: 429 rate limited", Signals(http_status=429)),
        (
            "ConnectionError: first\nRuntimeError: second",
            Signals(exception_class="RuntimeError"),
        ),
        (
            "connect ECONNREFUSED <REDACTED:ip>:5432",
            Signals(errno_name="ECONNREFUSED", ports=(5432,)),
        ),
        (
            "worker exited with code 137",
            Signals(exit_code=137),
        ),
        (
            "child exit status: -1",
            Signals(exit_code=-1),
        ),
        (
            "dial db.internal:5432 and 127.0.0.1:6379 and localhost:8080 and 127.0.0.1:6379",
            Signals(ports=(5432, 6379, 8080)),
        ),
        (
            "2026-12-23 10:01:02 port out of range host:99999",
            Signals(),
        ),
    ],
    ids=[
        "http_502",
        "status_code_401",
        "status_code_429",
        "last_exception_class",
        "errno_and_redacted_ip_port",
        "exit_code_137",
        "exit_code_negative",
        "ports_deduped",
        "timestamp_and_invalid_port_ignored",
    ],
)
def test_extract_signals_cases(text: str, expected: Signals) -> None:
    """Verify table-driven extraction for all signal fields."""
    assert extract_signals(text) == expected


def test_merge_signals_samples_then_template_and_port_cap() -> None:
    """Verify merge_signals picks first non-None (samples first) and caps ports at 5."""
    samples = [
        "first sample db1.local:1001 db2.local:1002",
        "second sample HTTP 403 ValueError: a\nKeyError: b db3.local:1003 db4.local:1004",
        "third sample HTTP 500 RuntimeError: c db5.local:1005 db6.local:1006",
    ]
    template = "template ECONNREFUSED HTTP 404 TimeoutError db7.local:1007"
    merged = merge_signals(samples, template)

    assert merged.http_status == 403
    assert merged.exception_class == "KeyError"
    assert merged.errno_name == "ECONNREFUSED"
    assert merged.ports == (1001, 1002, 1003, 1004, 1005)


def test_extract_signals_200k_chars_under_half_second() -> None:
    """Verify 200,000-char input truncates safely and returns in under 0.5 s."""
    payload = ("a" * 199_980) + " HTTP 500 ECONNREFUSED"
    start = time.perf_counter()
    sig = extract_signals(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5
    # Signal past 4000 chars is truncated out
    assert sig == Signals()
