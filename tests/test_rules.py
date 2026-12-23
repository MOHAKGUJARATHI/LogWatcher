"""Unit tests for explain.rules and packaged src/logwatch/data/common_errors.yaml."""

from pathlib import Path
import time

import pytest
import yaml

from logwatch.config import Settings
from logwatch.explain.rules import (
    KnowledgeBase,
    KnowledgeBaseError,
    load_default_kb,
    validate_safe_regex,
)
from logwatch.explain.signals import extract_signals

KB_PATH = Path("src/logwatch/data/common_errors.yaml")


def _write_kb(tmp_path: Path, data: object) -> Path:
    path = tmp_path / "kb.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _valid_cause() -> list[dict[str, str]]:
    return [{"cause": "Something broke", "likelihood": "high", "verify": "Check it"}]


def test_starter_kb_loads_with_17_entries() -> None:
    """Verify packaged src/logwatch/data/common_errors.yaml loads cleanly with 17 entries."""
    kb = KnowledgeBase.load(KB_PATH)
    assert len(kb.entries) == 17
    assert len(kb.version) == 64


@pytest.mark.parametrize(
    ("entries", "expected_id"),
    [
        (
            [
                {"id": "dup_rule", "match": "foo", "causes": _valid_cause()},
                {"id": "dup_rule", "match": "bar", "causes": _valid_cause()},
            ],
            "dup_rule",
        ),
        (
            [{"id": "bad_rx", "match": "[unclosed", "causes": _valid_cause()}],
            "bad_rx",
        ),
        (
            [{"id": "long_rx", "match": "a" * 201, "causes": _valid_cause()}],
            "long_rx",
        ),
        (
            [{"id": "no_causes", "match": "foo"}],
            "no_causes",
        ),
        (
            [
                {
                    "id": "bad_like",
                    "match": "foo",
                    "causes": [{"cause": "x", "likelihood": "certain", "verify": "y"}],
                }
            ],
            "bad_like",
        ),
        (
            [{"id": "no_cond", "causes": _valid_cause()}],
            "no_cond",
        ),
        (
            [{"id": "redos_1", "match": "(a+)+", "causes": _valid_cause()}],
            "redos_1",
        ),
        (
            [{"id": "redos_2", "match": "(.*)*x", "causes": _valid_cause()}],
            "redos_2",
        ),
        (
            [{"id": "redos_3", "match": r"(\w+\s?)*", "causes": _valid_cause()}],
            "redos_3",
        ),
    ],
    ids=[
        "duplicate_id",
        "bad_regex",
        "long_regex",
        "missing_causes",
        "bad_likelihood",
        "no_conditions",
        "nested_repeat_a_plus",
        "nested_repeat_dot_star",
        "nested_repeat_w_plus",
    ],
)
def test_kb_validation_errors_name_entry_id(
    tmp_path: Path, entries: list[dict], expected_id: str
) -> None:
    """Verify invalid rules raise KnowledgeBaseError naming the offending rule id."""
    kb_file = _write_kb(tmp_path, entries)
    with pytest.raises(KnowledgeBaseError, match=expected_id):
        KnowledgeBase.load(kb_file)


def test_kb_version_changes_when_file_changes(tmp_path: Path) -> None:
    """Verify kb.version tracks SHA-256 of the YAML file bytes."""
    f = _write_kb(tmp_path, [{"id": "r1", "match": "alpha", "causes": _valid_cause()}])
    v1 = KnowledgeBase.load(f).version
    _write_kb(tmp_path, [{"id": "r1", "match": "beta", "causes": _valid_cause()}])
    v2 = KnowledgeBase.load(f).version
    assert v1 != v2


_STARTER_MATCH_CASES = [
    ("connection_refused", "ConnectionRefusedError: [Errno 111] ECONNREFUSED <REDACTED:ip>:5432", "Server accepted connection normally"),
    ("connection_reset", "ConnectionResetError: Connection reset by peer", "Connection established in 12ms"),
    ("timeout", "TimeoutError: read timeout after 3000ms", "Request completed in 42ms"),
    ("dns_failure", "socket.gaierror: [Errno -2] Name or service not known", "Hostname resolved to cache entry"),
    ("module_not_found", "ModuleNotFoundError: No module named 'foo'", "Loaded module foo successfully"),
    ("none_attribute_error", "AttributeError: 'NoneType' object has no attribute 'get'", "Returned dict with attribute get"),
    ("file_not_found", "FileNotFoundError: [Errno 2] No such file or directory: '/tmp/a'", "Opened file /tmp/a for reading"),
    ("permission_denied", "PermissionError: [Errno 13] Permission denied: '/etc/shadow'", "Verified user permissions OK"),
    ("address_in_use", "OSError: [Errno 98] Address already in use (EADDRINUSE)", "Listening on address port 8080"),
    ("out_of_memory", "java.lang.OutOfMemoryError: Java heap space", "Heap usage at 40% steady"),
    ("disk_full", "OSError: [Errno 28] No space left on device (ENOSPC)", "Disk usage healthy at 32%"),
    ("too_many_open_files", "OSError: [Errno 24] Too many open files (EMFILE)", "Open file descriptors: 12"),
    ("http_auth", "Upstream returned HTTP 401 Unauthorized", "Upstream returned HTTP 200 OK"),
    ("http_rate_limit", "Upstream returned HTTP 429 Too Many Requests", "Request processed within quota"),
    ("http_5xx_upstream", "HTTP 502 Bad Gateway from proxy", "HTTP 204 No Content from proxy"),
    ("db_connection_failure", "FATAL: sorry, too many connections already", "Database query returned 5 rows"),
    ("tls_cert_failed", "SSLCertVerificationError: CERTIFICATE_VERIFY_FAILED", "TLS handshake succeeded"),
]


@pytest.mark.parametrize(("rule_id", "hit_line", "miss_line"), _STARTER_MATCH_CASES)
def test_every_starter_entry_matches_sample_and_skips_near_miss(
    rule_id: str, hit_line: str, miss_line: str
) -> None:
    """Verify each of the 17 starter rules matches its realistic line and not the near-miss."""
    kb = KnowledgeBase.load(KB_PATH)
    hit_ids = {m.rule_id for m in kb.match(hit_line, [hit_line], extract_signals(hit_line))}
    miss_ids = {m.rule_id for m in kb.match(miss_line, [miss_line], extract_signals(miss_line))}
    assert rule_id in hit_ids
    assert rule_id not in miss_ids


def test_specificity_ranking_beats_regex_only_match(tmp_path: Path) -> None:
    """Verify a rule matching regex + exception + errno ranks ahead of a regex-only rule."""
    kb_file = _write_kb(
        tmp_path,
        [
            {"id": "regex_only", "match": "refused", "causes": _valid_cause()},
            {
                "id": "specific",
                "match": "refused",
                "exceptions": ["ConnectionRefusedError"],
                "errno": ["ECONNREFUSED"],
                "causes": _valid_cause(),
            },
        ],
    )
    kb = KnowledgeBase.load(kb_file)
    line = "ConnectionRefusedError: ECONNREFUSED connection refused"
    matches = kb.match(line, [line], extract_signals(line))
    assert [m.rule_id for m in matches] == ["specific", "regex_only"]
    assert matches[0].specificity == 3
    assert matches[1].specificity == 1


def test_match_truncation_keeps_long_input_fast(tmp_path: Path) -> None:
    """Verify match truncates text to 2000 chars and finishes quickly."""
    kb_file = _write_kb(
        tmp_path,
        [{"id": "long_scan", "match": r"a+b", "causes": _valid_cause()}],
    )
    kb = KnowledgeBase.load(kb_file)
    big = "a" * 200_000
    start = time.perf_counter()
    assert kb.match(big, [big], extract_signals(big)) == []
    assert (time.perf_counter() - start) < 0.5


def test_load_default_kb_from_other_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify packaged KB loads via importlib.resources when cwd is tmp_path."""
    monkeypatch.chdir(tmp_path)
    kb = load_default_kb(Settings())
    assert len(kb.entries) == 17
    assert len(kb.version) == 64


def test_load_default_kb_extra_merge_duplicate_and_missing(tmp_path: Path) -> None:
    """Verify extra_kb_path appends entries, rejects duplicate ids, and fails cleanly if missing."""
    base_kb = load_default_kb(Settings())

    extra_file = _write_kb(
        tmp_path,
        [{"id": "custom_boom", "match": "custom boom", "causes": _valid_cause()}],
    )
    merged = load_default_kb(Settings(extra_kb_path=str(extra_file)))
    assert len(merged.entries) == len(base_kb.entries) + 1
    assert merged.version != base_kb.version
    assert merged.entries[-1].id == "custom_boom"

    dup_file = _write_kb(
        tmp_path,
        [{"id": base_kb.entries[0].id, "match": "x", "causes": _valid_cause()}],
    )
    with pytest.raises(KnowledgeBaseError, match=base_kb.entries[0].id):
        load_default_kb(Settings(extra_kb_path=str(dup_file)))

    missing = tmp_path / "does_not_exist.yaml"
    with pytest.raises(KnowledgeBaseError, match="Cannot read extra knowledge base"):
        load_default_kb(Settings(extra_kb_path=str(missing)))


def test_validate_safe_regex_raises_value_error() -> None:
    """Verify shared safe regex validator rejects nested unbounded repeats."""
    assert validate_safe_regex(r"error\s+code").search("ERROR code") is not None
    with pytest.raises(ValueError, match="nested unbounded repeat"):
        validate_safe_regex(r"(a+)+")
