"""Unit and performance tests for explain.redact."""

import time

import pytest

from logwatch.explain.redact import redact

_FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.fake_signature_part"
_FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
_FAKE_GH = "ghp_" + ("a" * 36)
_FAKE_GH_PAT = "github_pat_" + ("b" * 24)
_FAKE_SLACK = "xoxb-1234567890-abcdef123456"
_FAKE_GOOGLE = "AIza" + ("X" * 35)
_FAKE_SK = "sk-" + ("z" * 24)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "key:\n-----BEGIN RSA PRIVATE KEY-----\nFAKEKEYDATA\n-----END RSA PRIVATE KEY-----\ndone",
            "key:\n<REDACTED:private_key>\ndone",
        ),
        (
            "key:\n-----BEGIN PRIVATE KEY-----\nFAKEUNTERMINATEDDATA\nmore",
            "key:\n<REDACTED:private_key>",
        ),
        ("password=mysecret12", "password=<REDACTED:secret>"),
        ('password="my pass phrase"', 'password="<REDACTED:secret>"'),
        ('{"password": "hunter22"}', '{"password": "<REDACTED:secret>"}'),
        ("db_password=s3cr3t12", "db_password=<REDACTED:secret>"),
        ("API_TOKEN=abcdef12", "API_TOKEN=<REDACTED:secret>"),
        ("x-api-key: abcdef12", "x-api-key: <REDACTED:secret>"),
        ("Authorization: Bearer fake_bearer_token_99", "Authorization: <REDACTED:bearer>"),
        ("Authorization: Basic dXNlcjpwYXNz", "<REDACTED:bearer>"),
        (f"jwt={_FAKE_JWT}", "jwt=<REDACTED:jwt>"),
        (f"aws={_FAKE_AWS}", "aws=<REDACTED:token>"),
        (f"gh={_FAKE_GH}", "gh=<REDACTED:token>"),
        (f"pat={_FAKE_GH_PAT}", "pat=<REDACTED:token>"),
        (f"slack={_FAKE_SLACK}", "slack=<REDACTED:token>"),
        (f"gcp={_FAKE_GOOGLE}", "gcp=<REDACTED:token>"),
        (f"openai={_FAKE_SK}", "openai=<REDACTED:token>"),
        (
            "connect postgres://alice:fake_pass@db.internal:5432/prod",
            "connect postgres://<REDACTED:credentials>@db.internal:5432/prod",
        ),
        ("contact alice.bob@example.com now", "contact <REDACTED:email> now"),
        ("upstream 10.20.30.40:5432 timed out", "upstream <REDACTED:ip>:5432 timed out"),
        ("peer 192.168.1.5 refused", "peer <REDACTED:ip> refused"),
        (r"opened C:\Users\Mohak\Documents\app.py", r"opened C:\Users\<USER>\Documents\app.py"),
        ("read /home/mohak/.config/app.yml", "read /home/<USER>/.config/app.yml"),
        ("read /Users/mohak/dev/main.py", "read /Users/<USER>/dev/main.py"),
    ],
    ids=[
        "pem_block",
        "pem_unterminated",
        "kv_unquoted",
        "kv_quoted_with_spaces",
        "kv_json_password",
        "kv_prefix_db_password",
        "kv_prefix_api_token",
        "kv_prefix_x_api_key",
        "bearer",
        "basic_auth",
        "jwt",
        "aws_key",
        "github_ghp",
        "github_pat",
        "slack_token",
        "google_api_key",
        "sk_token",
        "credentialed_url",
        "email",
        "ipv4",
        "ipv4_lan",
        "win_home_dir",
        "linux_home_dir",
        "macos_home_dir",
    ],
)
def test_redact_rules_and_idempotence(raw: str, expected: str) -> None:
    """Verify every built-in redaction rule and idempotence."""
    once = redact(raw)
    assert once == expected
    assert redact(once) == once


@pytest.mark.parametrize(
    "clean_line",
    [
        "Server started on port 8080 in 42ms",
        "author=Mohak",
        "tokens: abcdefg",
        "token count: 5",
        "password: short",
        "connect 127.0.0.1:5432",
        "bind 0.0.0.0:80",
    ],
    ids=[
        "plain_log",
        "author_not_auth",
        "tokens_plural",
        "token_count",
        "short_value",
        "loopback_ipv4",
        "unspecified_ipv4",
    ],
)
def test_redact_leaves_non_secrets_unchanged(clean_line: str) -> None:
    """Verify non-secret text and boundary near-misses stay untouched."""
    assert redact(clean_line) == clean_line


def test_redact_extra_patterns_and_invalid_or_empty_patterns_skipped() -> None:
    """Verify extra_patterns apply after built-ins and invalid/empty-matching regexes are skipped."""
    patterns = [
        (r"\bINT-\d{4}\b", "internal_id"),
        ("[unclosed-regex", "broken"),
        (r"a*", "empty_matcher"),
    ]
    result = redact("user alice@example.com triggered INT-1234", extra_patterns=patterns)
    assert result == "user <REDACTED:email> triggered <REDACTED:internal_id>"


def test_redact_handles_replacement_chars_without_raising() -> None:
    """Verify invalid UTF-8 replacement characters do not cause errors."""
    text = "bad-\ufffd-bytes password=mysecret12"
    assert redact(text) == "bad-\ufffd-bytes password=<REDACTED:secret>"


def _best_of_three_seconds(payload: str) -> float:
    """Return the fastest elapsed time in seconds over 3 redact() runs."""
    best = float("inf")
    for _ in range(3):
        start = time.perf_counter()
        redact(payload)
        elapsed = time.perf_counter() - start
        if elapsed < best:
            best = elapsed
    return best


@pytest.mark.parametrize(
    "unit",
    [
        "password=",
        "-----BEGIN ",
        "eyJ.",
        "a",
        "user:pass@",
    ],
    ids=[
        "repeat_password_eq",
        "repeat_pem_begin",
        "repeat_jwt_prefix",
        "repeat_a_200k",
        "repeat_user_pass_at",
    ],
)
def test_redact_adversarial_inputs_scale_linearly(unit: str) -> None:
    """Verify adversarial inputs scale linearly from 25k to 50k repeats and stay under 5s."""
    time_25k = _best_of_three_seconds(unit * 25_000)
    time_50k = _best_of_three_seconds(unit * 50_000)
    assert time_50k <= 4 * time_25k + 0.05
    assert time_50k < 5.0
