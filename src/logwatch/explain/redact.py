"""Secret redaction before storage."""

from functools import lru_cache
import re

_PEM_BEGIN = "-----BEGIN "
_PEM_END = "-----END "
_PEM_SUFFIX = "PRIVATE KEY-----"

_KEY_WORDS = (
    r"password|passwd|pwd|secret|token|api[_-]?key|apikey|"
    r"auth|authorization|access[_-]?key|client[_-]?secret"
)

_KV_SECRET_RE = re.compile(
    rf"""(?<![A-Za-z0-9_-])
    (?P<prefix>(?:"[A-Za-z0-9_-]{{0,30}}(?:{_KEY_WORDS})"|'[A-Za-z0-9_-]{{0,30}}(?:{_KEY_WORDS})'|[A-Za-z0-9_-]{{0,30}}(?:{_KEY_WORDS}))\s*[=:]\s*)
    (?:
        "(?P<dq>(?!<REDACTED:)[^"\r\n]{{6,}})"
      | '(?P<sq>(?!<REDACTED:)[^'\r\n]{{6,}})'
      | (?P<uq>(?!Bearer\b|Basic\b|<REDACTED:)[^\s"',;)}}]{{6,}})
    )""",
    re.IGNORECASE | re.VERBOSE,
)

_BEARER_RE = re.compile(
    r"(?i:\bBearer\s+(?!<REDACTED:)[A-Za-z0-9._~+/=-]{6,}"
    r"|\bAuthorization:\s*Basic\s+(?!<REDACTED:)[A-Za-z0-9+/=]{6,})"
)

_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"
)

_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|sk-[A-Za-z0-9_-]{17,}"
    r")\b"
)

_CRED_URL_RE = re.compile(
    r"((?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,15}://)(?!<REDACTED:)([^\s:@/]+:[^\s@/]+)(@[^\s]+)"
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,}\b"
)

_IPV4_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b"
)

_WIN_HOME_RE = re.compile(
    r"(?i)\b([A-Za-z]:\\Users\\)(?!<USER>(?:\\|$))([^\\\s\"'<>|]+)(\\)"
)

_UNIX_HOME_RE = re.compile(
    r"(/(?:home|Users)/)(?!<USER>(?:/|$))([^/\s\"'<>|]+)(/)"
)


def _is_pem_label(segment: str) -> bool:
    """Return True if PEM header label between BEGIN/END and PRIVATE KEY is valid."""
    return len(segment) <= 40 and all(ch.isalnum() or ch == " " for ch in segment)


def _redact_pem_blocks(text: str) -> str:
    """Redact PEM private key blocks linearly using str.find (handles unterminated PEMs)."""
    if _PEM_BEGIN not in text:
        return text

    parts: list[str] = []
    pos = 0
    length = len(text)

    while pos < length:
        begin_idx = text.find(_PEM_BEGIN, pos)
        if begin_idx == -1:
            parts.append(text[pos:])
            break

        label_start = begin_idx + len(_PEM_BEGIN)
        header_suffix_idx = text.find(_PEM_SUFFIX, label_start, label_start + 56)
        if header_suffix_idx == -1 or not _is_pem_label(text[label_start:header_suffix_idx]):
            parts.append(text[pos:label_start])
            pos = label_start
            continue

        parts.append(text[pos:begin_idx])
        parts.append("<REDACTED:private_key>")
        after_header = header_suffix_idx + len(_PEM_SUFFIX)

        search_pos = after_header
        matched_end = -1
        while True:
            end_idx = text.find(_PEM_END, search_pos)
            if end_idx == -1:
                break
            end_label_start = end_idx + len(_PEM_END)
            end_suffix_idx = text.find(_PEM_SUFFIX, end_label_start, end_label_start + 56)
            if end_suffix_idx != -1 and _is_pem_label(text[end_label_start:end_suffix_idx]):
                matched_end = end_suffix_idx + len(_PEM_SUFFIX)
                break
            search_pos = end_label_start

        if matched_end == -1:
            pos = length
            break
        pos = matched_end

    return "".join(parts)


def _replace_kv_secret(match: re.Match[str]) -> str:
    """Replace matched secret value while preserving key and surrounding quotes."""
    prefix = match.group("prefix")
    if match.group("dq") is not None:
        return f'{prefix}"<REDACTED:secret>"'
    if match.group("sq") is not None:
        return f"{prefix}'<REDACTED:secret>'"
    return f"{prefix}<REDACTED:secret>"


def _replace_ipv4(match: re.Match[str]) -> str:
    """Redact IPv4 addresses except loopback (127.0.0.0/8) and 0.0.0.0."""
    addr = match.group(0)
    if addr == "0.0.0.0" or addr.startswith("127."):
        return addr
    return "<REDACTED:ip>"


@lru_cache(maxsize=128)
def _compile_extra_pattern(pattern: str) -> re.Pattern[str] | None:
    """Compile an extra redaction regex, returning None if invalid or empty-matching."""
    try:
        compiled = re.compile(pattern)
    except re.error:
        return None
    if compiled.search("") is not None:
        return None
    return compiled


def redact(
    text: str, extra_patterns: list[tuple[str, str]] | None = None
) -> str:
    """Redact secrets, tokens, credentials, emails, IPs, and usernames from ``text``."""
    out = _redact_pem_blocks(text)
    if "=" in out or ":" in out:
        out = _KV_SECRET_RE.sub(_replace_kv_secret, out)
    out = _BEARER_RE.sub("<REDACTED:bearer>", out)
    if "eyJ" in out:
        out = _JWT_RE.sub("<REDACTED:jwt>", out)
    out = _KNOWN_TOKEN_RE.sub("<REDACTED:token>", out)
    if "://" in out:
        out = _CRED_URL_RE.sub(r"\1<REDACTED:credentials>\3", out)
    if "@" in out:
        out = _EMAIL_RE.sub("<REDACTED:email>", out)
    out = _IPV4_RE.sub(_replace_ipv4, out)
    out = _WIN_HOME_RE.sub(r"\1<USER>\3", out)
    out = _UNIX_HOME_RE.sub(r"\1<USER>\3", out)

    if extra_patterns:
        for pattern, kind in extra_patterns:
            compiled = _compile_extra_pattern(pattern)
            if compiled is not None:
                out = compiled.sub(f"<REDACTED:{kind}>", out)

    return out
