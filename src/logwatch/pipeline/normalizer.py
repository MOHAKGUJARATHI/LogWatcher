"""Log message normalizer and multi-line signature builder."""

import re

# 1. URLs containing credentials (scheme://user:pass@host...)
_CRED_URL_RE = re.compile(
    r"\b[A-Za-z][A-Za-z0-9+.-]*://[^\s:@/]+:[^\s@/]+@[^\s]+"
)

# 2. Email addresses
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# 3. UUIDs
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

# 4. IPv4 addresses with optional :port
_IPV4_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}"
    r"(?::\d{1,5})?\b"
)

# 5. 0x hex values and standalone hex strings (16+ chars with at least one a-fA-F)
_HEX_RE = re.compile(
    r"\b0[xX][0-9a-fA-F]+\b|\b(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{16,}\b"
)

# 6. ISO timestamps left inside the message (must run before numbers)
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:[.,]\d{1,9})?(?:[ \t]*(?:Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d))?"
    r"(?=$|[\s,;)\]'\"])"
)

# 7. Windows absolute paths (drive or UNC) and Unix absolute paths (>= 2 segments)
_WIN_PATH_RE = re.compile(
    r"(?:^|(?<=[\s\"'(=]))"
    r"(?:[A-Za-z]:[\\/](?:[^\s\"'<>|;,()]*)|\\\\[^\s\"'<>|;,()\\]+\\[^\s\"'<>|;,()]+)"
)
_UNIX_PATH_RE = re.compile(
    r"(?:^|(?<=[\s\"'(=]))"
    r"/(?:[^\s\"'<>|;,()/]+/)+[^\s\"'<>|;,()/]+/?"
)

# 8. Numbers (ints, decimals, negatives), keeping attached units and multi-dot versions separate
_NUMBER_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s(=,:\[]))-(?:(?<!\d\.)\d+\.\d+(?!\.\d)|\d+)"
    r"|(?<![A-Za-z0-9_])(?:(?<!\d\.)\d+\.\d+(?!\.\d)|\d+)"
)

_WHITESPACE_RE = re.compile(r"\s+")

_EXCEPTION_LINE_RE = re.compile(
    r"^(?:Caused by:\s+.+|"
    r"(?!(?:TRACE|DEBUG|INFO|WARN|WARNING|ERR|ERROR|CRITICAL|FATAL)\b)"
    r"[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Interrupt|Exit|Warning|Fault)(?::.*)?$)"
)


def normalize(text: str) -> str:
    """Mask variable tokens in ``text`` and collapse repeated whitespace."""
    out = _CRED_URL_RE.sub("<URL>", text)
    out = _EMAIL_RE.sub("<EMAIL>", out)
    out = _UUID_RE.sub("<UUID>", out)
    out = _IPV4_RE.sub("<IP>", out)
    out = _HEX_RE.sub("<HEX>", out)
    out = _ISO_TS_RE.sub("<TS>", out)
    out = _WIN_PATH_RE.sub("<PATH>", out)
    out = _UNIX_PATH_RE.sub("<PATH>", out)
    out = _NUMBER_RE.sub("<NUM>", out)
    return _WHITESPACE_RE.sub(" ", out).strip()


def build_signature(message: str) -> str:
    """Build a normalized template-mining signature from a single or multi-line message."""
    if "\n" not in message:
        return normalize(message)

    lines = message.splitlines()
    first_line = lines[0] if lines else ""
    last_exception: str | None = None
    for line in lines[1:]:
        if _EXCEPTION_LINE_RE.match(line):
            last_exception = line

    first_norm = normalize(first_line)
    if last_exception is None:
        return first_norm
    return f"{first_norm} | {normalize(last_exception)}"
