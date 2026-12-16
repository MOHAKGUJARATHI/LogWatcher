"""Log line parser for timestamps, severity levels, and JSON structured logs."""

from datetime import date, datetime, time as dt_time
import json
import re

from logwatch.models import LogEvent

_LEVEL_MAP: dict[str, str] = {
    "TRACE": "TRACE",
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERR": "ERROR",
    "ERROR": "ERROR",
    "CRITICAL": "CRITICAL",
    "FATAL": "CRITICAL",
}

_ISO_TS_PATTERN = (
    r"(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:[.,]\d{1,9})?(?:[ \t]*(?:Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d))?)"
)
_SYSLOG_TS_PATTERN = (
    r"(?P<syslog>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)
_BARE_TS_PATTERN = r"(?P<bare>\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?)"

_LEADING_TS_RE = re.compile(
    rf"^\s*(?P<open>\[)?(?:{_ISO_TS_PATTERN}|{_SYSLOG_TS_PATTERN}|{_BARE_TS_PATTERN})"
    r"(?(open)\])(?=$|[\s\-:|])"
)

_FULL_TS_RE = re.compile(
    rf"^(?:{_ISO_TS_PATTERN}|{_SYSLOG_TS_PATTERN}|{_BARE_TS_PATTERN})$"
)

_LEVEL_TOKENS = r"TRACE|DEBUG|INFO|WARN(?:ING)?|ERR(?:OR)?|CRITICAL|FATAL"

_LEADING_LEVEL_RE = re.compile(
    rf"^\s*(?:\[(?P<bracketed>{_LEVEL_TOKENS})\]"
    rf"|(?P<bare>{_LEVEL_TOKENS}))"
    r"(?=$|[\s\-:|])",
    re.IGNORECASE,
)

_EMBEDDED_LEVEL_RE = re.compile(
    rf"(?:^|(?<=[\s\-:|]))"
    rf"(?:\[(?P<bracketed>(?i:{_LEVEL_TOKENS}))\]"
    rf"|(?P<bare>{_LEVEL_TOKENS}))"
    r"(?=$|[\s\-:|])"
)

_SYSLOG_PREFIX_LEVEL_RE = re.compile(
    rf"^(?P<host>[A-Za-z0-9_.\-]+(?:\s+[A-Za-z0-9_.\-/]+(?:\[\d+\])?:?)?\s+)"
    rf"(?:\[(?P<bracketed>{_LEVEL_TOKENS})\]|(?P<bare>{_LEVEL_TOKENS}))"
    r"(?=$|[\s\-:|])",
    re.IGNORECASE,
)

_LEADING_SEPARATORS = " \t-:|"


def _normalize_level(raw_level: str | None) -> str | None:
    """Normalize a raw level string to canonical level name, or None if unknown."""
    if not raw_level:
        return None
    return _LEVEL_MAP.get(raw_level.strip().upper())


def _normalize_fractional(ts_text: str) -> str:
    """Convert comma millisecond separator to dot and clamp fractional digits to 6."""
    return re.sub(
        r"[.,](\d+)",
        lambda m: "." + m.group(1)[:6],
        ts_text,
        count=1,
    )


def _parse_ts_match(match: re.Match[str]) -> datetime | None:
    """Convert a timestamp regex match to a datetime, or None if invalid."""
    iso_str = match.group("iso")
    if iso_str is not None:
        normalized = _normalize_fractional(iso_str)
        normalized = re.sub(r"[ \t]+(Z|[+-])", r"\1", normalized)
        try:
            return datetime.fromisoformat(normalized)
        except ValueError:
            return None

    syslog_str = match.group("syslog")
    if syslog_str is not None:
        compact = re.sub(r"\s+", " ", syslog_str.strip())
        current_year = datetime.now().year
        try:
            return datetime.strptime(f"{current_year} {compact}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None

    bare_str = match.group("bare")
    if bare_str is not None:
        normalized = _normalize_fractional(bare_str)
        try:
            parsed_time = dt_time.fromisoformat(normalized)
        except ValueError:
            return None
        return datetime.combine(date.today(), parsed_time)

    return None


def _parse_full_timestamp(raw_ts: object) -> datetime | None:
    """Parse a standalone timestamp value from a structured JSON field."""
    if not isinstance(raw_ts, str):
        return None
    match = _FULL_TS_RE.match(raw_ts.strip())
    if match is None:
        return None
    return _parse_ts_match(match)


def _strip_separators(text: str) -> str:
    """Strip leading whitespace and common log field separators."""
    return text.lstrip(_LEADING_SEPARATORS)


def _parse_json_line(raw: str, source: str) -> LogEvent | None:
    """Parse a JSON object log line, returning None if not a JSON object."""
    if not raw.startswith("{"):
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    raw_ts = next((data[k] for k in ("timestamp", "time", "ts") if data.get(k) is not None), None)
    raw_lvl = next((data[k] for k in ("level", "levelname", "severity") if data.get(k) is not None), None)
    raw_msg = next((data[k] for k in ("message", "msg") if data.get(k) is not None), None)

    timestamp = _parse_full_timestamp(raw_ts)
    level = _normalize_level(str(raw_lvl)) if raw_lvl is not None else None
    message = str(raw_msg) if raw_msg is not None else raw

    return LogEvent(timestamp=timestamp, level=level, message=message, source=source)


def parse_event(event: LogEvent) -> LogEvent:
    """Parse timestamp, level, and cleaned message from ``event.message``."""
    raw = event.message
    json_event = _parse_json_line(raw, event.source)
    if json_event is not None:
        return json_event

    remaining = raw
    timestamp: datetime | None = None
    level: str | None = None
    matched = False

    ts_is_syslog = False
    ts_match = _LEADING_TS_RE.match(remaining)
    if ts_match is not None:
        parsed_ts = _parse_ts_match(ts_match)
        if parsed_ts is not None:
            timestamp = parsed_ts
            ts_is_syslog = ts_match.group("syslog") is not None
            remaining = _strip_separators(remaining[ts_match.end():])
            matched = True

    lvl_match = _LEADING_LEVEL_RE.match(remaining)
    if lvl_match is not None:
        token = lvl_match.group("bracketed") or lvl_match.group("bare")
        level = _normalize_level(token)
        remaining = _strip_separators(remaining[lvl_match.end():])
        matched = True

    if timestamp is None:
        ts_match = _LEADING_TS_RE.match(remaining)
        if ts_match is not None:
            parsed_ts = _parse_ts_match(ts_match)
            if parsed_ts is not None:
                timestamp = parsed_ts
                ts_is_syslog = ts_match.group("syslog") is not None
                remaining = _strip_separators(remaining[ts_match.end():])
                matched = True

    if level is None and ts_is_syslog:
        sys_lvl_match = _SYSLOG_PREFIX_LEVEL_RE.match(remaining)
        if sys_lvl_match is not None:
            token = sys_lvl_match.group("bracketed") or sys_lvl_match.group("bare")
            level = _normalize_level(token)
            host_part = sys_lvl_match.group("host").rstrip()
            tail_part = _strip_separators(remaining[sys_lvl_match.end():])
            remaining = f"{host_part} {tail_part}".strip() if tail_part else host_part
            matched = True

    if level is None:
        emb_match = _EMBEDDED_LEVEL_RE.search(remaining)
        if emb_match is not None:
            is_bracketed = emb_match.group("bracketed") is not None
            token_index = len(remaining[:emb_match.start()].split())
            if token_index < 5 and (is_bracketed or timestamp is not None):
                token = emb_match.group("bracketed") or emb_match.group("bare")
                level = _normalize_level(token)
                before = remaining[:emb_match.start()].rstrip(" \t-:|")
                after = _strip_separators(remaining[emb_match.end():])
                remaining = f"{before} {after}".strip() if before and after else (before or after)
                matched = True

    message = remaining if matched else raw
    return LogEvent(
        timestamp=timestamp,
        level=level,
        message=message,
        source=event.source,
    )
