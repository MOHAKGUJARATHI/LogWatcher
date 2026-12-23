"""Deterministic signal extraction from redacted (un-normalized) log text."""

from dataclasses import dataclass
import re

_MAX_SIGNAL_INPUT_CHARS = 4000
_MAX_MERGED_PORTS = 5

_HTTP_STATUS_RE = re.compile(
    r"\b(?:HTTP|status(?:[ _]code)?)[ =:]*([1-5]\d\d)\b",
    re.IGNORECASE,
)
_EXCEPTION_CLASS_RE = re.compile(
    r"\b([A-Za-z_][\w.]*(?:Error|Exception|Interrupt|Exit|Timeout))\b"
)
_ERRNO_RE = re.compile(
    r"\b(ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOENT|EACCES|EADDRINUSE|ENOSPC|EMFILE|ENOTFOUND|EPIPE)\b"
)
_EXIT_CODE_RE = re.compile(
    r"\bexit(?:ed)?(?: with)?(?: code| status)?[ =:]*(-?\d+)\b",
    re.IGNORECASE,
)
_PORT_RE = re.compile(
    r"(?:<REDACTED:ip>|"
    r"(?:\d{1,3}\.){3}\d{1,3}|"
    r"\blocalhost\b|"
    r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)"
    r":(\d{1,5})\b"
)


@dataclass(frozen=True, slots=True)
class Signals:
    """Structured error signals extracted from redacted log text."""

    http_status: int | None = None
    exception_class: str | None = None
    errno_name: str | None = None
    exit_code: int | None = None
    ports: tuple[int, ...] = ()

    def as_descriptions(self) -> list[str]:
        """Format present signals as human-readable factual strings."""
        items: list[str] = []
        if self.http_status is not None:
            items.append(f"HTTP status {self.http_status}")
        if self.exception_class is not None:
            items.append(f"exception {self.exception_class}")
        if self.errno_name is not None:
            items.append(f"errno {self.errno_name}")
        if self.exit_code is not None:
            items.append(f"exit code {self.exit_code}")
        for port in self.ports:
            items.append(f"port {port}")
        return items


def extract_signals(text: str) -> Signals:
    """Extract HTTP status, exception, errno, exit code, and ports from redacted text."""
    snippet = text[:_MAX_SIGNAL_INPUT_CHARS]

    http_match = _HTTP_STATUS_RE.search(snippet)
    http_status = int(http_match.group(1)) if http_match else None

    exc_matches = _EXCEPTION_CLASS_RE.findall(snippet)
    exception_class = exc_matches[-1] if exc_matches else None

    errno_match = _ERRNO_RE.search(snippet)
    errno_name = errno_match.group(1) if errno_match else None

    exit_match = _EXIT_CODE_RE.search(snippet)
    exit_code = int(exit_match.group(1)) if exit_match else None

    ports: list[int] = []
    seen_ports: set[int] = set()
    for port_match in _PORT_RE.finditer(snippet):
        port_num = int(port_match.group(1))
        if 1 <= port_num <= 65535 and port_num not in seen_ports:
            seen_ports.add(port_num)
            ports.append(port_num)

    return Signals(
        http_status=http_status,
        exception_class=exception_class,
        errno_name=errno_name,
        exit_code=exit_code,
        ports=tuple(ports),
    )


def merge_signals(samples: list[str], template: str) -> Signals:
    """Extract signals from each sample then template and merge field by field."""
    extracted = [extract_signals(s) for s in samples]
    extracted.append(extract_signals(template))

    http_status = next((s.http_status for s in extracted if s.http_status is not None), None)
    exception_class = next(
        (s.exception_class for s in extracted if s.exception_class is not None), None
    )
    errno_name = next((s.errno_name for s in extracted if s.errno_name is not None), None)
    exit_code = next((s.exit_code for s in extracted if s.exit_code is not None), None)

    merged_ports: list[int] = []
    seen_ports: set[int] = set()
    for sig in extracted:
        for port in sig.ports:
            if port not in seen_ports:
                seen_ports.add(port)
                merged_ports.append(port)
                if len(merged_ports) >= _MAX_MERGED_PORTS:
                    break
        if len(merged_ports) >= _MAX_MERGED_PORTS:
            break

    return Signals(
        http_status=http_status,
        exception_class=exception_class,
        errno_name=errno_name,
        exit_code=exit_code,
        ports=tuple(merged_ports),
    )
