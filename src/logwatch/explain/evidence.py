"""Local read-only evidence checks for error explanations."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
from typing import Any, Literal

import psutil

from logwatch.config import Settings
from logwatch.explain.signals import Signals

_SCOPE_NOW = "(checked now, on this machine)"
_SCOPE_GIT = "(commits around first occurrence)"
_STALE_AFTER = timedelta(minutes=60)
_MAX_ENV_CANDIDATES = 5
_FRAME_CONTEXT_LINES = 15
_GIT_TIMEOUT_SECONDS = 3.0

_HOST_PORT_RE = re.compile(
    r"(?P<host>\[::1\]|::1|<REDACTED:ip>|(?:\d{1,3}\.){3}\d{1,3}|\blocalhost\b|\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*):(?P<port>\d{1,5})\b",
    re.IGNORECASE,
)
_UPPER_SNAKE_RE = re.compile(r"\b[A-Z][A-Z0-9]*_[A-Z0-9_]{2,}\b")
_PY_FRAME_RE = re.compile(r'File\s+"([^"]+)",\s+line\s+(\d+)')
_OS_ENV_CALL_RE = re.compile(
    r"""\bos\.(?:getenv\(\s*["']([A-Z][A-Z0-9_]*)["']|environ\.get\(\s*["']([A-Z][A-Z0-9_]*)["']|environ\[\s*["']([A-Z][A-Z0-9_]*)["']\s*\])"""
)
_POINT_IN_TIME_CHECKS = frozenset(
    {"port_listening", "port_in_use", "disk_free", "memory_pressure"}
)


@dataclass(frozen=True, slots=True)
class EvidenceResult:
    """Single evidence check outcome."""

    check_id: str
    status: Literal["supports", "contradicts", "neutral", "unknown"]
    text: str


@dataclass(slots=True)
class EvidenceContext:
    """Inputs supplied to each evidence check."""

    template: str
    samples: list[str]
    signals: Signals
    first_seen: datetime
    last_seen: datetime
    now: datetime
    db_dir: Path | None = None


def _to_utc(dt: datetime) -> datetime:
    """Ensure ``dt`` is a UTC-aware datetime."""
    if dt.tzinfo is None:
        return dt.astimezone().astimezone(timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_local_host(host: str) -> bool:
    """Return True only when ``host`` clearly identifies this machine."""
    lower = host.lower()
    if lower in ("localhost", "0.0.0.0", "::1", "[::1]"):
        return True
    if lower.startswith("127."):
        parts = lower.split(".")
        return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
    try:
        hostname = socket.gethostname().lower()
    except OSError:
        hostname = ""
    return bool(hostname) and lower == hostname


def _extract_first_local_port(texts: list[str]) -> int | None:
    """Return the first port whose host refers to this machine, else None."""
    for text in texts:
        for match in _HOST_PORT_RE.finditer(text[:4000]):
            host = match.group("host")
            port = int(match.group("port"))
            if not (1 <= port <= 65535):
                continue
            if _is_local_host(host):
                return port
    return None


def _find_listener_process_name(port: int) -> tuple[bool, str]:
    """Check if any local inet socket listens on ``port`` and return ``(listening, proc_name)``."""
    for conn in psutil.net_connections(kind="inet"):
        if conn.status != psutil.CONN_LISTEN or not conn.laddr:
            continue
        if conn.laddr.port != port:
            continue
        proc_name = "unknown process"
        if conn.pid:
            try:
                proc_name = psutil.Process(conn.pid).name()
            except psutil.Error:
                proc_name = "unknown process"
        return True, proc_name
    return False, ""


class EvidenceRunner:
    """Run local read-only evidence checks under a total time budget."""

    def __init__(
        self,
        settings: Settings,
        env: Mapping[str, str] = os.environ,
        project_root: str | Path | None = None,
        clock: Callable[[], float] = time.monotonic,
        git_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        """Initialize the runner without mutating system or environment state."""
        self._settings = settings
        self._env = env
        self._clock = clock
        self._git_runner = git_runner or subprocess.run

        raw_root = project_root if project_root is not None else settings.project_root
        self.project_root: str | None = str(raw_root) if raw_root is not None else None
        self.missing_project_root_skipped: bool = False
        self._deadline: float | None = None

    def reset_budget(self) -> None:
        """Start a fresh total execution budget for one explanation run."""
        self.missing_project_root_skipped = False
        self._deadline = self._clock() + max(0.0, self._settings.evidence_timeout_seconds)

    def _budget_exceeded(self) -> bool:
        """Return True if the active evidence time budget has elapsed."""
        return self._deadline is not None and self._clock() >= self._deadline

    def _stale_result(self, check_id: str, context: EvidenceContext) -> EvidenceResult | None:
        """Return neutral stale result for point-in-time checks if last_seen is >60m old."""
        if check_id not in _POINT_IN_TIME_CHECKS:
            return None
        age = _to_utc(context.now) - _to_utc(context.last_seen)
        if age > _STALE_AFTER:
            hours = max(1, int(age.total_seconds() // 3600))
            return EvidenceResult(
                check_id=check_id,
                status="neutral",
                text=f"Error last seen {hours} h ago; current machine state may differ {_SCOPE_NOW}",
            )
        return None

    def _check_port(self, check_id: str, context: EvidenceContext) -> EvidenceResult:
        """Check whether the first local host:port from samples/template is listening."""
        port = _extract_first_local_port([*context.samples, context.template])
        if port is None:
            return EvidenceResult(
                check_id=check_id,
                status="neutral",
                text=f"Target host is not this machine (or unknown); local port check not applicable {_SCOPE_NOW}",
            )
        try:
            listening, proc_name = _find_listener_process_name(port)
        except psutil.AccessDenied:
            return EvidenceResult(
                check_id=check_id,
                status="unknown",
                text=f"Cannot inspect local listening sockets for port {port} (access denied) {_SCOPE_NOW}",
            )

        if check_id == "port_listening":
            if listening:
                return EvidenceResult(
                    check_id=check_id,
                    status="contradicts",
                    text=(
                        f"something is listening locally on port {port} ({proc_name}); "
                        f"relevant only if the target host is this machine {_SCOPE_NOW}"
                    ),
                )
            return EvidenceResult(
                check_id=check_id,
                status="supports",
                text=(
                    f"nothing is listening locally on port {port}; "
                    f"relevant only if the target host is this machine {_SCOPE_NOW}"
                ),
            )

        # port_in_use
        if listening:
            return EvidenceResult(
                check_id=check_id,
                status="supports",
                text=f"port {port} is in use by {proc_name} {_SCOPE_NOW}",
            )
        return EvidenceResult(
            check_id=check_id,
            status="contradicts",
            text=f"nothing is listening locally on port {port} {_SCOPE_NOW}",
        )

    def _collect_env_names_from_frames(self, samples: list[str]) -> list[str]:
        """Extract os.getenv/os.environ var names from frames safely inside project_root."""
        if not self.project_root:
            return []
        try:
            root_resolved = Path(self.project_root).resolve()
        except OSError:
            return []

        found: list[str] = []
        for sample in samples:
            for match in _PY_FRAME_RE.finditer(sample[:4000]):
                frame_path_str = match.group(1)
                line_no = int(match.group(2))
                try:
                    raw_path = Path(frame_path_str)
                    candidate = raw_path if raw_path.is_absolute() else (root_resolved / raw_path)
                    resolved = candidate.resolve()
                    # Reject any file outside project_root
                    resolved.relative_to(root_resolved)
                except (OSError, ValueError):
                    continue

                if resolved.name.lower().startswith(".env"):
                    continue
                if not resolved.is_file():
                    continue

                try:
                    lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue

                start = max(0, line_no - 1 - _FRAME_CONTEXT_LINES)
                end = min(len(lines), line_no + _FRAME_CONTEXT_LINES)
                snippet = "\n".join(lines[start:end])
                for env_match in _OS_ENV_CALL_RE.finditer(snippet):
                    name = env_match.group(1) or env_match.group(2) or env_match.group(3)
                    if name and name not in found:
                        found.append(name)
                        if len(found) >= _MAX_ENV_CANDIDATES:
                            return found
        return found

    def _check_env_var_set(self, context: EvidenceContext) -> EvidenceResult:
        """Report set/unset status (never values) for up to 5 candidate env var names."""
        candidates: list[str] = []
        for sample in context.samples:
            for tok in _UPPER_SNAKE_RE.findall(sample[:4000]):
                if tok not in candidates:
                    candidates.append(tok)
                    if len(candidates) >= _MAX_ENV_CANDIDATES:
                        break
            if len(candidates) >= _MAX_ENV_CANDIDATES:
                break

        if len(candidates) < _MAX_ENV_CANDIDATES:
            if not self.project_root:
                if any(_PY_FRAME_RE.search(sample[:4000]) for sample in context.samples):
                    self.missing_project_root_skipped = True
            else:
                for name in self._collect_env_names_from_frames(context.samples):
                    if name not in candidates:
                        candidates.append(name)
                        if len(candidates) >= _MAX_ENV_CANDIDATES:
                            break

        if not candidates:
            return EvidenceResult(
                check_id="env_var_set",
                status="unknown",
                text=f"No environment variable names found in samples {_SCOPE_NOW}",
            )

        parts: list[str] = []
        for name in candidates[:_MAX_ENV_CANDIDATES]:
            is_set = bool(self._env.get(name))
            parts.append(f"{name} is {'set' if is_set else 'not set'}")

        joined = "; ".join(parts)
        return EvidenceResult(
            check_id="env_var_set",
            status="neutral",
            text=f"{joined} in Logwatch's environment; your app's may differ {_SCOPE_NOW}",
        )

    def _check_disk_free(self, context: EvidenceContext) -> EvidenceResult:
        """Check free disk space percentage and GB on project_root or DB directory."""
        target = Path(self.project_root) if self.project_root else context.db_dir
        if target is None:
            return EvidenceResult(
                check_id="disk_free",
                status="unknown",
                text=f"No path available for disk space check {_SCOPE_NOW}",
            )
        usage = shutil.disk_usage(str(target))
        if usage.total <= 0:
            return EvidenceResult(
                check_id="disk_free",
                status="unknown",
                text=f"Disk usage reported zero total bytes {_SCOPE_NOW}",
            )
        free_pct = (usage.free / usage.total) * 100.0
        free_gb = usage.free / (1024**3)
        status: Literal["supports", "contradicts"] = "supports" if free_pct < 10.0 else "contradicts"
        return EvidenceResult(
            check_id="disk_free",
            status=status,
            text=f"{free_pct:.1f}% free ({free_gb:.1f} GB) on {target} {_SCOPE_NOW}",
        )

    def _check_memory_pressure(self) -> EvidenceResult:
        """Check whether system virtual memory usage is >= 90%."""
        pct = float(psutil.virtual_memory().percent)
        status: Literal["supports", "contradicts"] = "supports" if pct >= 90.0 else "contradicts"
        return EvidenceResult(
            check_id="memory_pressure",
            status=status,
            text=f"system memory usage is {pct:.1f}% {_SCOPE_NOW}",
        )

    def _check_recent_git_change(self, context: EvidenceContext) -> EvidenceResult:
        """Check commit count and newest short hash/time shortly before first_seen."""
        if not self.project_root:
            self.missing_project_root_skipped = True
            return EvidenceResult(
                check_id="recent_git_change",
                status="unknown",
                text=f"project_root is not set {_SCOPE_GIT}",
            )
        root = Path(self.project_root).resolve()
        root_str = str(root)
        if not root.exists() or not root.is_dir() or root_str.startswith("-"):
            return EvidenceResult(
                check_id="recent_git_change",
                status="unknown",
                text=f"project_root is missing or unsafe for git check {_SCOPE_GIT}",
            )
        if not (root / ".git").exists():
            return EvidenceResult(
                check_id="recent_git_change",
                status="unknown",
                text=f"project_root does not contain .git {_SCOPE_GIT}",
            )

        first_utc = _to_utc(context.first_seen)
        since_str = (first_utc - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        until_str = (first_utc + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        argv = [
            "git",
            "-C",
            root_str,
            "log",
            "--no-merges",
            f"--since={since_str}",
            f"--until={until_str}",
            "--format=%h %cI",
        ]
        git_env = dict(self._env)
        git_env["GIT_OPTIONAL_LOCKS"] = "0"

        proc = self._git_runner(
            argv,
            shell=False,
            timeout=_GIT_TIMEOUT_SECONDS,
            capture_output=True,
            text=True,
            env=git_env,
        )
        if proc.returncode != 0:
            return EvidenceResult(
                check_id="recent_git_change",
                status="unknown",
                text=f"git log returned non-zero status {proc.returncode} {_SCOPE_GIT}",
            )

        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        if not lines:
            return EvidenceResult(
                check_id="recent_git_change",
                status="contradicts",
                text=f"no commits shortly before the first occurrence {_SCOPE_GIT}",
            )

        newest_parts = lines[0].split(maxsplit=2)
        short_hash = newest_parts[0]
        commit_time = newest_parts[1] if len(newest_parts) >= 2 else "unknown time"
        return EvidenceResult(
            check_id="recent_git_change",
            status="supports",
            text=f"{len(lines)} commits shortly before the first occurrence, latest {short_hash} at {commit_time} {_SCOPE_GIT}",
        )

    def run(self, check_id: str, context: EvidenceContext) -> EvidenceResult:
        """Execute one read-only evidence check safely under the total time budget."""
        if not self._settings.evidence_enabled:
            return EvidenceResult(check_id=check_id, status="unknown", text=f"evidence check {check_id} disabled")
        if self._budget_exceeded():
            return EvidenceResult(
                check_id=check_id,
                status="unknown",
                text=f"evidence check {check_id} skipped (time budget exceeded)",
            )

        stale = self._stale_result(check_id, context)
        if stale is not None:
            return stale

        try:
            if check_id in ("port_listening", "port_in_use"):
                return self._check_port(check_id, context)
            if check_id == "env_var_set":
                return self._check_env_var_set(context)
            if check_id == "disk_free":
                return self._check_disk_free(context)
            if check_id == "memory_pressure":
                return self._check_memory_pressure()
            if check_id == "recent_git_change":
                return self._check_recent_git_change(context)
            return EvidenceResult(check_id=check_id, status="unknown", text=f"unknown evidence check {check_id}")
        except Exception as exc:
            return EvidenceResult(
                check_id=check_id,
                status="unknown",
                text=f"evidence check {check_id} failed ({type(exc).__name__})",
            )
