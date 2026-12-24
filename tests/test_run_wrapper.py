"""Unit and integration tests for CommandWrapper and `logwatch run`."""

from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import threading
import time

import psutil
import pytest
from typer.testing import CliRunner

from logwatch.cli import app, run_command_wrapper
from logwatch.sources.command_wrapper import CommandWrapper
from logwatch.store.db import Store

runner = CliRunner()


class _BytesSink:
    """Thread-safe in-memory binary stream mimicking stdout/stderr.buffer."""

    def __init__(self) -> None:
        self._buf = io.BytesIO()
        self._lock = threading.Lock()

    def write(self, data: bytes) -> int:
        with self._lock:
            return self._buf.write(data)

    def flush(self) -> None:
        pass

    def getvalue(self) -> bytes:
        with self._lock:
            return self._buf.getvalue()


class _BrokenSink:
    """Binary stream that always raises BrokenPipeError on write."""

    def write(self, _data: bytes) -> int:
        raise BrokenPipeError("broken pipe")

    def flush(self) -> None:
        raise BrokenPipeError("broken pipe")


def _write_cfg(tmp_path: Path, db_path: Path, extra: str = "") -> Path:
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        f"db_path: {str(db_path)!r}\n"
        "notify_enabled: false\n"
        "poll_interval_seconds: 0.1\n"
        + extra,
        encoding="utf-8",
    )
    return cfg


def test_passthrough_order_and_exit_codes(tmp_path: Path) -> None:
    """Verify stdout/stderr passthrough preserves order per stream and exit codes 0 and 3."""
    db_path = tmp_path / "pass.db"
    cfg = _write_cfg(tmp_path, db_path)
    out_sink = _BytesSink()
    err_sink = _BytesSink()

    script = (
        "import sys;"
        "sys.stdout.write('out-1\\nout-2\\n');"
        "sys.stderr.write('err-1\\nerr-2\\n');"
        "sys.exit(0)"
    )
    code0 = run_command_wrapper(
        [sys.executable, "-c", script],
        config=cfg,
        no_notify=True,
        stdout_buf=out_sink,
        stderr_buf=err_sink,
    )
    assert code0 == 0
    assert out_sink.getvalue().replace(b"\r\n", b"\n") == b"out-1\nout-2\n"
    assert err_sink.getvalue().replace(b"\r\n", b"\n") == b"err-1\nerr-2\n"

    code3 = run_command_wrapper(
        [sys.executable, "-c", "import sys; sys.exit(3)"],
        config=cfg,
        no_notify=True,
        stdout_buf=_BytesSink(),
        stderr_buf=_BytesSink(),
    )
    assert code3 == 3


def test_error_template_traceback_and_secret_redaction(tmp_path: Path) -> None:
    """Verify ERROR template, single-event traceback, secret redaction in output and start event."""
    db_path = tmp_path / "sec.db"
    cfg = _write_cfg(tmp_path, db_path)
    secret_val = "abc123FAKEvalue"
    arg_secret = "hunter22xx"

    script = (
        "import sys\n"
        "print('ERROR boom 42')\n"
        f"print('ERROR leaked token={secret_val}')\n"
        "print('ERROR outer traceback')\n"
        "print('Traceback (most recent call last):')\n"
        "print('  File \"a.py\", line 1, in f')\n"
        "print('ValueError: bad input')\n"
    )
    code = run_command_wrapper(
        [sys.executable, "-c", script, f"password={arg_secret}"],
        config=cfg,
        no_notify=True,
        stdout_buf=_BytesSink(),
        stderr_buf=_BytesSink(),
    )
    assert code == 0

    conn = sqlite3.connect(str(db_path))
    tables = [
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    ]
    all_text: list[str] = []
    for table in tables:
        cols = [
            c[1]
            for c in conn.execute(f"PRAGMA table_info({table})").fetchall()
            if "TEXT" in str(c[2]).upper()
        ]
        if not cols:
            continue
        for row in conn.execute(f"SELECT {', '.join(cols)} FROM {table}").fetchall():
            for val in row:
                if val is not None:
                    all_text.append(str(val))
    templates = [r[0] for r in conn.execute("SELECT template FROM templates").fetchall()]
    events = [r[0] for r in conn.execute("SELECT detail FROM events").fetchall()]
    conn.close()

    joined = "\n".join(all_text)
    assert secret_val not in joined
    assert arg_secret not in joined
    assert any("boom <NUM>" in t for t in templates)
    assert any("ValueError: bad input" in t for t in templates)
    assert not any('File "a.py"' in t for t in templates)
    assert any("<REDACTED:secret>" in d for d in events)


def test_command_not_found_exits_127(tmp_path: Path) -> None:
    """Verify missing executable prints a one-line message and exits 127 without traceback."""
    db_path = tmp_path / "missing_cmd.db"
    cfg = _write_cfg(tmp_path, db_path)
    res = runner.invoke(
        app,
        ["run", "--no-notify", "--config", str(cfg), "--", "nonexistent_logwatch_cmd_xyz"],
    )
    assert res.exit_code == 127
    assert "Command not found" in res.output
    assert "Traceback" not in res.output


def test_cr_progress_and_unterminated_final_line_passthrough_and_analyzed(tmp_path: Path) -> None:
    """Verify \\r progress and final line without newline pass through byte-for-byte and get analyzed."""
    db_path = tmp_path / "cr.db"
    cfg = _write_cfg(tmp_path, db_path)
    out_sink = _BytesSink()

    payload = b"step 1\rstep 2\rERROR final-no-newline"
    script = f"import sys; sys.stdout.buffer.write({payload!r}); sys.stdout.buffer.flush()"
    code = run_command_wrapper(
        [sys.executable, "-c", script],
        config=cfg,
        no_notify=True,
        stdout_buf=out_sink,
        stderr_buf=_BytesSink(),
    )
    assert code == 0
    assert out_sink.getvalue() == payload

    with Store.open_existing(db_path, read_only=True) as store:
        templates = [r["template"] for r in store.list_templates()]
    assert any("final-no-newline" in t for t in templates)


def test_broken_stdout_continues_analysis(tmp_path: Path) -> None:
    """Verify BrokenPipeError on stdout passthrough stops passthrough silently and keeps analyzing."""
    db_path = tmp_path / "broken.db"
    cfg = _write_cfg(tmp_path, db_path)

    code = run_command_wrapper(
        [sys.executable, "-c", "print('ERROR after broken pipe')"],
        config=cfg,
        no_notify=True,
        stdout_buf=_BrokenSink(),
        stderr_buf=_BytesSink(),
    )
    assert code == 0
    with Store.open_existing(db_path, read_only=True) as store:
        templates = [r["template"] for r in store.list_templates()]
    assert any("after broken pipe" in t for t in templates)


def test_100kib_line_passthrough_full_and_analysis_capped_at_64kib(tmp_path: Path) -> None:
    """Verify 100 KiB single line passes through in full while analysis truncates to 64 KiB."""
    big_bytes = b"ERROR " + (b"A" * 102_400) + b"\n"
    out_sink = _BytesSink()
    script = "import sys; sys.stdout.buffer.write(b'ERROR ' + b'A' * 102400 + b'\\n')"

    wrapper = CommandWrapper(
        [sys.executable, "-c", script],
        queue_size=100,
        max_lines_per_second=1000,
        stdout_buf=out_sink,
        stderr_buf=_BytesSink(),
    )
    events = list(wrapper.read())
    wrapper.close()

    assert out_sink.getvalue().replace(b"\r\n", b"\n") == big_bytes
    assert len(events) == 1
    assert len(events[0].message.encode("utf-8")) == 65_536


def test_flood_100k_lines_bounded_and_fast(tmp_path: Path) -> None:
    """Verify 100,000-line flood finishes within 20 s with bounded queue and dropped > 0."""
    script = "import sys; w = sys.stdout.write\nfor i in range(100000):\n    w(f'ERROR flood {i}\\n')"
    t0 = time.monotonic()
    wrapper = CommandWrapper(
        [sys.executable, "-c", script],
        queue_size=1000,
        max_lines_per_second=5000,
        stdout_buf=io.BytesIO(),
        stderr_buf=io.BytesIO(),
        reader_join_timeout=0.3,
    )
    for _ in wrapper.read():
        pass
    elapsed = time.monotonic() - t0
    stats = wrapper.stats()
    wrapper.close()

    assert elapsed < 20.0
    assert stats["max_qsize"] <= 1000
    assert (stats["queue_full"] + stats["rate_limit"] + stats["low_priority"]) > 0


def test_lock_refused_while_active_and_released_on_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify run refuses a live watch lock and removes its own lock after child exits."""
    db_path = tmp_path / "lock.db"
    cfg = _write_cfg(tmp_path, db_path)
    lock_path = tmp_path / "watch.lock.json"
    fixed_now = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)

    class _FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):  # type: ignore[override]
            return fixed_now if tz is None else fixed_now.astimezone(tz)

    monkeypatch.setattr("logwatch.cli.datetime", _FrozenDateTime)
    now_iso = fixed_now.isoformat()
    lock_path.write_text(
        json.dumps({"pid": 7777, "file": "x.log", "started_at": now_iso, "updated_at": now_iso}),
        encoding="utf-8",
    )
    monkeypatch.setattr("logwatch.cli.psutil.pid_exists", lambda pid: pid == 7777)

    res = runner.invoke(
        app,
        ["run", "--no-notify", "--config", str(cfg), "--", sys.executable, "-c", "pass"],
    )
    assert res.exit_code == 1
    assert "Another watcher (pid 7777) is using this database" in res.output
    assert lock_path.exists()

    monkeypatch.setattr("logwatch.cli.psutil.pid_exists", lambda _pid: False)
    code = run_command_wrapper(
        [sys.executable, "-c", "pass"],
        config=cfg,
        no_notify=True,
        stdout_buf=_BytesSink(),
        stderr_buf=_BytesSink(),
    )
    assert code == 0
    assert not lock_path.exists()


def test_stop_event_terminates_child_and_grandchild_and_returns_130(tmp_path: Path) -> None:
    """Verify injectable stop_event kills both child and grandchild and returns 130."""
    db_path = tmp_path / "tree.db"
    pid_file = tmp_path / "grandchild.pid"
    cfg = _write_cfg(tmp_path, db_path)
    stop_event = threading.Event()

    script = (
        "import subprocess, sys, time\n"
        "from pathlib import Path\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        f"Path({str(pid_file)!r}).write_text(str(gc.pid), encoding='utf-8')\n"
        "time.sleep(30)\n"
    )

    def trigger_stop() -> None:
        deadline = time.monotonic() + 5.0
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        stop_event.set()

    stopper = threading.Thread(target=trigger_stop, daemon=True)
    stopper.start()
    code = run_command_wrapper(
        [sys.executable, "-c", script],
        config=cfg,
        no_notify=True,
        stop_event=stop_event,
        stdout_buf=_BytesSink(),
        stderr_buf=_BytesSink(),
        child_wait_timeout=0.3,
        terminate_wait_timeout=0.3,
        kill_wait_timeout=0.3,
        reader_join_timeout=0.3,
    )
    stopper.join(timeout=2.0)

    assert code == 130
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert not psutil.pid_exists(grandchild_pid)


def test_grandchild_holding_stdout_does_not_hang_shutdown(tmp_path: Path) -> None:
    """Verify shutdown returns within ~4 s when a grandchild keeps stdout open."""
    db_path = tmp_path / "linger.db"
    pid_file = tmp_path / "linger.pid"
    cfg = _write_cfg(tmp_path, db_path)

    script = (
        "import subprocess, sys\n"
        "from pathlib import Path\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'])\n"
        f"Path({str(pid_file)!r}).write_text(str(gc.pid), encoding='utf-8')\n"
    )
    t0 = time.monotonic()
    code = run_command_wrapper(
        [sys.executable, "-c", script],
        config=cfg,
        no_notify=True,
        stdout_buf=_BytesSink(),
        stderr_buf=_BytesSink(),
        child_wait_timeout=0.3,
        terminate_wait_timeout=0.3,
        kill_wait_timeout=0.3,
        reader_join_timeout=0.3,
    )
    elapsed = time.monotonic() - t0

    try:
        assert code == 0
        assert elapsed < 4.5
    finally:
        if pid_file.exists():
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
            try:
                psutil.Process(gc_pid).kill()
            except psutil.Error:
                pass


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd resolution check")
def test_windows_cmd_resolution_via_shutil_which(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify CommandWrapper resolves a .cmd file via shutil.which on Windows."""
    cmd_file = tmp_path / "lw_echo_test.cmd"
    cmd_file.write_text("@echo off\necho ERROR from cmd wrapper\n", encoding="utf-8")
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}")

    out_sink = _BytesSink()
    wrapper = CommandWrapper(["lw_echo_test"], stdout_buf=out_sink, stderr_buf=_BytesSink())
    events = list(wrapper.read())
    wrapper.close()

    assert b"ERROR from cmd wrapper" in out_sink.getvalue()
    assert any("ERROR from cmd wrapper" in e.message for e in events)
