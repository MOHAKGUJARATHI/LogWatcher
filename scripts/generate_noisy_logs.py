"""Generate noisy sample logs for testing."""

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import random


def generate_logs(lines: int, out_path: Path, seed: int = 42) -> None:
    """Write ``lines`` synthetic log lines (with errors, tracebacks, noise, and fake secrets)."""
    rng = random.Random(seed)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    base_ts = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)

    secret_lines = [
        "2026-12-17T10:01:00Z ERROR Auth handshake failed token=abc123FAKEvalue",
        "2026-12-17T10:02:00Z WARN Notification failed for user alice.bob@example.com",
        "2026-12-17T10:03:00Z ERROR Upstream connection refused from 10.20.30.40",
    ]
    traceback_lines = [
        "ERROR Unhandled worker exception",
        "Traceback (most recent call last):",
        '  File "src/worker.py", line 42, in process_job',
        "    return int(payload)",
        "ValueError: invalid literal for int() with base 10: 'bad'",
    ]

    output: list[str] = []
    idx = 0

    # Reserve room for 3 secret lines and 1 traceback block (5 lines) when lines >= 8
    reserved = (len(secret_lines) + len(traceback_lines)) if lines >= 8 else 0
    target_regular = max(0, lines - reserved)

    while len(output) < target_regular:
        ts_str = (base_ts + timedelta(seconds=idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
        idx += 1
        pick = rng.random()

        if pick < 0.25:
            ms = rng.randint(1500, 5000)
            uid = rng.randint(100, 9999)
            output.append(f"{ts_str} ERROR DB timeout after {ms}ms for user {uid}")
        elif pick < 0.45:
            code = rng.choice([502, 503, 504])
            ms = rng.randint(100, 2000)
            output.append(f"{ts_str} ERROR Upstream returned HTTP {code} in {ms}ms")
        elif pick < 0.55:
            pct = rng.randint(80, 99)
            output.append(f"{ts_str} WARN Disk usage reached {pct}% on /var/log/app")
        elif pick < 0.62:
            ms = rng.randint(250, 900)
            rows = rng.randint(10, 500)
            output.append(f"{ts_str} WARN Slow query took {ms}ms scanning {rows} rows")
        elif pick < 0.68:
            attempt = rng.randint(1, 5)
            output.append(f"{ts_str} WARN Retrying Redis connection attempt {attempt}")
        elif pick < 0.72:
            worker = rng.randint(1, 16)
            output.append(f"{ts_str} CRITICAL Worker {worker} out of memory")
        elif pick < 0.76:
            job = rng.randint(1000, 9999)
            output.append(f"{ts_str} ERROR Failed to parse job {job}")
        elif pick < 0.85:
            uid = rng.randint(1, 5000)
            ms = rng.randint(2, 40)
            output.append(f"{ts_str} INFO Request completed for user {uid} in {ms}ms")
        elif pick < 0.93:
            key = rng.randint(1, 200)
            output.append(f"{ts_str} INFO Cache hit for session {key}")
        else:
            lag = rng.randint(0, 5)
            output.append(f"{ts_str} INFO Heartbeat OK queue_depth={lag}")

    if lines >= 8:
        ts_str = (base_ts + timedelta(seconds=idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
        tb_with_ts = [f"{ts_str} {traceback_lines[0]}", *traceback_lines[1:]]
        insert_pos = len(output) // 2
        output = output[:insert_pos] + secret_lines + tb_with_ts + output[insert_pos:]

    out_path.write_text("\n".join(output[:lines]) + "\n", encoding="utf-8")


def main() -> None:
    """Parse CLI flags and generate a noisy log file."""
    parser = argparse.ArgumentParser(description="Generate noisy sample log files.")
    parser.add_argument("--lines", type=int, default=10000, help="Number of lines to generate.")
    parser.add_argument("--out", type=Path, default=Path("demo/noisy.log"), help="Output file path.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed.")
    args = parser.parse_args()
    generate_logs(lines=args.lines, out_path=args.out, seed=args.seed)


if __name__ == "__main__":
    main()
