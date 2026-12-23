"""Unit tests for explain.evidence, KB check validation, and explainer integration."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import socket
import subprocess
from types import SimpleNamespace

import psutil
import pytest
import yaml

from logwatch.config import Settings
from logwatch.explain.evidence import EvidenceContext, EvidenceRunner
from logwatch.explain.explainer import explain_template
from logwatch.explain.rules import KnowledgeBase, KnowledgeBaseError
from logwatch.explain.signals import Signals, extract_signals
from logwatch.store.db import Store

KB_PATH = Path("src/logwatch/data/common_errors.yaml")


def _ctx(
    sample: str,
    template: str | None = None,
    first_seen: datetime | None = None,
    last_seen: datetime | None = None,
    now: datetime | None = None,
    db_dir: Path | None = None,
) -> EvidenceContext:
    n = now or datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    fs = first_seen or (n - timedelta(minutes=10))
    ls = last_seen or n
    tpl = template or sample
    return EvidenceContext(
        template=tpl,
        samples=[sample],
        signals=extract_signals(sample),
        first_seen=fs,
        last_seen=ls,
        now=n,
        db_dir=db_dir,
    )


def _fake_conn(port: int, status: str = psutil.CONN_LISTEN, pid: int | None = 1234):
    return SimpleNamespace(status=status, laddr=SimpleNamespace(port=port), pid=pid)


def test_kb_rejects_unknown_evidence_check_id(tmp_path: Path) -> None:
    """Verify KB loader rejects unknown evidence check IDs and names the entry id."""
    kb_file = tmp_path / "bad_kb.yaml"
    kb_file.write_text(
        yaml.safe_dump(
            [
                {
                    "id": "bad_check_rule",
                    "match": "boom",
                    "causes": [
                        {
                            "cause": "Something",
                            "likelihood": "high",
                            "verify": "Check",
                            "evidence_checks": ["delete_everything"],
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(KnowledgeBaseError, match="bad_check_rule"):
        KnowledgeBase.load(kb_file)


def test_port_checks_local_remote_hostname_and_access_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify local/remote/hostname detection, supports/contradicts, and AccessDenied."""
    runner = EvidenceRunner(Settings())
    hostname = socket.gethostname()

    # Remote host or redacted IP -> neutral, never supports/contradicts
    for remote_sample in ("connect ECONNREFUSED api.remote.example:8765", "connect ECONNREFUSED <REDACTED:ip>:8765"):
        res = runner.run("port_listening", _ctx(remote_sample))
        assert res.status == "neutral"
        assert "not this machine" in res.text
        assert res.text.endswith("(checked now, on this machine)")

    # Not listening on localhost, 127.0.0.1, or machine hostname -> port_listening supports, port_in_use contradicts
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])
    for local_sample in (
        "connect ECONNREFUSED localhost:8765",
        "connect ECONNREFUSED 127.0.0.1:8765",
        f"connect ECONNREFUSED {hostname}:8765",
    ):
        r1 = runner.run("port_listening", _ctx(local_sample))
        assert r1.status == "supports"
        assert "8765" in r1.text
        assert r1.text.endswith("(checked now, on this machine)")
        r2 = runner.run("port_in_use", _ctx(local_sample))
        assert r2.status == "contradicts"

    # Listening -> port_listening contradicts, port_in_use supports, includes process NAME only
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [_fake_conn(8765, pid=99)])
    monkeypatch.setattr(
        psutil,
        "Process",
        lambda _pid: SimpleNamespace(name=lambda: "postgres.exe", cmdline=lambda: ["secret-arg"]),
    )
    pl = runner.run("port_listening", _ctx("ECONNREFUSED 127.0.0.1:8765"))
    assert pl.status == "contradicts"
    assert "postgres.exe" in pl.text
    assert "secret-arg" not in pl.text

    piu = runner.run("port_in_use", _ctx("EADDRINUSE 127.0.0.1:8765"))
    assert piu.status == "supports"
    assert "postgres.exe" in piu.text

    # AccessDenied -> unknown
    def raise_denied(kind: str = "inet"):
        raise psutil.AccessDenied(pid=0)

    monkeypatch.setattr(psutil, "net_connections", raise_denied)
    assert runner.run("port_listening", _ctx("ECONNREFUSED 127.0.0.1:8765")).status == "unknown"


def test_env_var_set_never_leaks_value_and_blocks_traversal_and_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify env_var_set is always neutral, never leaks values, and never reads outside root or .env."""
    project_root = tmp_path / "proj"
    project_root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text('x = os.getenv("OUTSIDE_SECRET_VAR")\n', encoding="utf-8")
    dotenv = project_root / ".env"
    dotenv.write_text("DOTENV_VAR=supersecret\n", encoding="utf-8")
    inside = project_root / "app.py"
    inside.write_text('token = os.getenv("INSIDE_API_KEY")\n', encoding="utf-8")

    opened_paths: list[str] = []
    orig_read_text = Path.read_text

    def spy_read_text(self: Path, *args, **kwargs):
        opened_paths.append(str(self))
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", spy_read_text)

    secret_value = "SECRETVALUE123"
    fake_env = {"INSIDE_API_KEY": secret_value, "SAMPLE_KEY": secret_value}
    runner = EvidenceRunner(Settings(project_root=str(project_root)), env=fake_env)

    kb = KnowledgeBase.load(KB_PATH)
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    sample = (
        "HTTP 401 Unauthorized SAMPLE_KEY missing\n"
        f'  File "{outside}", line 1, in f\n'
        '  File "../outside.py", line 1, in g\n'
        f'  File "{dotenv}", line 1, in h\n'
        f'  File "{inside}", line 1, in ok\n'
    )
    with Store(tmp_path / "env.db", clock=lambda: now) as store:
        store.record_event(1, "HTTP <NUM> Unauthorized", "ERROR", now, sample)
        store.commit()
        exp = explain_template(store, kb, 1, cache=True, evidence=runner)
        assert exp is not None
        assert store.get_explanation(1) is None  # never cached when evidence given

        full_json = json.dumps(exp.to_dict())
        assert secret_value not in full_json
        assert "SAMPLE_KEY is set" in full_json
        assert "INSIDE_API_KEY is set" in full_json
        assert "in Logwatch's environment; your app's may differ" in full_json
        assert "OUTSIDE_SECRET_VAR" not in full_json
        assert "DOTENV_VAR" not in full_json
        # env_var_set is neutral and never changes likelihood or promotes confidence to high
        assert exp.hypotheses[0]["likelihood"] == "high"
        assert exp.confidence == "medium"

    assert not any("outside.py" in p for p in opened_paths)
    assert not any(".env" in p for p in opened_paths)


def test_disk_free_and_memory_pressure_and_staleness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify disk_free, memory_pressure, and >60m staleness returning neutral (while git still runs)."""
    proj = tmp_path / "repo"
    proj.mkdir()
    (proj / ".git").mkdir()

    def fake_git(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, stdout="abc1234 2026-12-23T08:50:00Z\n", stderr="")

    runner = EvidenceRunner(Settings(project_root=str(proj)), git_runner=fake_git)

    # Low disk -> supports; ample disk -> contradicts
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: SimpleNamespace(total=100 * 1024**3, free=5 * 1024**3))
    assert runner.run("disk_free", _ctx("ENOSPC")).status == "supports"
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: SimpleNamespace(total=100 * 1024**3, free=50 * 1024**3))
    assert runner.run("disk_free", _ctx("ENOSPC")).status == "contradicts"

    # High mem -> supports; low mem -> contradicts
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(percent=95.0))
    assert runner.run("memory_pressure", _ctx("OOMKilled")).status == "supports"
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(percent=42.0))
    assert runner.run("memory_pressure", _ctx("OOMKilled")).status == "contradicts"

    # Stale last_seen (3 hours ago) -> neutral for 4 point-in-time checks, but git still runs
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    stale_ctx = _ctx("ECONNREFUSED 127.0.0.1:8765", first_seen=now - timedelta(hours=4), last_seen=now - timedelta(hours=3), now=now)
    for cid in ("port_listening", "port_in_use", "disk_free", "memory_pressure"):
        res = runner.run(cid, stale_ctx)
        assert res.status == "neutral"
        assert "3 h ago" in res.text
    git_res = runner.run("recent_git_change", stale_ctx)
    assert git_res.status == "supports"
    assert "abc1234" in git_res.text


def test_recent_git_change_argv_utc_z_hardening_and_timeout(tmp_path: Path) -> None:
    """Verify exact git argv with UTC Z timestamps, no subject/author leak, timeout, and unsafe root."""
    proj = tmp_path / "repo"
    proj.mkdir()
    (proj / ".git").write_text("gitdir: ../.git/worktrees/wt\n", encoding="utf-8")  # worktree file form

    captured: dict = {}

    def fake_git(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout="abc1234 2026-12-23T11:30:00Z SECRET_SUBJECT SECRET_AUTHOR\n999eeee 2026-12-23T11:00:00Z\n",
            stderr="",
        )

    first_seen = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    runner = EvidenceRunner(Settings(project_root=str(proj)), git_runner=fake_git)
    res = runner.run("recent_git_change", _ctx("AttributeError", first_seen=first_seen))

    assert captured["argv"] == [
        "git",
        "-C",
        str(proj.resolve()),
        "log",
        "--no-merges",
        "--since=2026-12-23T10:00:00Z",
        "--until=2026-12-23T12:05:00Z",
        "--format=%h %cI",
    ]
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["env"]["GIT_OPTIONAL_LOCKS"] == "0"
    assert res.status == "supports"
    assert "2 commits" in res.text
    assert "abc1234" in res.text
    assert "SECRET_SUBJECT" not in res.text
    assert "SECRET_AUTHOR" not in res.text
    assert res.text.endswith("(commits around first occurrence)")

    # Timeout -> unknown
    def timeout_git(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 3)

    assert EvidenceRunner(Settings(project_root=str(proj)), git_runner=timeout_git).run(
        "recent_git_change", _ctx("AttributeError", first_seen=first_seen)
    ).status == "unknown"

    # Missing or leading-"-" project_root -> unknown
    assert EvidenceRunner(Settings(project_root=str(tmp_path / "nope"))).run(
        "recent_git_change", _ctx("AttributeError", first_seen=first_seen)
    ).status == "unknown"
    assert EvidenceRunner(Settings(project_root="-malicious")).run(
        "recent_git_change", _ctx("AttributeError", first_seen=first_seen)
    ).status == "unknown"


def test_budget_exceeded_and_likelihood_reordering_and_confidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify time budget skips remaining checks, likelihood reorders, and confidence promotes to high."""
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    ticks = {"t": 0.0}

    def fake_clock() -> float:
        return ticks["t"]

    kb = KnowledgeBase.load(KB_PATH)
    db_path = tmp_path / "reord.db"

    with Store(db_path, clock=lambda: now) as store:
        sample = "ConnectionRefusedError: ECONNREFUSED 127.0.0.1:8765"
        store.record_event(1, "Connection refused 127.0.0.1:<NUM>", "ERROR", now, sample)
        store.commit()

        # Not listening -> port_listening supports -> high likelihood & high confidence
        monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])
        ev_runner = EvidenceRunner(Settings(evidence_timeout_seconds=5.0), clock=fake_clock)
        exp_sup = explain_template(store, kb, 1, cache=True, evidence=ev_runner)
        assert exp_sup is not None
        assert exp_sup.confidence == "high"
        assert exp_sup.hypotheses[0]["likelihood"] == "high"
        assert "Whether the cause is in your environment (not checked yet)" not in exp_sup.what_i_could_not_see
        assert exp_sup.evidence_checked_at == now.isoformat()
        assert store.get_explanation(1) is None

        # Listening -> port_listening contradicts -> lowered to medium, confidence capped at medium
        monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [_fake_conn(8765, pid=1)])
        monkeypatch.setattr(psutil, "Process", lambda _pid: SimpleNamespace(name=lambda: "nginx"))
        exp_con = explain_template(store, kb, 1, cache=True, evidence=ev_runner)
        assert exp_con is not None
        assert exp_con.confidence == "medium"
        target_hyp = next(h for h in exp_con.hypotheses if "not running" in h["cause"])
        assert target_hyp["likelihood"] == "medium"
        assert any(e.startswith("Contradicted:") for e in target_hyp["evidence"])

        # Budget already exceeded -> returns unknown
        ev_runner.reset_budget()
        ticks["t"] = 10.0
        assert ev_runner.run("memory_pressure", _ctx("OOMKilled")).status == "unknown"


def test_missing_project_root_message_only_when_needed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify missing project_root message appears only when a check needed project_root."""
    skipped_msg = "Checks needing a project folder were skipped (set project_root)"
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    kb = KnowledgeBase.load(KB_PATH)
    runner = EvidenceRunner(Settings(project_root=None))
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])

    with Store(tmp_path / "proj_msg.db", clock=lambda: now) as store:
        # 1. ECONNREFUSED (port_listening only) -> must NOT mention missing project_root
        store.record_event(
            1,
            "Connection refused 127.0.0.1:<NUM>",
            "ERROR",
            now,
            "ConnectionRefusedError: ECONNREFUSED 127.0.0.1:8765",
        )
        # 2. HTTP 401 with sample token only (no Python frame) -> must NOT mention missing project_root
        store.record_event(
            2,
            "HTTP <NUM> Unauthorized",
            "ERROR",
            now,
            "HTTP 401 Unauthorized PAYMENT_API_KEY missing",
        )
        # 3. AttributeError (recent_git_change) -> MUST mention missing project_root
        store.record_event(
            3,
            "AttributeError: 'NoneType'",
            "ERROR",
            now,
            "AttributeError: 'NoneType' object has no attribute 'id'",
        )
        # 4. HTTP 401 with Python frame -> MUST mention missing project_root
        store.record_event(
            4,
            "HTTP <NUM> Unauthorized frame",
            "ERROR",
            now,
            'HTTP 401 Unauthorized\n  File "app.py", line 10, in call_api',
        )
        # 5. Unknown error (no match) after a call that set the flag -> must NOT mention it
        store.record_event(
            5,
            "completely unusual custom message",
            "ERROR",
            now,
            "completely unusual custom message",
        )
        store.commit()

        exp_econn = explain_template(store, kb, 1, evidence=runner)
        assert exp_econn is not None
        assert skipped_msg not in exp_econn.what_i_could_not_see

        exp_http_tok = explain_template(store, kb, 2, evidence=runner)
        assert exp_http_tok is not None
        assert skipped_msg not in exp_http_tok.what_i_could_not_see

        exp_git = explain_template(store, kb, 3, evidence=runner)
        assert exp_git is not None
        assert skipped_msg in exp_git.what_i_could_not_see

        exp_frame = explain_template(store, kb, 4, evidence=runner)
        assert exp_frame is not None
        assert skipped_msg in exp_frame.what_i_could_not_see

        exp_unknown = explain_template(store, kb, 5, evidence=runner)
        assert exp_unknown is not None
        assert skipped_msg not in exp_unknown.what_i_could_not_see
