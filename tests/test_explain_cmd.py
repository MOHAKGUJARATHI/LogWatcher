"""Tests for `logwatch explain`, `report --id` hint, and read-only safety."""

from datetime import datetime, timezone
import json
from pathlib import Path

import psutil
import pytest
from typer.testing import CliRunner
import yaml

from logwatch.cli import app
from logwatch.config import Settings
from logwatch.explain import evidence as evidence_mod
from logwatch.explain.explainer import explain_template
from logwatch.explain.rules import load_default_kb
from logwatch.store.db import Store

runner = CliRunner()


def _write_cfg(
    tmp_path: Path, db_path: Path, name: str = "config.yaml", **extra: object
) -> Path:
    cfg = tmp_path / name
    data: dict[str, object] = {"db_path": str(db_path), **extra}
    cfg.write_text(yaml.safe_dump(data), encoding="utf-8")
    return cfg


_FIXED_NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)


def _seed_db(db_path: Path) -> None:
    now = _FIXED_NOW
    with Store(db_path, clock=lambda: now) as store:
        store.record_event(
            1,
            "Connection refused 127.0.0.1:<NUM>",
            "ERROR",
            now,
            "ConnectionRefusedError: ECONNREFUSED 127.0.0.1:8765",
        )
        store.record_event(
            2,
            "[bold red]boom[/] \x1b[31mERROR ECONNREFUSED",
            "ERROR",
            now,
            "[bold red]boom[/] \x1b[31mECONNREFUSED 127.0.0.1:9000",
        )
        store.commit()


def test_explain_text_json_and_report_hint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify explain text output, --json equality, footer, and report --id hint."""
    monkeypatch.setattr(Store, "now_utc", lambda self: _FIXED_NOW)
    db_path = tmp_path / "explain.db"
    _seed_db(db_path)
    cfg = _write_cfg(tmp_path, db_path)
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])

    res = runner.invoke(app, ["explain", "1", "--config", str(cfg)])
    assert res.exit_code == 0, res.output
    assert "Hypotheses" in res.output
    assert "Target service is not running or crashed" in res.output
    assert "What I could not see:" in res.output
    assert "Matched rules:" in res.output
    assert "Evidence checked " in res.output
    assert "Checks describe THIS machine only." in res.output

    res_json = runner.invoke(app, ["explain", "1", "--config", str(cfg), "--json"])
    assert res_json.exit_code == 0, res_json.output
    parsed = json.loads(res_json.output)
    assert parsed["template_id"] == 1
    assert parsed["schema_version"] == 2
    assert parsed["confidence"] == "high"
    assert "evidence_checked_at" in parsed

    # --no-evidence JSON matches explain_template(..., cache=False, evidence=None).to_dict()
    res_no_ev_json = runner.invoke(
        app, ["explain", "1", "--config", str(cfg), "--no-evidence", "--json"]
    )
    assert res_no_ev_json.exit_code == 0, res_no_ev_json.output
    kb = load_default_kb(Settings())
    with Store.open_existing(db_path, read_only=True) as store:
        expected = explain_template(store, kb, 1, cache=False, evidence=None)
        assert expected is not None
        assert json.loads(res_no_ev_json.output) == expected.to_dict()
        # Read-only explain must never write explanation_json
        assert store.get_explanation(1) is None

    res_report = runner.invoke(app, ["report", "--id", "1", "--config", str(cfg)])
    assert res_report.exit_code == 0, res_report.output
    assert "Explain: logwatch explain 1" in res_report.output


def test_explain_no_evidence_skips_runner_and_footer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify --no-evidence omits footer and makes zero evidence check calls."""
    db_path = tmp_path / "no_ev.db"
    _seed_db(db_path)
    cfg = _write_cfg(tmp_path, db_path)

    calls: list[str] = []

    def spy_run(self, check_id: str, context):  # type: ignore[no-untyped-def]
        calls.append(check_id)
        raise AssertionError("EvidenceRunner.run should not be called")

    monkeypatch.setattr(evidence_mod.EvidenceRunner, "run", spy_run)

    res = runner.invoke(app, ["explain", "1", "--config", str(cfg), "--no-evidence"])
    assert res.exit_code == 0, res.output
    assert calls == []
    assert "Evidence checked" not in res.output
    assert "Checks describe THIS machine only." not in res.output
    assert "Local checks could not run" not in res.output
    assert "No local checks apply to this error." not in res.output


def test_explain_four_footer_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify all 4 footer states and that evidence_checked_at is set only on real results."""
    monkeypatch.setattr(Store, "now_utc", lambda self: _FIXED_NOW)
    now = _FIXED_NOW
    db_path = tmp_path / "footers.db"
    with Store(db_path, clock=lambda: now) as store:
        # 1: has port_listening check
        store.record_event(
            1,
            "Connection refused 127.0.0.1:<NUM>",
            "ERROR",
            now,
            "ConnectionRefusedError: ECONNREFUSED 127.0.0.1:8765",
        )
        # 2: matches dns_failure (no evidence_checks)
        store.record_event(
            2,
            "getaddrinfo failed",
            "ERROR",
            now,
            "socket.gaierror: getaddrinfo failed for example.invalid",
        )
        store.commit()

    cfg = _write_cfg(tmp_path, db_path)

    # State 1: at least one real result -> "Evidence checked ..."
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [])
    r_checked = runner.invoke(app, ["explain", "1", "--config", str(cfg)])
    assert r_checked.exit_code == 0, r_checked.output
    assert "Evidence checked " in r_checked.output
    assert "Checks describe THIS machine only." in r_checked.output
    r_checked_json = runner.invoke(app, ["explain", "1", "--config", str(cfg), "--json"])
    assert "evidence_checked_at" in json.loads(r_checked_json.output)

    # State 2: checks attempted, every one returned unknown -> "Local checks could not run"
    def raise_denied(kind: str = "inet"):
        raise psutil.AccessDenied(pid=0)

    monkeypatch.setattr(psutil, "net_connections", raise_denied)
    r_unknown = runner.invoke(app, ["explain", "1", "--config", str(cfg)])
    assert r_unknown.exit_code == 0, r_unknown.output
    assert "Local checks could not run (see 'What I could not see')." in r_unknown.output
    assert "Evidence checked" not in r_unknown.output
    r_unknown_json = runner.invoke(app, ["explain", "1", "--config", str(cfg), "--json"])
    assert "evidence_checked_at" not in json.loads(r_unknown_json.output)

    # State 3: no check applies to matched rule -> "No local checks apply to this error."
    r_none = runner.invoke(app, ["explain", "2", "--config", str(cfg)])
    assert r_none.exit_code == 0, r_none.output
    assert "No local checks apply to this error." in r_none.output
    assert "Evidence checked" not in r_none.output
    r_none_json = runner.invoke(app, ["explain", "2", "--config", str(cfg), "--json"])
    assert "evidence_checked_at" not in json.loads(r_none_json.output)

    # State 4: evidence disabled (--no-evidence and evidence_enabled: false) -> no footer
    r_off = runner.invoke(app, ["explain", "1", "--config", str(cfg), "--no-evidence"])
    assert r_off.exit_code == 0, r_off.output
    for phrase in (
        "Evidence checked",
        "Local checks could not run",
        "No local checks apply to this error.",
    ):
        assert phrase not in r_off.output

    cfg_off = _write_cfg(tmp_path, db_path, name="off.yaml", evidence_enabled=False)
    r_cfg_off = runner.invoke(app, ["explain", "1", "--config", str(cfg_off)])
    assert r_cfg_off.exit_code == 0, r_cfg_off.output
    for phrase in (
        "Evidence checked",
        "Local checks could not run",
        "No local checks apply to this error.",
    ):
        assert phrase not in r_cfg_off.output


def test_explain_errors_and_terminal_escaping(tmp_path: Path) -> None:
    """Verify unknown id, missing DB, missing extra_kb_path, and literal escaping."""
    missing_db = tmp_path / "missing.db"
    missing_cfg = _write_cfg(tmp_path, missing_db)
    r_missing = runner.invoke(app, ["explain", "1", "--config", str(missing_cfg)])
    assert r_missing.exit_code == 1
    assert "No database yet. Run: logwatch watch <file>" in r_missing.output
    assert "Traceback" not in r_missing.output

    db_path = tmp_path / "esc.db"
    _seed_db(db_path)
    cfg = _write_cfg(tmp_path, db_path)

    r_unknown = runner.invoke(app, ["explain", "999", "--config", str(cfg)])
    assert r_unknown.exit_code == 1
    assert "Template 999 not found" in r_unknown.output

    bad_kb_cfg = _write_cfg(
        tmp_path, db_path, name="bad_kb.yaml", extra_kb_path=str(tmp_path / "no_such_kb.yaml")
    )
    r_bad_kb = runner.invoke(app, ["explain", "1", "--config", str(bad_kb_cfg)])
    assert r_bad_kb.exit_code == 1
    assert "Cannot read extra knowledge base" in r_bad_kb.output
    assert "Traceback" not in r_bad_kb.output

    r_esc = runner.invoke(app, ["explain", "2", "--config", str(cfg), "--no-evidence"])
    assert r_esc.exit_code == 0, r_esc.output
    assert "[bold red]boom[/]" in r_esc.output
    assert "\x1b" not in r_esc.output


class _RecordingNotifier:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []

    def notify(self, title: str, message: str, severity: str) -> None:
        self.calls.append((title, message, severity))


def test_alert_possible_cause_confidence_and_truncation() -> None:
    """Verify Possible cause wording, confidence gating, and suffix-preserving truncation."""
    from logwatch.alerts.bundler import Bundler
    from logwatch.alerts.desktop import MAX_MESSAGE_LEN
    from logwatch.pipeline.detector import Detection

    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    t = {"v": 0.0}
    notifier = _RecordingNotifier()
    bundler = Bundler(notifier, Settings(bundle_window_seconds=1.0), clock=lambda: t["v"])

    # Medium confidence -> shows "Possible cause:", never "Likely:"
    bundler.submit(
        Detection(
            kind="new",
            template_id=12,
            template="Connection refused",
            level="ERROR",
            severity="medium",
            ts=now,
            detail={"top_cause": "Service is down", "confidence": "medium"},
        )
    )
    t["v"] += 1.0
    bundler.flush_due()
    msg_med = notifier.calls[-1][1]
    assert "Possible cause: Service is down" in msg_med
    assert "Likely:" not in msg_med
    assert msg_med.endswith(". Run: logwatch explain 12")

    # Low confidence -> omits Possible cause
    bundler.submit(
        Detection(
            kind="new",
            template_id=13,
            template="Mystery error",
            level="ERROR",
            severity="medium",
            ts=now,
            detail={"top_cause": "Weak guess", "confidence": "low"},
        )
    )
    t["v"] += 1.0
    bundler.flush_due()
    msg_low = notifier.calls[-1][1]
    assert "Possible cause:" not in msg_low
    assert msg_low.endswith(". Run: logwatch explain 13")

    # Long template + long cause -> total <= 256 and suffix NEVER cut off
    bundler.submit(
        Detection(
            kind="new",
            template_id=4567,
            template="T" * 200,
            level="ERROR",
            severity="medium",
            ts=now,
            detail={"top_cause": "C" * 200, "confidence": "high"},
        )
    )
    t["v"] += 1.0
    bundler.flush_due()
    msg_long = notifier.calls[-1][1]
    assert len(msg_long) <= MAX_MESSAGE_LEN
    assert "Possible cause:" in msg_long
    assert msg_long.endswith(". Run: logwatch explain 4567")


def test_handle_outcomes_enriches_caches_and_isolates_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify watch/run enrichment writes cache on tick and logs explanation failures."""
    from logwatch.alerts.bundler import Bundler
    from logwatch.cli import _handle_outcomes
    from logwatch.models import LogEvent
    from logwatch.pipeline.detector import Detector
    from logwatch.pipeline.miner import TemplateMiner
    from logwatch.pipeline.multiline import MultilineJoiner
    from logwatch.pipeline.runner import Pipeline

    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    t = {"v": 0.0}
    db_path = tmp_path / "enrich.db"
    settings = Settings(db_path=str(db_path), commit_interval_seconds=1.0, bundle_window_seconds=1.0)
    kb = load_default_kb(settings)
    notifier = _RecordingNotifier()
    bundler = Bundler(notifier, settings, clock=lambda: t["v"])

    with Store(db_path, clock=lambda: now) as store:
        miner = TemplateMiner()
        joiner = MultilineJoiner(clock=lambda: t["v"])
        pipeline = Pipeline(store, miner, joiner, settings, clock=lambda: t["v"])
        detector = Detector(store, settings)

        ev = LogEvent(
            timestamp=now,
            level="ERROR",
            message="ConnectionRefusedError: ECONNREFUSED 127.0.0.1:5432",
            source="test",
        )
        # Flush the pending event via MultilineJoiner idle timeout (no commit yet)
        pipeline.process(ev)
        t["v"] += 2.5
        outcomes = pipeline.process(
            LogEvent(timestamp=now, level="INFO", message="flusher", source="test")
        )
        _handle_outcomes(detector, bundler, outcomes, store=store, kb=kb, pipeline=pipeline)
        t["v"] += 1.0
        bundler.flush_due()
        assert notifier.calls
        assert "Possible cause:" in notifier.calls[-1][1]
        assert "Run: logwatch explain" in notifier.calls[-1][1]

        # Normal tick commits the cached explanation row
        pipeline.tick()
        with Store.open_existing(db_path, read_only=True) as reader:
            cached = reader.get_explanation(outcomes[0].cluster_id)
            assert cached is not None
            assert json.loads(cached)["template_id"] == outcomes[0].cluster_id

        # Failing explain_template increments pipeline.errors, logs to stderr, continues loop
        import logwatch.cli as cli_mod

        def boom(*args, **kwargs):
            raise RuntimeError("kb exploded")

        monkeypatch.setattr(cli_mod, "explain_template", boom)
        ev2 = LogEvent(
            timestamp=now,
            level="ERROR",
            message="PermissionError: access denied to /var/run/secret",
            source="test",
        )
        pipeline.process(ev2)
        outcomes2 = pipeline.process(
            LogEvent(timestamp=now, level="INFO", message="flusher2", source="test")
        )
        _handle_outcomes(detector, bundler, outcomes2, store=store, kb=kb, pipeline=pipeline)
        assert pipeline.errors == 1
        assert "kb exploded" in capsys.readouterr().err
        t["v"] += 1.0
        bundler.flush_due()
        assert len(notifier.calls) == 2
        assert "Possible cause:" not in notifier.calls[-1][1]


def test_ignore_patterns_validation_redaction_and_truncation(tmp_path: Path) -> None:
    """Verify ignore_patterns validate safely, run post-redaction, and stop at 2000 chars."""
    from logwatch.config import ConfigError, load_config
    from logwatch.models import LogEvent
    from logwatch.pipeline.miner import TemplateMiner
    from logwatch.pipeline.multiline import MultilineJoiner
    from logwatch.pipeline.runner import Pipeline

    import re

    # Invalid / unsafe regex -> ConfigError naming the pattern
    for bad_pat in (r"(a+)+", r"[unclosed", "a" * 201):
        cfg = tmp_path / "bad_ignore.yaml"
        cfg.write_text(
            yaml.safe_dump({"ignore_patterns": [bad_pat]}), encoding="utf-8"
        )
        with pytest.raises(ConfigError, match=re.escape(bad_pat[:10])):
            load_config(cfg)

    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    db_path = tmp_path / "ignore.db"
    settings = Settings(
        db_path=str(db_path),
        ignore_patterns=[
            r"healthcheck ok",
            r"supersecret99",
            r"TAIL_MARKER",
        ],
    )
    with Store(db_path, clock=lambda: now) as store:
        miner = TemplateMiner()
        joiner = MultilineJoiner(clock=lambda: 0.0)
        pipeline = Pipeline(store, miner, joiner, settings, clock=lambda: 0.0)

        events = [
            # Matches ignore pattern -> dropped
            LogEvent(timestamp=now, level=None, message="ERROR healthcheck ok retry", source="t"),
            # Raw secret is redacted BEFORE ignore matching -> NOT ignored
            LogEvent(timestamp=now, level=None, message="ERROR login failed password=supersecret99", source="t"),
            # Marker only appears past char 2000 -> NOT ignored
            LogEvent(timestamp=now, level=None, message="ERROR " + ("x" * 2050) + " TAIL_MARKER", source="t"),
        ]
        outcomes = []
        for ev in events:
            outcomes.extend(pipeline.process(ev))
        outcomes.extend(pipeline.close())

        assert pipeline.ignored == 1
        assert len(outcomes) == 2
        assert len(store.list_templates()) == 2
        assert miner.mine("healthcheck ok retry").is_new is True


