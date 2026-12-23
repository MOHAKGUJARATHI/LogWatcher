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


def _seed_db(db_path: Path) -> None:
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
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
