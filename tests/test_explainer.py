"""Unit tests for explain.explainer and Store explanation helpers."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import yaml

from logwatch.explain.explainer import (
    EXPLANATION_SCHEMA_VERSION,
    Explanation,
    explain_template,
)
from logwatch.explain.rules import KnowledgeBase
from logwatch.store.db import Store

KB_PATH = Path("src/logwatch/data/common_errors.yaml")


def _write_kb(tmp_path: Path, data: list[dict]) -> Path:
    path = tmp_path / "kb.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_explanation_schema_round_trip_and_unknown_id(tmp_path: Path) -> None:
    """Verify Explanation JSON round-trip, required PLAN.md fields, and None for unknown id."""
    kb = KnowledgeBase.load(KB_PATH)
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    db_path = tmp_path / "exp.db"

    with Store(db_path, clock=lambda: now) as store:
        assert explain_template(store, kb, 999) is None

        sample = "ConnectionRefusedError: [Errno 111] ECONNREFUSED <REDACTED:ip>:5432"
        store.record_event(1, "Connection refused to <REDACTED:ip>:<NUM>", "CRITICAL", now, sample)
        store.commit()

        exp = explain_template(store, kb, 1)
        store.commit()
        assert exp is not None
        data = exp.to_dict()

        for key in (
            "schema_version",
            "template_id",
            "severity",
            "confidence",
            "hypotheses",
            "what_i_could_not_see",
            "matched_rules",
            "kb_version",
            "signals",
        ):
            assert key in data

        assert data["schema_version"] == 2
        assert data["severity"] == "critical"
        # Rule matching alone never returns "high" even with specificity 3
        assert data["confidence"] == "medium"
        assert "Whether the cause is in your environment (not checked yet)" in data["what_i_could_not_see"]
        assert exp.matched_rules[0]["id"] == "connection_refused"
        assert exp.matched_rules[0]["specificity"] == 3
        assert exp.matched_rules[0]["reasons"]
        assert any("ECONNREFUSED" in r for r in exp.matched_rules[0]["reasons"])
        assert len(exp.hypotheses) <= 5
        for h in exp.hypotheses:
            assert h["evidence"] == []

        round_tripped = Explanation.from_dict(json.loads(json.dumps(data)))
        assert round_tripped.to_dict() == data


def test_no_match_confidence_and_cache_behavior(tmp_path: Path) -> None:
    """Verify no-match path, cache=False on read-only DB, cache hit, and invalidation on KB/schema change."""
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    db_path = tmp_path / "cache.db"
    kb_file = _write_kb(
        tmp_path,
        [
            {
                "id": "r1",
                "match": "custom_boom",
                "causes": [
                    {"cause": "Shared cause", "likelihood": "low", "verify": "v1"},
                    {"cause": "Unique low", "likelihood": "low", "verify": "v2"},
                ],
            },
            {
                "id": "r2",
                "match": "custom_boom",
                "http_status": [503],
                "causes": [
                    {"cause": "Shared cause", "likelihood": "high", "verify": "v-high"},
                ],
            },
            {
                "id": "r3",
                "match": "custom_boom",
                "causes": [{"cause": "Extra cause", "likelihood": "low", "verify": "v3"}],
            },
        ],
    )
    kb1 = KnowledgeBase.load(kb_file)

    with Store(db_path, clock=lambda: now) as store:
        store.record_event(10, "Weird glitch code <NUM>", "WARN", now, "Weird glitch HTTP 418")
        store.record_event(11, "custom_boom happened", "ERROR", now, "custom_boom HTTP 503")
        store.commit()

        no_match = explain_template(store, kb1, 10)
        assert no_match is not None
        assert no_match.hypotheses == []
        assert no_match.confidence == "low"
        assert "No known rule for this error" in no_match.what_i_could_not_see
        assert "Whether the cause is in your environment (not checked yet)" in no_match.what_i_could_not_see
        assert "HTTP status 418" in no_match.signals

        exp1 = explain_template(store, kb1, 11, cache=True)
        assert exp1 is not None
        assert exp1.confidence == "medium"
        assert [r["id"] for r in exp1.matched_rules] == ["r2", "r1", "r3"]
        assert exp1.matched_rules[0]["reasons"]
        shared = next(h for h in exp1.hypotheses if h["cause"] == "Shared cause")
        assert shared["likelihood"] == "high"
        assert shared["evidence"] == []

        # Open a second read-only connection BEFORE commit -> explanation_json is still None
        with Store.open_existing(db_path, read_only=True) as ro:
            assert ro.get_explanation(11) is None
            ro_exp = explain_template(ro, kb1, 11, cache=False)
            assert ro_exp is not None
            assert ro_exp.matched_rules == exp1.matched_rules

        store.commit()

        with Store.open_existing(db_path, read_only=False) as s2:
            cached = explain_template(s2, kb1, 11, cache=True)
            assert cached is not None
            assert cached.kb_version == kb1.version
            assert cached.schema_version == EXPLANATION_SCHEMA_VERSION

            # Change KB -> cache miss recomputes with new kb_version
            _write_kb(
                tmp_path,
                [
                    {
                        "id": "r_new",
                        "match": "custom_boom",
                        "causes": [{"cause": "New cause", "likelihood": "high", "verify": "check"}],
                    }
                ],
            )
            kb2 = KnowledgeBase.load(kb_file)
            refreshed = explain_template(s2, kb2, 11, cache=True)
            s2.commit()
            assert refreshed is not None
            assert refreshed.kb_version == kb2.version
            assert refreshed.confidence == "low"
            assert refreshed.matched_rules[0]["id"] == "r_new"
            assert refreshed.matched_rules[0]["specificity"] == 1
            assert refreshed.matched_rules[0]["reasons"]


def test_old_or_missing_schema_version_triggers_cache_miss(tmp_path: Path) -> None:
    """Verify cached JSON with missing or old schema_version is ignored and recomputed."""
    kb = KnowledgeBase.load(KB_PATH)
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    db_path = tmp_path / "old_schema.db"
    template_text = "Upstream returned HTTP <NUM>"
    template_hash = hashlib.sha256(template_text.encode("utf-8")).hexdigest()

    with Store(db_path, clock=lambda: now) as store:
        store.record_event(1, template_text, "ERROR", now, "Upstream returned HTTP 401 Unauthorized")
        # Seed a stale schema v1 cache entry (no schema_version) matching kb_version and template_hash
        stale_payload = {
            "template_id": 1,
            "severity": "medium",
            "confidence": "high",
            "hypotheses": [{"cause": "STALE", "likelihood": "high", "evidence": ["old"], "how_to_verify": "old"}],
            "what_i_could_not_see": [],
            "matched_rules": [{"id": "http_auth", "specificity": 2}],
            "kb_version": kb.version,
            "signals": [],
            "template_hash": template_hash,
        }
        store.set_explanation(1, json.dumps(stale_payload))
        store.commit()

        recomputed = explain_template(store, kb, 1, cache=True)
        store.commit()
        assert recomputed is not None
        assert recomputed.schema_version == 2
        assert recomputed.confidence == "medium"
        assert recomputed.hypotheses[0]["cause"] != "STALE"
        assert recomputed.hypotheses[0]["evidence"] == []
        assert "reasons" in recomputed.matched_rules[0]

        # Also test explicit wrong schema_version (e.g. 1)
        wrong_ver = dict(stale_payload, schema_version=1)
        store.set_explanation(1, json.dumps(wrong_ver))
        store.commit()
        recomputed2 = explain_template(store, kb, 1, cache=True)
        assert recomputed2 is not None
        assert recomputed2.schema_version == 2
        assert recomputed2.hypotheses[0]["cause"] != "STALE"


def test_matched_rule_reasons_grounded_and_hypothesis_evidence_empty(tmp_path: Path) -> None:
    """Verify rule-match reasons live in matched_rules and hypothesis evidence stays empty."""
    kb = KnowledgeBase.load(KB_PATH)
    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    sample = "Upstream returned HTTP 401 Unauthorized"
    with Store(tmp_path / "ev.db", clock=lambda: now) as store:
        store.record_event(1, "Upstream returned HTTP <NUM>", "ERROR", now, sample)
        store.commit()
        exp = explain_template(store, kb, 1)
        assert exp is not None
        assert exp.severity == "medium"
        assert exp.confidence == "medium"
        assert any("401" in reason for reason in exp.matched_rules[0]["reasons"])
        for hyp in exp.hypotheses:
            assert hyp["evidence"] == []
