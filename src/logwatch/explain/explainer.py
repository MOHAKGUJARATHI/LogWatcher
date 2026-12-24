"""Rule-based explanation builder with optional DB caching and evidence checks."""

from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
from typing import Any, Literal

from logwatch.explain.evidence import EvidenceContext, EvidenceRunner
from logwatch.explain.rules import KnowledgeBase, RuleMatch
from logwatch.explain.signals import Signals, merge_signals
from logwatch.pipeline.detector import _severity_for_level
from logwatch.store.db import Store

EXPLANATION_SCHEMA_VERSION = 2
MAX_RULE_ONLY_CONFIDENCE: Literal["low", "medium", "high"] = "medium"

_CONFIDENCE_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2}
_LIKELIHOOD_ORDER: list[str] = ["low", "medium", "high"]
_LIKELIHOOD_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
_ENV_NOT_CHECKED = "Whether the cause is in your environment (not checked yet)"
_PROJECT_ROOT_SKIPPED = "Checks needing a project folder were skipped (set project_root)"
_MAX_HYPOTHESES = 5
_MAX_MATCHED_RULES = 5


@dataclass(slots=True)
class Explanation:
    """Structured explanation matching ``docs/PLAN.md`` output format."""

    template_id: int
    severity: str
    confidence: Literal["low", "medium", "high"]
    hypotheses: list[dict[str, Any]]
    what_i_could_not_see: list[str]
    matched_rules: list[dict[str, Any]]
    kb_version: str
    signals: list[str] = field(default_factory=list)
    schema_version: int = EXPLANATION_SCHEMA_VERSION
    evidence_checked_at: str | None = None
    evidence_outcome: Literal["checked", "unknown", "none", "disabled"] = "disabled"
    template_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize explanation to a JSON-compatible dictionary."""
        data: dict[str, Any] = {
            "schema_version": self.schema_version,
            "template_id": self.template_id,
            "severity": self.severity,
            "confidence": self.confidence,
            "hypotheses": self.hypotheses,
            "what_i_could_not_see": self.what_i_could_not_see,
            "matched_rules": self.matched_rules,
            "kb_version": self.kb_version,
            "signals": self.signals,
        }
        if self.evidence_checked_at is not None:
            data["evidence_checked_at"] = self.evidence_checked_at
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Explanation":
        """Deserialize an ``Explanation`` from a dictionary."""
        return cls(
            template_id=int(data["template_id"]),
            severity=str(data["severity"]),
            confidence=data["confidence"],
            hypotheses=list(data.get("hypotheses", [])),
            what_i_could_not_see=list(data.get("what_i_could_not_see", [])),
            matched_rules=list(data.get("matched_rules", [])),
            kb_version=str(data["kb_version"]),
            signals=list(data.get("signals", [])),
            schema_version=int(data["schema_version"]),
            evidence_checked_at=data.get("evidence_checked_at"),
            template_hash=str(data.get("template_hash", "")),
        )


def _shift_likelihood(level: str, delta: int) -> str:
    """Shift likelihood up (+1) or down (-1) clamped within low..high."""
    idx = _LIKELIHOOD_ORDER.index(level) if level in _LIKELIHOOD_ORDER else 1
    new_idx = max(0, min(len(_LIKELIHOOD_ORDER) - 1, idx + delta))
    return _LIKELIHOOD_ORDER[new_idx]


def _confidence_for(
    matches: list[RuleMatch], top_hypothesis_supported: bool = False
) -> Literal["low", "medium", "high"]:
    """Compute confidence; ``high`` requires specificity >= 2 AND top hypothesis supported."""
    if not matches:
        return "low"
    top_spec = matches[0].specificity
    if top_spec >= 2 and top_hypothesis_supported:
        return "high"
    raw: Literal["low", "medium", "high"] = "medium" if top_spec >= 2 else "low"
    if _CONFIDENCE_RANK[raw] > _CONFIDENCE_RANK[MAX_RULE_ONLY_CONFIDENCE]:
        return MAX_RULE_ONLY_CONFIDENCE
    return raw


def _build_hypotheses(
    matches: list[RuleMatch],
    evidence: EvidenceRunner | None,
    context: EvidenceContext | None,
) -> tuple[list[dict[str, Any]], list[str], bool, bool, bool]:
    """Build ranked hypotheses, returning ``(hypotheses, unknowns, had_real_check, had_attempted, top_supported)``."""
    candidates: list[tuple[tuple[int, int, int], dict[str, Any], bool]] = []
    unknowns: list[str] = []
    had_real_check = False
    had_attempted = False

    if evidence is not None:
        evidence.reset_budget()

    for match in matches[:2]:
        for cause in match.causes:
            likelihood = cause.likelihood
            ev_list: list[str] = []
            supported = False

            if evidence is not None and context is not None:
                for check_id in cause.evidence_checks:
                    had_attempted = True
                    res = evidence.run(check_id, context)
                    if res.status == "supports":
                        ev_list.append(res.text)
                        likelihood = _shift_likelihood(likelihood, +1)
                        had_real_check = True
                        supported = True
                    elif res.status == "contradicts":
                        ev_list.append(f"Contradicted: {res.text}")
                        likelihood = _shift_likelihood(likelihood, -1)
                        had_real_check = True
                    elif res.status == "neutral":
                        ev_list.append(res.text)
                        had_real_check = True
                    else:
                        if res.text not in unknowns:
                            unknowns.append(res.text)

            sort_key = (
                _LIKELIHOOD_RANK.get(likelihood, 2),
                -match.specificity,
                match.file_order,
            )
            candidates.append(
                (
                    sort_key,
                    {
                        "cause": cause.cause,
                        "likelihood": likelihood,
                        "evidence": ev_list,
                        "how_to_verify": cause.verify,
                    },
                    supported,
                )
            )

    candidates.sort(key=lambda item: item[0])

    deduped: list[dict[str, Any]] = []
    deduped_supported: list[bool] = []
    seen_causes: set[str] = set()
    for _, hyp, supported in candidates:
        key = hyp["cause"]
        if key not in seen_causes:
            seen_causes.add(key)
            deduped.append(hyp)
            deduped_supported.append(supported)

    top_supported = deduped_supported[0] if deduped_supported else False
    return (
        deduped[:_MAX_HYPOTHESES],
        unknowns,
        had_real_check,
        had_attempted,
        top_supported,
    )


def explain_template(
    store: Store,
    kb: KnowledgeBase,
    template_id: int,
    cache: bool = True,
    evidence: EvidenceRunner | None = None,
) -> Explanation | None:
    """Build (or load cached) explanation for ``template_id`` using store data only.

    When ``evidence`` is provided, cache is never read or written because results
    depend on current machine state. When ``cache=True`` and ``evidence is None``,
    writes updated JSON via ``store.set_explanation`` without committing.
    """
    tpl = store.get_template(template_id)
    if tpl is None:
        return None

    template_text = str(tpl["template"])
    template_hash = hashlib.sha256(template_text.encode("utf-8")).hexdigest()
    use_cache = cache and evidence is None

    if use_cache:
        cached_raw = store.get_explanation(template_id)
        if cached_raw:
            try:
                cached_data = json.loads(cached_raw)
                if (
                    isinstance(cached_data, dict)
                    and cached_data.get("schema_version") == EXPLANATION_SCHEMA_VERSION
                    and cached_data.get("kb_version") == kb.version
                    and cached_data.get("template_hash") == template_hash
                ):
                    return Explanation.from_dict(cached_data)
            except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                pass

    sample_rows = store.get_samples(template_id, limit=3)
    sample_texts = [str(r["raw_line_redacted"]) for r in sample_rows]
    signals: Signals = merge_signals(sample_texts, template_text)
    matches = kb.match(template_text, sample_texts, signals)

    severity = _severity_for_level(str(tpl["level"] or ""))
    matched_rules = [
        {"id": m.rule_id, "specificity": m.specificity, "reasons": list(m.reasons)}
        for m in matches[:_MAX_MATCHED_RULES]
    ]

    context: EvidenceContext | None = None
    now_utc: datetime | None = None
    if evidence is not None:
        now_utc = store.now_utc()
        context = EvidenceContext(
            template=template_text,
            samples=sample_texts,
            signals=signals,
            first_seen=datetime.fromisoformat(str(tpl["first_seen"])),
            last_seen=datetime.fromisoformat(str(tpl["last_seen"])),
            now=now_utc,
            db_dir=store.path.parent,
        )

    if matches:
        (
            hypotheses,
            check_unknowns,
            had_real_check,
            had_attempted,
            top_supported,
        ) = _build_hypotheses(matches, evidence, context)
        what_missing: list[str] = []
        if not had_real_check:
            what_missing.append(_ENV_NOT_CHECKED)
        what_missing.extend(check_unknowns)
        if evidence is not None and evidence.missing_project_root_skipped:
            if _PROJECT_ROOT_SKIPPED not in what_missing:
                what_missing.append(_PROJECT_ROOT_SKIPPED)
    else:
        hypotheses = []
        had_real_check = False
        had_attempted = False
        top_supported = False
        what_missing = ["No known rule for this error", _ENV_NOT_CHECKED]

    if evidence is None:
        evidence_outcome: Literal["checked", "unknown", "none", "disabled"] = "disabled"
        evidence_checked_at: str | None = None
    elif had_real_check and now_utc is not None:
        evidence_outcome = "checked"
        evidence_checked_at = now_utc.isoformat()
    elif had_attempted:
        evidence_outcome = "unknown"
        evidence_checked_at = None
    else:
        evidence_outcome = "none"
        evidence_checked_at = None

    confidence = _confidence_for(matches, top_hypothesis_supported=top_supported)

    explanation = Explanation(
        template_id=template_id,
        severity=severity,
        confidence=confidence,
        hypotheses=hypotheses,
        what_i_could_not_see=what_missing,
        matched_rules=matched_rules,
        kb_version=kb.version,
        signals=signals.as_descriptions(),
        schema_version=EXPLANATION_SCHEMA_VERSION,
        evidence_checked_at=evidence_checked_at,
        evidence_outcome=evidence_outcome,
        template_hash=template_hash,
    )

    if use_cache:
        payload = explanation.to_dict()
        payload["template_hash"] = template_hash
        store.set_explanation(template_id, json.dumps(payload))

    return explanation
