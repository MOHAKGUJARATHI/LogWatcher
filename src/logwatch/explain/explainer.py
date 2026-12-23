"""Rule-based explanation builder with optional DB caching."""

from dataclasses import dataclass, field
import hashlib
import json
from typing import Any, Literal

from logwatch.explain.rules import KnowledgeBase, RuleMatch
from logwatch.explain.signals import merge_signals
from logwatch.pipeline.detector import _severity_for_level
from logwatch.store.db import Store

EXPLANATION_SCHEMA_VERSION = 2
MAX_RULE_ONLY_CONFIDENCE: Literal["low", "medium", "high"] = "medium"

_CONFIDENCE_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2}
_LIKELIHOOD_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
_ENV_NOT_CHECKED = "Whether the cause is in your environment (not checked yet)"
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
    template_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize explanation to a JSON-compatible dictionary."""
        return {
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
            template_hash=str(data.get("template_hash", "")),
        )


def _confidence_for(matches: list[RuleMatch]) -> Literal["low", "medium", "high"]:
    """Compute confidence from top rule specificity, capped at ``MAX_RULE_ONLY_CONFIDENCE``."""
    if not matches:
        return "low"
    raw: Literal["low", "medium", "high"] = "medium" if matches[0].specificity >= 2 else "low"
    if _CONFIDENCE_RANK[raw] > _CONFIDENCE_RANK[MAX_RULE_ONLY_CONFIDENCE]:
        return MAX_RULE_ONLY_CONFIDENCE
    return raw


def _build_hypotheses(matches: list[RuleMatch]) -> list[dict[str, Any]]:
    """Build up to 5 deduplicated, ranked hypotheses from the top 2 rule matches."""
    candidates: list[tuple[tuple[int, int, int], dict[str, Any]]] = []
    for match in matches[:2]:
        for cause in match.causes:
            sort_key = (
                _LIKELIHOOD_RANK.get(cause.likelihood, 2),
                -match.specificity,
                match.file_order,
            )
            candidates.append(
                (
                    sort_key,
                    {
                        "cause": cause.cause,
                        "likelihood": cause.likelihood,
                        "evidence": [],
                        "how_to_verify": cause.verify,
                    },
                )
            )

    # Sort best likelihood first, then higher specificity, then earlier file order
    candidates.sort(key=lambda item: item[0])

    deduped: list[dict[str, Any]] = []
    seen_causes: set[str] = set()
    for _, hyp in candidates:
        key = hyp["cause"]
        if key not in seen_causes:
            seen_causes.add(key)
            deduped.append(hyp)

    return deduped[:_MAX_HYPOTHESES]


def explain_template(
    store: Store,
    kb: KnowledgeBase,
    template_id: int,
    cache: bool = True,
) -> Explanation | None:
    """Build (or load cached) explanation for ``template_id`` using store data only.

    When ``cache=True``, writes updated JSON via ``store.set_explanation`` without
    committing (caller commits). When ``cache=False``, never writes to the DB.
    """
    tpl = store.get_template(template_id)
    if tpl is None:
        return None

    template_text = str(tpl["template"])
    template_hash = hashlib.sha256(template_text.encode("utf-8")).hexdigest()

    if cache:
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
    signals = merge_signals(sample_texts, template_text)
    matches = kb.match(template_text, sample_texts, signals)

    severity = _severity_for_level(str(tpl["level"] or ""))
    confidence = _confidence_for(matches)
    matched_rules = [
        {"id": m.rule_id, "specificity": m.specificity, "reasons": list(m.reasons)}
        for m in matches[:_MAX_MATCHED_RULES]
    ]

    if matches:
        hypotheses = _build_hypotheses(matches)
        what_missing = [_ENV_NOT_CHECKED]
    else:
        hypotheses = []
        what_missing = ["No known rule for this error", _ENV_NOT_CHECKED]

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
        template_hash=template_hash,
    )

    if cache:
        payload = explanation.to_dict()
        payload["template_hash"] = template_hash
        store.set_explanation(template_id, json.dumps(payload))

    return explanation
