"""Self-testing suite for the bundled knowledge base rules."""

import time

from logwatch.config import Settings
from logwatch.explain.rules import load_default_kb
from logwatch.explain.signals import merge_signals


def test_bundled_kb_load_time() -> None:
    """Verify bundled KB loads in under 0.5 seconds."""
    start = time.perf_counter()
    kb = load_default_kb(Settings())
    elapsed = time.perf_counter() - start
    assert len(kb.entries) == 50
    assert elapsed < 0.5, f"KB load took {elapsed:.3f}s"


def test_every_entry_has_strict_examples_and_near_misses() -> None:
    """Verify every bundled rule has >=2 examples (unique top match) and >=2 near_misses."""
    kb = load_default_kb(Settings())
    for entry in kb.entries:
        assert len(entry.examples) >= 2, f"{entry.id}: need at least 2 examples"
        assert len(entry.near_misses) >= 2, f"{entry.id}: need at least 2 near_misses"

        for ex in entry.examples:
            signals = merge_signals([ex], ex)
            matches = kb.match(template=ex, samples=[ex], signals=signals)
            assert matches, f"{entry.id}: example did not match any rule: {ex!r}"
            assert matches[0].rule_id == entry.id, (
                f"{entry.id}: example top match was {matches[0].rule_id} "
                f"(spec={matches[0].specificity}) for {ex!r}: "
                f"{[(m.rule_id, m.specificity, m.reasons) for m in matches]}"
            )
            if len(matches) > 1:
                assert matches[0].specificity > matches[1].specificity, (
                    f"{entry.id}: example tied on specificity with {matches[1].rule_id} "
                    f"(both spec={matches[0].specificity}) for {ex!r}: "
                    f"{[(m.rule_id, m.specificity, m.reasons) for m in matches[:3]]}"
                )

        for nm in entry.near_misses:
            signals = merge_signals([nm], nm)
            matches = kb.match(template=nm, samples=[nm], signals=signals)
            matched_ids = [m.rule_id for m in matches]
            assert entry.id not in matched_ids, (
                f"{entry.id}: near_miss unexpectedly matched: {nm!r} -> {matched_ids}"
            )


def test_kb_match_performance_1000_calls() -> None:
    """Verify 1,000 kb.match calls on a 2,000-character input complete in under 1 second."""
    kb = load_default_kb(Settings())
    payload = ("INFO processing request id=12345 status=ok path=/api/v1/items; " * 40)[:2000]
    signals = merge_signals([payload], payload)
    start = time.perf_counter()
    for _ in range(1000):
        kb.match(template=payload, samples=[payload], signals=signals)
    elapsed = time.perf_counter() - start
    assert elapsed < 1.0, f"1,000 kb.match calls took {elapsed:.3f}s"
