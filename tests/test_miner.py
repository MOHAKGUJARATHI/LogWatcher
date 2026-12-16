"""Unit tests for pipeline.miner.TemplateMiner."""

from pathlib import Path

from logwatch.pipeline.miner import MineResult, TemplateMiner
from logwatch.pipeline.normalizer import normalize


def test_miner_clusters_variants_and_separates_distinct_messages() -> None:
    """Verify 3 DB timeout variants map to one cluster and a different message creates a new one."""
    miner = TemplateMiner()

    r1 = miner.mine(normalize("DB timeout after 3021ms for user 8841"))
    r2 = miner.mine(normalize("DB timeout after 2987ms for user 1203"))
    r3 = miner.mine(normalize("DB timeout after 3110ms for user 552"))
    r4 = miner.mine(normalize("Payment failed: invalid API key"))

    assert isinstance(r1, MineResult)
    assert r1.is_new is True
    assert r2.is_new is False
    assert r3.is_new is False
    assert r1.cluster_id == r2.cluster_id == r3.cluster_id
    assert r1.size == 1
    assert r2.size == 2
    assert r3.size == 3
    assert r1.template == "DB timeout after <NUM>ms for user <NUM>"

    assert r4.is_new is True
    assert r4.cluster_id != r1.cluster_id
    assert r4.size == 1


def test_miner_respects_max_clusters_bound() -> None:
    """Verify Drain3 does not exceed max_clusters."""
    miner = TemplateMiner(max_clusters=2)
    miner.mine("alpha failure on service one")
    miner.mine("beta warning in cache layer")
    miner.mine("gamma crash during startup")

    assert len(miner._miner.drain.clusters) <= 2


def test_miner_persistence_round_trip(tmp_path: Path) -> None:
    """Verify cluster_id survives restart when state_path is configured."""
    state_file = tmp_path / "drain3_state.bin"
    sig = normalize("DB timeout after 3021ms for user 8841")

    miner1 = TemplateMiner(state_path=state_file)
    first = miner1.mine(sig)
    assert first.is_new is True
    assert state_file.exists()

    miner2 = TemplateMiner(state_path=state_file)
    restored = miner2.mine(sig)
    assert restored.is_new is False
    assert restored.cluster_id == first.cluster_id
    assert restored.template == first.template
    assert restored.size == 2
