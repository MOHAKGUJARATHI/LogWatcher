"""Drain3 log template miner wrapper."""

from dataclasses import dataclass
from pathlib import Path

from drain3 import TemplateMiner as _Drain3TemplateMiner
from drain3.file_persistence import FilePersistence
from drain3.template_miner_config import TemplateMinerConfig


@dataclass(slots=True)
class MineResult:
    """Result returned by ``TemplateMiner.mine`` for one log signature."""

    cluster_id: int
    template: str
    is_new: bool
    size: int


def _build_drain_config(
    sim_th: float,
    depth: int,
    max_clusters: int,
) -> TemplateMinerConfig:
    """Build a Drain3 config with masking disabled (normalizer handles masking)."""
    config = TemplateMinerConfig()
    config.drain_sim_th = sim_th
    config.drain_depth = depth
    config.drain_max_clusters = max_clusters
    config.masking_instructions = []
    config.parametrize_numeric_tokens = False
    return config


class TemplateMiner:
    """Wrapper around Drain3 TemplateMiner with optional FilePersistence."""

    def __init__(
        self,
        sim_th: float = 0.4,
        depth: int = 4,
        max_clusters: int = 1000,
        state_path: str | Path | None = None,
    ) -> None:
        """Initialize the Drain3 template miner.

        Args:
            sim_th: Drain similarity threshold in ``[0, 1]``.
            depth: Drain prefix tree depth.
            max_clusters: Maximum number of clusters kept by Drain3.
            state_path: Optional file path for Drain3 ``FilePersistence``.
        """
        config = _build_drain_config(
            sim_th=sim_th,
            depth=depth,
            max_clusters=max_clusters,
        )
        persistence = FilePersistence(str(state_path)) if state_path is not None else None
        self._miner = _Drain3TemplateMiner(
            persistence_handler=persistence,
            config=config,
        )

    def mine(self, signature: str) -> MineResult:
        """Feed a normalized signature to Drain3 and return the matched cluster info."""
        res = self._miner.add_log_message(signature)
        return MineResult(
            cluster_id=int(res["cluster_id"]),
            template=str(res["template_mined"]),
            is_new=(res["change_type"] == "cluster_created"),
            size=int(res["cluster_size"]),
        )
