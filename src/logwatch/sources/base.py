"""Abstract Source interface."""

from abc import ABC, abstractmethod
from collections.abc import Iterator

from logwatch.models import LogEvent


class Source(ABC):
    """Abstract interface for all log input sources."""

    @abstractmethod
    def read(self) -> Iterator[LogEvent]:
        """Yield LogEvent items as they become available."""

    @abstractmethod
    def close(self) -> None:
        """Release resources and stop reading."""
