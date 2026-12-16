"""Core data models for log events and templates."""

from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class LogEvent:
    """Single parsed or raw log event produced by a Source."""

    timestamp: datetime | None
    level: str | None
    message: str
    source: str
