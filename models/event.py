"""
models/event.py
---------------
Shared data contract for all pipeline stages.

Phase 2 additions:
  - is_duplicate: True if this error has fired too many times recently
  - occurrence_count: how many times this message has been seen in the window
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import Optional


class LogLevel(str, Enum):
    DEBUG    = "DEBUG"
    INFO     = "INFO"
    WARNING  = "WARNING"
    ERROR    = "ERROR"
    CRITICAL = "CRITICAL"
    UNKNOWN  = "UNKNOWN"


class IssueCategory(str, Enum):
    NETWORK    = "network"
    DATABASE   = "database"
    MEMORY     = "memory"
    PERMISSIONS = "permissions"
    TIMEOUT    = "timeout"
    DISK       = "disk"
    AUTH       = "auth"
    DEPENDENCY = "dependency"
    UNKNOWN    = "unknown"


@dataclass(frozen=True)
class LogEvent:
    """
    Immutable, structured representation of a single log line.

    Populated in stages as the event moves through the pipeline:
      streamer  -> raw_line, timestamp, level, message, source
      detector  -> category, suggestion, is_anomaly, is_duplicate
      suggester -> suggestion (overwritten if LLM fallback used)
    """
    # --- Core fields (set by parser) ---
    raw_line: str
    timestamp: datetime
    level: LogLevel
    message: str
    source: str
    line_number: int = 0
    metadata: dict = field(default_factory=dict)

    # --- Analysis fields (set by detector) ---
    category: Optional[IssueCategory] = None
    suggestion: Optional[str] = None
    is_anomaly: bool = False

    # --- Dedup fields (set by detector) ---
    is_duplicate: bool = False
    occurrence_count: int = 1

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        d["level"] = self.level.value
        d["category"] = self.category.value if self.category else None
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    def is_actionable(self) -> bool:
        """Should this event trigger a suggestion + alert?"""
        return (
            self.level in (LogLevel.ERROR, LogLevel.CRITICAL)
            or self.is_anomaly
        ) and not self.is_duplicate

    def with_analysis(
        self,
        category: IssueCategory,
        suggestion: Optional[str],
        is_anomaly: bool = False,
        is_duplicate: bool = False,
        occurrence_count: int = 1,
    ) -> "LogEvent":
        """Return a new LogEvent with detection results applied."""
        return dataclasses.replace(
            self,
            category=category,
            suggestion=suggestion,
            is_anomaly=is_anomaly,
            is_duplicate=is_duplicate,
            occurrence_count=occurrence_count,
        )
