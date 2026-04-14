"""
core/parser.py
--------------
Converts raw log line strings into structured LogEvent objects.

Design decisions:
  - Multiple format support via a priority-ordered list of regex patterns.
    The parser tries each pattern in order and uses the first match.
    Adding new log formats = adding a new pattern to the list.
  - Graceful fallback: if no pattern matches, we still produce a valid
    LogEvent (level=UNKNOWN, full line as message). We never raise on a
    parse failure during streaming — a partial event is better than a crash.
  - Compiled regexes: compiled once at construction, not on every call.
    At 10,000 lines/sec this matters significantly.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Dict, List, Optional, Pattern, Tuple

from models.event import LogEvent, LogLevel


# ---------------------------------------------------------------------------
# Log format patterns
# Each entry: (format_name, compiled_regex, named groups expected)
# Named groups: timestamp, level, message (required), plus optional: logger, pid
# ---------------------------------------------------------------------------

_LEVEL_MAP: Dict[str, LogLevel] = {
    "debug": LogLevel.DEBUG,
    "info": LogLevel.INFO,
    "warn": LogLevel.WARNING,
    "warning": LogLevel.WARNING,
    "error": LogLevel.ERROR,
    "err": LogLevel.ERROR,
    "critical": LogLevel.CRITICAL,
    "crit": LogLevel.CRITICAL,
    "fatal": LogLevel.CRITICAL,
}

# Standard datetime formats to try when parsing timestamps
_TIMESTAMP_FORMATS: List[str] = [
    "%Y-%m-%d %H:%M:%S,%f",   # 2024-01-01 12:00:00,123
    "%Y-%m-%d %H:%M:%S.%f",   # 2024-01-01 12:00:00.123456
    "%Y-%m-%d %H:%M:%S",       # 2024-01-01 12:00:00
    "%Y-%m-%dT%H:%M:%S.%fZ",  # ISO 8601 with Z
    "%Y-%m-%dT%H:%M:%SZ",     # ISO 8601
    "%Y-%m-%dT%H:%M:%S",      # ISO 8601 no tz
    "%b %d %H:%M:%S",          # Jan  1 12:00:00 (syslog)
    "%d/%b/%Y:%H:%M:%S",       # 01/Jan/2024:12:00:00 (nginx)
]


def _parse_timestamp(ts_str: str) -> datetime:
    """Try all known timestamp formats. Return now() if nothing matches."""
    ts_str = ts_str.strip()
    for fmt in _TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(ts_str, fmt)
        except ValueError:
            continue
    return datetime.now()


def _normalize_level(raw: str) -> LogLevel:
    """Normalize any casing/spelling of log levels to our enum."""
    return _LEVEL_MAP.get(raw.lower().strip(), LogLevel.UNKNOWN)


class LogParser:
    """
    Parses raw log lines into LogEvent objects.

    Supports multiple log formats out of the box and can be extended
    with custom patterns via add_pattern().
    """

    def __init__(self, extra_patterns: Optional[List[Tuple[str, str]]] = None):
        """
        Args:
            extra_patterns: Optional list of (name, regex_pattern) tuples
                            to prepend to the default pattern list.
                            These take priority over built-in patterns.
        """
        self._patterns: List[Tuple[str, Pattern]] = []
        self._build_default_patterns()
        if extra_patterns:
            for name, pattern in extra_patterns:
                self._patterns.insert(0, (name, re.compile(pattern)))

    def _build_default_patterns(self):
        """Register all built-in log format patterns."""

        patterns = [
            # --- Python logging (default format) ---
            # 2024-01-01 12:00:00,123 ERROR module_name: message here
            (
                "python_default",
                r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}[,\.]\d+)"
                r"\s+(?P<level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL)"
                r"(?:\s+(?P<logger>\S+))?"
                r"\s*:?\s*(?P<message>.+)$",
            ),
            # --- Python logging (ISO 8601) ---
            # 2024-01-01T12:00:00.123456 ERROR message
            (
                "python_iso",
                r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z)?)"
                r"\s+(?P<level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL)"
                r"(?:\s+(?P<logger>\S+))?"
                r"\s*:?\s*(?P<message>.+)$",
            ),
            # --- Nginx/Apache access log ---
            # 127.0.0.1 - - [01/Jan/2024:12:00:00 +0000] "GET / HTTP/1.1" 200 1234
            (
                "nginx_access",
                r'^(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\]'
                r' "(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d+) (?P<bytes>\d+)'
                r'(?P<message>.*)$',
            ),
            # --- Syslog (RFC 3164) ---
            # Jan  1 12:00:00 hostname process[pid]: message
            (
                "syslog",
                r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})"
                r"\s+(?P<host>\S+)"
                r"\s+(?P<logger>\S+?)(?:\[(?P<pid>\d+)\])?"
                r":\s+(?P<message>.+)$",
            ),
            # --- JSON logs (common in containerized apps) ---
            # {"timestamp": "...", "level": "error", "message": "..."}
            (
                "json",
                r'^\{.*"(?:level|severity)"\s*:\s*"(?P<level>[^"]+)".*\}$',
            ),
            # --- Log level anywhere in line (broad fallback) ---
            # Catches: [ERROR] message, ERROR: message, ERROR message
            (
                "level_anywhere",
                r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}(?:[,\.]\d+)?)?\s*"
                r"[\[\(]?(?P<level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL)[\]\)]?"
                r"[:\s]+(?P<message>.+)$",
            ),
        ]

        for name, pattern in patterns:
            self._patterns.append((name, re.compile(pattern, re.IGNORECASE)))

    def add_pattern(self, name: str, pattern: str, priority: bool = False):
        """
        Add a custom log format pattern.

        Args:
            name:     Human-readable name (for debugging).
            pattern:  Regex with named groups: timestamp, level, message.
            priority: If True, insert at the front (highest priority).
        """
        compiled = (name, re.compile(pattern, re.IGNORECASE))
        if priority:
            self._patterns.insert(0, compiled)
        else:
            self._patterns.append(compiled)

    def parse(self, raw_line: str, source: str = "", line_number: int = 0) -> LogEvent:
        """
        Parse a single raw log line into a LogEvent.

        Never raises — always returns a valid (possibly UNKNOWN-level) event.
        """
        raw_line = raw_line.rstrip("\n\r")

        # Try JSON first (separate path for cleaner handling)
        if raw_line.lstrip().startswith("{"):
            event = self._try_parse_json(raw_line, source, line_number)
            if event:
                return event

        # Try all regex patterns in order
        for format_name, pattern in self._patterns:
            match = pattern.match(raw_line)
            if match:
                return self._build_event(
                    match, raw_line, source, line_number, format_name
                )

        # Complete fallback — no pattern matched
        return LogEvent(
            raw_line=raw_line,
            timestamp=datetime.now(),
            level=LogLevel.UNKNOWN,
            message=raw_line,
            source=source,
            line_number=line_number,
        )

    def _build_event(
        self,
        match: re.Match,
        raw_line: str,
        source: str,
        line_number: int,
        format_name: str,
    ) -> LogEvent:
        """Build a LogEvent from a regex match object."""
        groups = match.groupdict()

        timestamp_str = groups.get("timestamp") or ""
        timestamp = _parse_timestamp(timestamp_str) if timestamp_str else datetime.now()

        raw_level = groups.get("level") or ""
        level = _normalize_level(raw_level)

        # For nginx access logs, infer level from HTTP status code
        if format_name == "nginx_access":
            status = int(groups.get("status") or 200)
            if status >= 500:
                level = LogLevel.ERROR
            elif status >= 400:
                level = LogLevel.WARNING
            else:
                level = LogLevel.INFO

        message = (groups.get("message") or raw_line).strip()

        metadata = {}
        for key in ("logger", "pid", "host", "ip", "method", "path", "status", "bytes"):
            if groups.get(key):
                metadata[key] = groups[key]
        metadata["format"] = format_name

        return LogEvent(
            raw_line=raw_line,
            timestamp=timestamp,
            level=level,
            message=message,
            source=source,
            line_number=line_number,
            metadata=metadata,
        )

    def _try_parse_json(
        self, raw_line: str, source: str, line_number: int
    ) -> Optional[LogEvent]:
        """Attempt to parse a JSON log line."""
        import json
        try:
            data = json.loads(raw_line)
        except (json.JSONDecodeError, ValueError):
            return None

        # Support common JSON log field naming conventions
        level_raw = (
            data.get("level") or data.get("severity") or
            data.get("log_level") or data.get("lvl") or "unknown"
        )
        message = (
            data.get("message") or data.get("msg") or
            data.get("text") or raw_line
        )
        ts_raw = (
            data.get("timestamp") or data.get("time") or
            data.get("ts") or data.get("@timestamp") or ""
        )

        timestamp = _parse_timestamp(str(ts_raw)) if ts_raw else datetime.now()
        level = _normalize_level(str(level_raw))

        # Everything else becomes metadata
        reserved = {"level", "severity", "log_level", "lvl", "message", "msg",
                    "text", "timestamp", "time", "ts", "@timestamp"}
        metadata = {k: v for k, v in data.items() if k not in reserved}
        metadata["format"] = "json"

        return LogEvent(
            raw_line=raw_line,
            timestamp=timestamp,
            level=level,
            message=str(message),
            source=source,
            line_number=line_number,
            metadata=metadata,
        )
