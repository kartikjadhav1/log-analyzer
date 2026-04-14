"""
tests/test_streamer.py
----------------------
Unit tests for Phase 1: LogParser and LogStreamer.

Run with: py -m pytest tests/ -v

Fix applied: Python 3.14 on Windows removed the implicit event loop
creation in get_event_loop(). All async tests now use asyncio.run()
which creates a fresh loop per test — the correct modern pattern.
"""

import sys
import os
import asyncio

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from datetime import datetime

from core.parser import LogParser
from core.streamer import InMemoryStreamer as TestStreamer
from models.event import LogEvent, LogLevel, IssueCategory  # classes with no __init__


# ---------------------------------------------------------------------------
# Helper — runs a coroutine in a clean event loop (Python 3.14 safe)
# ---------------------------------------------------------------------------

def run(coro):
    """
    Use asyncio.run() — creates a brand-new event loop each time.
    Never use get_event_loop() in tests: deprecated in Python 3.10+,
    raises on Python 3.14 on Windows.
    """
    return asyncio.run(coro)


async def collect(lines):
    events = []
    streamer = TestStreamer(lines)
    async for event in streamer.stream():
        events.append(event)
    return events


# ---------------------------------------------------------------------------
# Parser tests
# ---------------------------------------------------------------------------

class TestLogParser:

    def setup_method(self):
        self.parser = LogParser()

    def test_parses_python_default_format(self):
        line = "2024-01-15 10:00:05,456 ERROR app.db: Connection refused"
        event = self.parser.parse(line, source="test.log", line_number=1)
        assert event.level == LogLevel.ERROR
        assert "Connection refused" in event.message
        assert event.source == "test.log"
        assert event.line_number == 1

    def test_parses_warning_level(self):
        line = "2024-01-15 10:00:05,456 WARNING app.cache: Cache miss rate high"
        event = self.parser.parse(line)
        assert event.level == LogLevel.WARNING

    def test_parses_critical_level(self):
        line = "2024-01-15 10:00:05,456 CRITICAL app.memory: Out of memory"
        event = self.parser.parse(line)
        assert event.level == LogLevel.CRITICAL

    def test_parses_json_log(self):
        line = '{"timestamp": "2024-01-15T10:00:55Z", "level": "error", "message": "Disk full"}'
        event = self.parser.parse(line)
        assert event.level == LogLevel.ERROR
        assert event.message == "Disk full"

    def test_falls_back_on_unknown_format(self):
        line = "some random log line with no structure"
        event = self.parser.parse(line)
        assert event.level == LogLevel.UNKNOWN
        assert event.message == line
        assert event.raw_line == line

    def test_handles_empty_line(self):
        event = self.parser.parse("   ")
        assert isinstance(event, LogEvent)

    def test_iso_timestamp_format(self):
        line = "2024-01-15T10:00:05.456Z ERROR Something went wrong"
        event = self.parser.parse(line)
        assert event.level == LogLevel.ERROR

    def test_preserves_raw_line(self):
        original = "2024-01-15 10:00:05,456 INFO Starting up"
        event = self.parser.parse(original)
        assert event.raw_line == original

    def test_metadata_captured(self):
        line = "2024-01-15 10:00:05,456 ERROR app.db: Connection refused"
        event = self.parser.parse(line)
        assert event.metadata.get("format") is not None


# ---------------------------------------------------------------------------
# Streamer tests  (all use asyncio.run via the run() helper)
# ---------------------------------------------------------------------------

class TestLogStreamer:

    def test_streams_all_lines(self):
        lines = [
            "2024-01-15 10:00:00,000 INFO Starting",
            "2024-01-15 10:00:01,000 ERROR Something failed",
            "2024-01-15 10:00:02,000 WARNING Low memory",
        ]
        events = run(collect(lines))
        assert len(events) == 3

    def test_correct_levels(self):
        lines = [
            "2024-01-15 10:00:00,000 INFO msg",
            "2024-01-15 10:00:01,000 ERROR msg",
            "2024-01-15 10:00:02,000 WARNING msg",
        ]
        events = run(collect(lines))
        assert events[0].level == LogLevel.INFO
        assert events[1].level == LogLevel.ERROR
        assert events[2].level == LogLevel.WARNING

    def test_skips_blank_lines(self):
        lines = [
            "2024-01-15 10:00:00,000 INFO line1",
            "",
            "   ",
            "2024-01-15 10:00:01,000 INFO line2",
        ]
        events = run(collect(lines))
        assert len(events) == 2

    def test_is_actionable(self):
        lines = [
            "2024-01-15 10:00:00,000 INFO Not actionable",
            "2024-01-15 10:00:01,000 ERROR This is actionable",
        ]
        events = run(collect(lines))
        assert not events[0].is_actionable()
        assert events[1].is_actionable()

    def test_source_is_set(self):
        async def collect_with_source():
            events = []
            streamer = TestStreamer(
                ["2024-01-15 10:00:00,000 INFO msg"],
                source="myapp.log",
            )
            async for event in streamer.stream():
                events.append(event)
            return events

        events = run(collect_with_source())
        assert events[0].source == "myapp.log"

    def test_handles_mixed_formats(self):
        lines = [
            "2024-01-15 10:00:00,000 INFO plain text log",
            '{"timestamp":"2024-01-15T10:00:01Z","level":"error","message":"json error"}',
            "unknown format line with no structure",
        ]
        events = run(collect(lines))
        assert len(events) == 3
        assert events[1].level == LogLevel.ERROR
        assert events[2].level == LogLevel.UNKNOWN


# ---------------------------------------------------------------------------
# LogEvent model tests
# ---------------------------------------------------------------------------

class TestLogEvent:

    def test_to_dict_serializable(self):
        import json
        event = LogEvent(
            raw_line="test",
            timestamp=datetime.now(),
            level=LogLevel.ERROR,
            message="test error",
            source="test.log",
        )
        d = event.to_dict()
        json.dumps(d)  # Must not raise

    def test_with_analysis_creates_new_event(self):
        event = LogEvent(
            raw_line="test",
            timestamp=datetime.now(),
            level=LogLevel.ERROR,
            message="Connection refused",
            source="test.log",
        )
        analyzed = event.with_analysis(
            category=IssueCategory.NETWORK,
            suggestion="Check if service is running",
        )
        # Original is unchanged (frozen dataclass)
        assert event.category is None
        assert event.suggestion is None
        # New event has analysis
        assert analyzed.category == IssueCategory.NETWORK
        assert analyzed.suggestion == "Check if service is running"

    def test_is_actionable_by_level(self):
        def make(level):
            return LogEvent(
                raw_line="x", timestamp=datetime.now(),
                level=level, message="x", source="x",
            )
        assert not make(LogLevel.INFO).is_actionable()
        assert not make(LogLevel.DEBUG).is_actionable()
        assert make(LogLevel.ERROR).is_actionable()
        assert make(LogLevel.CRITICAL).is_actionable()

    def test_duplicate_is_not_actionable(self):
        """A duplicate error should not trigger alerts even if ERROR level."""
        event = LogEvent(
            raw_line="test", timestamp=datetime.now(),
            level=LogLevel.ERROR, message="connection refused",
            source="test.log", is_duplicate=True,
        )
        assert not event.is_actionable()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
