"""
tests/test_detector.py
----------------------
Unit tests for Phase 2: DetectionEngine, SlidingWindowCounter, DedupTracker.

Run with: py -m pytest tests/ -v
"""

import sys, os, time, asyncio
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from datetime import datetime

from core.detector import DetectionEngine, SlidingWindowCounter, DedupTracker
from models.event import LogEvent, LogLevel, IssueCategory


def make_event(message: str, level: LogLevel = LogLevel.ERROR) -> LogEvent:
    return LogEvent(
        raw_line=message,
        timestamp=datetime.now(),
        level=level,
        message=message,
        source="test.log",
    )


# ---------------------------------------------------------------------------
# DetectionEngine — rule matching
# ---------------------------------------------------------------------------

class TestDetectionEngine:

    def setup_method(self):
        self.engine = DetectionEngine("config/rules.yaml")

    def test_detects_connection_refused(self):
        event = make_event("Connection refused to postgres://db:5432/myapp")
        result = self.engine.analyze(event)
        assert result.category == IssueCategory.NETWORK
        assert result.suggestion is not None
        assert len(result.suggestion) > 10

    def test_detects_timeout(self):
        event = make_event("Read timeout connecting to payment-service:443")
        result = self.engine.analyze(event)
        assert result.category == IssueCategory.TIMEOUT

    def test_detects_oom(self):
        event = make_event("java.lang.OutOfMemoryError: Java heap space", LogLevel.CRITICAL)
        result = self.engine.analyze(event)
        assert result.category == IssueCategory.MEMORY

    def test_detects_permission_denied(self):
        event = make_event("Permission denied: /var/data/uploads/file.csv")
        result = self.engine.analyze(event)
        assert result.category == IssueCategory.PERMISSIONS

    def test_detects_too_many_connections(self):
        event = make_event("Too many connections to database (max_connections=100)")
        result = self.engine.analyze(event)
        assert result.category == IssueCategory.DATABASE

    def test_detects_disk_full(self):
        event = make_event("No space left on device", LogLevel.ERROR)
        result = self.engine.analyze(event)
        assert result.category == IssueCategory.DISK

    def test_detects_missing_module(self):
        event = make_event("ModuleNotFoundError: No module named 'redis'")
        result = self.engine.analyze(event)
        assert result.category == IssueCategory.DEPENDENCY

    def test_detects_auth_failure(self):
        event = make_event("Authentication failed for user 'admin' from 10.0.1.42", LogLevel.WARNING)
        result = self.engine.analyze(event)
        assert result.category == IssueCategory.AUTH

    def test_unknown_error_category_is_unknown(self):
        event = make_event("Some completely novel error that matches no rule")
        result = self.engine.analyze(event)
        assert result.category == IssueCategory.UNKNOWN
        # suggestion should be None — Phase 3 LLM will fill this
        assert result.suggestion is None

    def test_info_events_not_actionable(self):
        event = make_event("Server started on port 8080", LogLevel.INFO)
        result = self.engine.analyze(event)
        assert not result.is_actionable()

    def test_enriched_event_has_original_fields(self):
        """with_analysis must preserve all original fields."""
        event = make_event("Connection refused")
        result = self.engine.analyze(event)
        assert result.raw_line == event.raw_line
        assert result.timestamp == event.timestamp
        assert result.source == event.source

    def test_stats_increment(self):
        before = self.engine.get_stats()["rules_matched"]
        self.engine.analyze(make_event("Connection refused"))
        after = self.engine.get_stats()["rules_matched"]
        assert after == before + 1

    def test_case_insensitive_matching(self):
        event = make_event("CONNECTION REFUSED to db:5432")
        result = self.engine.analyze(event)
        assert result.category == IssueCategory.NETWORK


# ---------------------------------------------------------------------------
# SlidingWindowCounter
# ---------------------------------------------------------------------------

class TestSlidingWindowCounter:

    def test_counts_within_window(self):
        counter = SlidingWindowCounter(window_seconds=10)
        assert counter.record() == 1
        assert counter.record() == 2
        assert counter.record() == 3

    def test_evicts_old_events(self):
        counter = SlidingWindowCounter(window_seconds=0.1)
        counter.record()
        counter.record()
        time.sleep(0.15)  # Wait for window to expire
        assert counter.record() == 1  # Only the new one

    def test_burst_threshold_detection(self):
        counter = SlidingWindowCounter(window_seconds=60)
        for _ in range(9):
            count = counter.record()
        assert count < 10
        count = counter.record()
        assert count == 10  # Now at threshold


# ---------------------------------------------------------------------------
# DedupTracker
# ---------------------------------------------------------------------------

class TestDedupTracker:

    def test_first_occurrence_not_duplicate(self):
        dedup = DedupTracker(window_seconds=30, max_occurrences=3)
        is_dup, count = dedup.check("Connection refused to db:5432")
        assert not is_dup
        assert count == 1

    def test_exceeding_max_is_duplicate(self):
        dedup = DedupTracker(window_seconds=30, max_occurrences=3)
        for _ in range(3):
            dedup.check("Connection refused")
        is_dup, count = dedup.check("Connection refused")
        assert is_dup
        assert count == 4

    def test_normalizes_ip_variations(self):
        """Same error from different IPs should be the same bucket."""
        dedup = DedupTracker(window_seconds=30, max_occurrences=3)
        dedup.check("Connection refused to 10.0.1.42:5432")
        dedup.check("Connection refused to 10.0.2.15:5432")
        dedup.check("Connection refused to 192.168.0.1:5432")
        is_dup, count = dedup.check("Connection refused to 172.16.0.1:5432")
        assert is_dup  # Should all normalize to the same key

    def test_different_errors_different_buckets(self):
        dedup = DedupTracker(window_seconds=30, max_occurrences=3)
        for _ in range(4):
            dedup.check("Connection refused")
        # A different error should start fresh
        is_dup, count = dedup.check("Out of memory error")
        assert not is_dup
        assert count == 1

    def test_window_expiry_resets_count(self):
        dedup = DedupTracker(window_seconds=0.1, max_occurrences=2)
        dedup.check("some error")
        dedup.check("some error")
        time.sleep(0.15)
        is_dup, count = dedup.check("some error")
        assert not is_dup
        assert count == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
