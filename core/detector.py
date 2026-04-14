"""
core/detector.py
----------------
Rule-based detection and classification engine.

Responsibilities:
  1. Load detection rules from config/rules.yaml at startup
  2. Match each LogEvent against compiled regex patterns (O(n) rules)
  3. Classify issues into categories (network, db, memory, etc.)
  4. Detect anomalies: error bursts + repeated duplicate messages
  5. Return an enriched LogEvent with category, suggestion, is_anomaly

Design decisions:
  - Rules compiled ONCE at startup, not per log line.
    At 10k lines/sec, re.compile() per-line would be a measurable bottleneck.
  - Sliding window (deque) for burst detection — O(1) amortized,
    bounded memory regardless of log volume.
  - Deduplication via normalized message hashing — strips IPs, ports,
    numbers so "refused at 10.0.1.1:5432" and "refused at 10.0.2.2:5433"
    are treated as the same error. Prevents alert fatigue.
  - Returns a NEW LogEvent (immutable — from Phase 1 design).
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

from models.event import IssueCategory, LogEvent, LogLevel


# ---------------------------------------------------------------------------
# Internal compiled rule
# ---------------------------------------------------------------------------

@dataclass
class DetectionRule:
    """
    A single detection rule with its regex pre-compiled.

    We separate the compiled Pattern from the raw string so we pay
    the compilation cost exactly once — at startup.
    """
    id: str
    pattern: re.Pattern
    category: IssueCategory
    severity: LogLevel
    message: str        # Human-readable issue description
    suggestion: str     # Actionable fix steps


# ---------------------------------------------------------------------------
# Sliding window counter  (burst detection)
# ---------------------------------------------------------------------------

class SlidingWindowCounter:
    """
    Counts events in a rolling time window using a timestamp deque.

    On each record():
      - Append now() to the right
      - Pop timestamps older than window_seconds from the left
      - Return the current count

    Memory is bounded by: window_seconds × max_events_per_second.
    At 100 errors/sec with a 60s window that's ~6,000 timestamps —
    negligible. This is the same algorithm used in API rate limiters.
    """

    def __init__(self, window_seconds: float):
        self.window = window_seconds
        self._ts: deque[float] = deque()

    def record(self) -> int:
        """Record one event. Returns count within the current window."""
        now = time.monotonic()
        self._ts.append(now)
        self._evict(now)
        return len(self._ts)

    def current_count(self) -> int:
        self._evict(time.monotonic())
        return len(self._ts)

    def _evict(self, now: float):
        while self._ts and self._ts[0] < now - self.window:
            self._ts.popleft()


# ---------------------------------------------------------------------------
# Deduplication tracker
# ---------------------------------------------------------------------------

class DedupTracker:
    """
    Suppresses repeat alerts for the same error within a time window.

    Why this matters: in a real incident, one bad deployment can
    produce the same "connection refused" error thousands of times
    per second. Without dedup, your Slack/email fills up instantly
    and the real signal is buried. This is a top cause of alert fatigue.

    Strategy:
      - Normalize the message (strip IPs, ports, numbers, UUIDs)
        so variations of the same error map to the same bucket
      - Hash the normalized form → use as dict key
      - Track a sliding window of timestamps per key
      - Once count > max_occurrences, suppress further alerts
    """

    def __init__(self, window_seconds: float = 30.0, max_occurrences: int = 3):
        self.window = window_seconds
        self.max_occurrences = max_occurrences
        self._seen: Dict[str, deque] = defaultdict(deque)

    def check(self, message: str) -> Tuple[bool, int]:
        """
        Returns (is_duplicate, occurrence_count).

        Call this before alerting. If is_duplicate is True, skip the alert.
        """
        key = self._hash(message)
        now = time.monotonic()
        ts = self._seen[key]

        # Evict old entries
        while ts and ts[0] < now - self.window:
            ts.popleft()

        ts.append(now)
        count = len(ts)
        return count > self.max_occurrences, count

    @staticmethod
    def _hash(message: str) -> str:
        """
        Normalize dynamic parts of a message before hashing.

        These three should bucket together as the same error:
          "Connection refused to 10.0.1.42:5432"
          "Connection refused to 192.168.0.1:5433"
          "Connection refused to db-prod-3:5432"
        """
        s = message.lower()
        s = re.sub(r'\b\d{1,3}(\.\d{1,3}){3}\b', '<ip>', s)          # IPs
        s = re.sub(r'[0-9a-f-]{36}', '<uuid>', s)                      # UUIDs
        s = re.sub(r"'[^']*'|\"[^\"]*\"", '<str>', s)                  # quoted strings
        s = re.sub(r'\b\d+\b', '<n>', s)                               # standalone numbers
        return hashlib.md5(s.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Main detection engine
# ---------------------------------------------------------------------------

class DetectionEngine:
    """
    Analyzes a LogEvent and returns an enriched version.

    Usage:
        engine = DetectionEngine()
        result = engine.analyze(event)
        if result.is_actionable():
            send_alert(result)
    """

    def __init__(self, rules_path: str = "config/rules.yaml"):
        self.rules: List[DetectionRule] = []
        self._config: dict = {}
        self._load_rules(rules_path)

        thresholds = self._config.get("thresholds", {})

        # One burst counter for ERROR+ events
        self._burst_counter = SlidingWindowCounter(
            window_seconds=thresholds.get("error_burst_window_seconds", 60)
        )
        self._burst_threshold: int = thresholds.get("error_burst_count", 10)

        # Dedup tracker
        self._dedup = DedupTracker(
            window_seconds=thresholds.get("dedup_window_seconds", 30),
            max_occurrences=thresholds.get("dedup_max_occurrences", 3),
        )

        # Runtime stats
        self._stats = {
            "total_analyzed": 0,
            "rules_matched": 0,
            "anomalies_detected": 0,
            "duplicates_suppressed": 0,
        }

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze(self, event: LogEvent) -> LogEvent:
        """
        Main entry point. Takes a LogEvent, returns an enriched one.

        Pipeline:
          1. Try each rule's regex against event.message
          2. First match wins — rules are priority-ordered in YAML
          3. If no rule matches → category=UNKNOWN, suggestion=None
             (Phase 3 LLM fallback fills this gap)
          4. Check for burst anomaly
          5. Check for duplicate suppression
        """
        self._stats["total_analyzed"] += 1

        matched_rule: Optional[DetectionRule] = self._match_rules(event)
        category = matched_rule.category if matched_rule else IssueCategory.UNKNOWN
        suggestion = matched_rule.suggestion if matched_rule else None

        if matched_rule:
            self._stats["rules_matched"] += 1

        # Burst detection: track rate of ERROR/CRITICAL events
        is_burst = False
        if event.level in (LogLevel.ERROR, LogLevel.CRITICAL):
            count = self._burst_counter.record()
            if count >= self._burst_threshold:
                is_burst = True
                self._stats["anomalies_detected"] += 1

        # Deduplication check
        is_duplicate = False
        if event.level in (LogLevel.ERROR, LogLevel.CRITICAL, LogLevel.WARNING):
            is_duplicate, occurrence = self._dedup.check(event.message)
            if is_duplicate:
                self._stats["duplicates_suppressed"] += 1

        is_anomaly = is_burst and not is_duplicate

        return event.with_analysis(
            category=category,
            suggestion=suggestion,
            is_anomaly=is_anomaly,
            is_duplicate=is_duplicate,
            occurrence_count=self._dedup._seen.get(
                DedupTracker._hash(event.message), []
            ).__len__() if hasattr(self._dedup, '_seen') else 1,
        )

    def get_stats(self) -> dict:
        return dict(self._stats)

    def reload_rules(self, rules_path: str = "config/rules.yaml"):
        """Hot-reload rules without restarting. Useful in production."""
        self.rules.clear()
        self._load_rules(rules_path)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _match_rules(self, event: LogEvent) -> Optional[DetectionRule]:
        """
        Try each rule against event.message. Return first match.

        We search on the full message string (case-insensitive).
        Rules are ordered in YAML — more specific rules should come
        first. This is identical to how iptables processes rules.
        """
        text = event.message.lower()
        for rule in self.rules:
            if rule.pattern.search(text):
                return rule
        return None

    def _load_rules(self, rules_path: str):
        """
        Load and compile rules from YAML.

        Fails loudly if the file is missing — you want to know at
        startup, not after the first real incident goes undetected.
        """
        path = Path(rules_path)
        if not path.exists():
            raise FileNotFoundError(
                f"Rules file not found: {path.resolve()}\n"
                f"Make sure config/rules.yaml exists."
            )

        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        self._config = data or {}
        raw_rules = self._config.get("rules", [])

        level_map = {
            "WARNING": LogLevel.WARNING,
            "ERROR": LogLevel.ERROR,
            "CRITICAL": LogLevel.CRITICAL,
        }
        category_map = {c.value: c for c in IssueCategory}

        for raw in raw_rules:
            try:
                rule = DetectionRule(
                    id=raw["id"],
                    pattern=re.compile(raw["pattern"], re.IGNORECASE),
                    category=category_map.get(raw.get("category", "unknown"), IssueCategory.UNKNOWN),
                    severity=level_map.get(raw.get("severity", "ERROR").upper(), LogLevel.ERROR),
                    message=raw.get("message", ""),
                    suggestion=raw.get("suggestion", "").strip(),
                )
                self.rules.append(rule)
            except Exception as e:
                # Log bad rules but don't crash — partial rules are
                # better than no detection at all
                print(f"[WARN] Skipping malformed rule '{raw.get('id', '?')}': {e}")

        print(f"[DetectionEngine] Loaded {len(self.rules)} rules from {path}")
