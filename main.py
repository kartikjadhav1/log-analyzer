"""
main.py
-------
LogIQ entrypoint — Phase 3 (streaming + detection + LLM suggestions).

Run modes:
  py main.py --demo                        # demo with LLM suggestions
  py main.py --demo --no-llm              # demo without LLM (offline)
  py main.py --file path/to/app.log       # tail a real file
  py main.py --stdin                      # pipe from journalctl etc.

Environment variables:
  ANTHROPIC_API_KEY=sk-ant-...            # required for LLM suggestions
"""

from __future__ import annotations

import argparse
import asyncio
import os
import signal
import sys
from pathlib import Path

from core.parser import LogParser
from core.streamer import LogStreamer, InMemoryStreamer as TestStreamer
from core.detector import DetectionEngine
from core.suggester import SuggestionEngine
from models.event import LogEvent, LogLevel, IssueCategory


# ---------------------------------------------------------------------------
# Terminal formatting
# ---------------------------------------------------------------------------

LEVEL_COLORS = {
    LogLevel.DEBUG:    "\033[37m",
    LogLevel.INFO:     "\033[36m",
    LogLevel.WARNING:  "\033[33m",
    LogLevel.ERROR:    "\033[31m",
    LogLevel.CRITICAL: "\033[1;31m",
    LogLevel.UNKNOWN:  "\033[90m",
}
CATEGORY_COLORS = {
    IssueCategory.NETWORK:      "\033[34m",
    IssueCategory.DATABASE:     "\033[35m",
    IssueCategory.MEMORY:       "\033[31m",
    IssueCategory.PERMISSIONS:  "\033[33m",
    IssueCategory.TIMEOUT:      "\033[33m",
    IssueCategory.DISK:         "\033[31m",
    IssueCategory.AUTH:         "\033[35m",
    IssueCategory.DEPENDENCY:   "\033[34m",
    IssueCategory.UNKNOWN:      "\033[90m",
}
RESET  = "\033[0m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
CYAN   = "\033[36m"
GREEN  = "\033[32m"
YELLOW = "\033[33m"


def print_event(event: LogEvent):
    """Rich terminal output — Phase 3 version with LLM-source tagging."""
    color = LEVEL_COLORS.get(event.level, "")
    ts    = event.timestamp.strftime("%H:%M:%S")
    src   = event.source[:20].ljust(20)

    if event.is_anomaly:
        print(f"\n{BOLD}{YELLOW}⚡ BURST ANOMALY — high error rate detected{RESET}")

    if event.is_duplicate:
        print(
            f"{DIM}{color}[{ts}] {event.level.value:<8} {src} "
            f"{event.message[:100]}  (×{event.occurrence_count}){RESET}"
        )
        return

    print(f"{color}[{ts}] {event.level.value:<8} {src} {event.message[:100]}{RESET}")

    if event.category and event.category != IssueCategory.UNKNOWN:
        cat_color = CATEGORY_COLORS.get(event.category, "")
        print(f"         {cat_color}{BOLD}[{event.category.value.upper()}]{RESET}")

    if event.suggestion:
        # Tag the source of the suggestion so you can see the cache/LLM at work
        src_tag = ""
        if hasattr(event, "_suggestion_source"):
            src_tag = f"  {DIM}({event._suggestion_source}){RESET}"

        lines = event.suggestion.strip().splitlines()
        print(f"         {CYAN}↳ Suggestion:{RESET}{src_tag}")
        for line in lines:
            line = line.strip()
            if line:
                print(f"           {DIM}{line}{RESET}")
        print()


def print_summary(detector: DetectionEngine, suggester: SuggestionEngine,
                  streamer=None):
    print(f"\n{BOLD}{'─'*58}{RESET}")
    print(f"{BOLD}  LogIQ Session Summary{RESET}")
    print(f"{'─'*58}")
    d = detector.get_stats()
    s = suggester.get_stats()
    c = s["cache"]
    print(f"  Events analyzed    : {d['total_analyzed']}")
    print(f"  Rules matched      : {d['rules_matched']}")
    print(f"  Anomalies detected : {d['anomalies_detected']}")
    print(f"  Duplicates skipped : {d['duplicates_suppressed']}")
    print(f"{'─'*58}")
    print(f"  Suggestion engine:")
    print(f"    Rule hits        : {s['rule_hits']}")
    print(f"    Cache hits       : {s['cache_hits']}  ({c['hit_rate_pct']}% hit rate)")
    print(f"    LLM calls made   : {s['llm_calls']}")
    print(f"    LLM timeouts     : {s['llm_timeouts']}")
    print(f"    LLM errors       : {s['llm_errors']}")
    print(f"    Cache backend    : {c['backend']}")
    if streamer:
        r = streamer.get_stats()
        print(f"{'─'*58}")
        print(f"  Lines read         : {r.get('lines_read', 0)}")
        print(f"  Parse errors       : {r.get('parse_errors', 0)}")
    print(f"{'─'*58}\n")


# ---------------------------------------------------------------------------
# Demo log lines — include some UNKNOWN errors to trigger LLM
# ---------------------------------------------------------------------------

DEMO_LINES = [
    "2024-01-15 10:00:01,123 INFO  app.server: Server started on port 8080",
    "2024-01-15 10:00:10,789 INFO  app.server: GET /api/health 200 OK (12ms)",
    "2024-01-15 10:00:15,012 WARNING app.cache: Cache hit rate low: 23%",
    # Known errors — will match rules, no LLM needed
    "2024-01-15 10:00:20,345 ERROR app.db: Connection refused to postgres://db:5432/myapp",
    "2024-01-15 10:00:21,456 ERROR app.db: Connection refused to postgres://db:5432/myapp",
    "2024-01-15 10:00:22,567 ERROR app.db: Connection refused to postgres://db:5432/myapp",
    "2024-01-15 10:00:25,789 ERROR app.http: Read timeout connecting to payment-service:443",
    "2024-01-15 10:00:30,901 CRITICAL app.memory: java.lang.OutOfMemoryError: Java heap space",
    # Unknown errors — will fall through to LLM
    "2024-01-15 10:00:36,100 ERROR app.worker: Celery worker lost connection to broker after 3 retries",
    "2024-01-15 10:00:38,200 ERROR app.grpc: UNAVAILABLE: upstream connect error or disconnect/reset before headers. reset reason: connection failure",
    "2024-01-15 10:00:40,300 ERROR app.kafka: org.apache.kafka.common.errors.TimeoutException: Topic logiq-events not present in metadata after 60000 ms",
    # Known errors continue
    "2024-01-15 10:00:45,890 ERROR app.db: Too many connections to database (max_connections=100)",
    '{"timestamp":"2024-01-15T10:00:55Z","level":"error","message":"No space left on device","service":"file-processor"}',
    "2024-01-15 10:01:00,456 ERROR app.import: ModuleNotFoundError: No module named 'redis'",
    "2024-01-15 10:01:05,012 INFO  app.server: Graceful shutdown initiated",
]


# ---------------------------------------------------------------------------
# Run modes
# ---------------------------------------------------------------------------

async def run_demo(detector: DetectionEngine, suggester: SuggestionEngine):
    llm_status = (
        f"{GREEN}LLM enabled ({suggester.provider}){RESET}"
        if suggester.enabled
        else f"{YELLOW}LLM disabled — rule-based only{RESET}"
    )
    print(f"\n{BOLD}{CYAN}{'═'*58}")
    print("  LogIQ  —  Real-time Log Analyzer  (Phase 3)")
    print(f"{'═'*58}{RESET}")
    print(f"{DIM}  Detection engine : {len(detector.rules)} rules loaded")
    print(f"  Suggestion engine: {llm_status}")
    print(f"  Log lines        : {len(DEMO_LINES)}{RESET}\n")

    streamer = TestStreamer(DEMO_LINES)
    async for event in streamer.stream():
        # Stage 1: detection + classification
        analyzed = detector.analyze(event)
        # Stage 2: LLM suggestion (async, cached)
        enriched = await suggester.enrich(analyzed)
        print_event(enriched)
        await asyncio.sleep(0.15)

    print_summary(detector, suggester)
    print(f"{GREEN}Phase 4 will add: Slack/email alerting.{RESET}\n")


async def run_file(path: str, detector: DetectionEngine,
                   suggester: SuggestionEngine, from_start: bool = False):
    print(f"\n{BOLD}{CYAN}=== LogIQ — Watching: {path} ==={RESET}")
    print(f"{DIM}Press Ctrl+C to stop.{RESET}\n")

    streamer = LogStreamer(source=path, start_from_end=not from_start)
    try:
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGTERM, streamer.stop)
    except (NotImplementedError, AttributeError):
        pass

    try:
        async for event in streamer.stream():
            analyzed = detector.analyze(event)
            enriched = await suggester.enrich(analyzed)
            print_event(enriched)
    except KeyboardInterrupt:
        pass
    finally:
        print_summary(detector, suggester, streamer)


async def run_stdin(detector: DetectionEngine, suggester: SuggestionEngine):
    print(f"\n{BOLD}{CYAN}=== LogIQ — stdin mode ==={RESET}\n")
    streamer = LogStreamer(source="-")
    try:
        async for event in streamer.stream():
            analyzed = detector.analyze(event)
            enriched = await suggester.enrich(analyzed)
            print_event(enriched)
    except KeyboardInterrupt:
        pass
    finally:
        print_summary(detector, suggester)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="LogIQ — Real-time intelligent log analyzer"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--file",  "-f", metavar="PATH", help="Log file to tail")
    group.add_argument("--stdin", action="store_true",  help="Read from stdin")
    group.add_argument("--demo",  action="store_true",  help="Run with demo log lines")
    parser.add_argument("--from-start", action="store_true",
                        help="Replay file from beginning")
    parser.add_argument("--rules", default="config/rules.yaml",
                        metavar="PATH", help="Path to rules YAML")
    parser.add_argument("--no-llm", action="store_true",
                        help="Disable LLM calls (rule-based only)")
    parser.add_argument("--provider", default="anthropic",
                        choices=["anthropic", "openai"],
                        help="LLM provider (default: anthropic)")
    args = parser.parse_args()

    # Boot detection engine
    try:
        detector = DetectionEngine(rules_path=args.rules)
    except FileNotFoundError as e:
        print(f"\033[31mError: {e}\033[0m")
        sys.exit(1)

    # Boot suggestion engine
    llm_enabled = not args.no_llm and bool(
        os.getenv("ANTHROPIC_API_KEY") or os.getenv("OPENAI_API_KEY")
    )
    if not args.no_llm and not llm_enabled:
        print(
            f"{YELLOW}[LogIQ] No API key found — running in rule-based mode.\n"
            f"        Set ANTHROPIC_API_KEY to enable LLM suggestions.\n"
            f"        Or use --no-llm to suppress this message.{RESET}\n"
        )

    suggester = SuggestionEngine(
        provider=args.provider,
        enabled=llm_enabled,
        fallback_only=True,
    )

    if args.file:
        if not Path(args.file).exists():
            print(f"\033[31mError: File not found: {args.file}\033[0m")
            sys.exit(1)
        asyncio.run(run_file(args.file, detector, suggester,
                             from_start=args.from_start))
    elif args.stdin:
        asyncio.run(run_stdin(detector, suggester))
    else:
        asyncio.run(run_demo(detector, suggester))


if __name__ == "__main__":
    main()
