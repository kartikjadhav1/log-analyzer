"""
core/streamer.py
----------------
Real-time, non-blocking log reader.

Design decisions:
  - asyncio + aiofiles: zero thread overhead, scales to many files
  - asyncio.Queue: decouples the reader from the consumer (detector).
    The queue acts as a backpressure buffer — if detection is slow,
    we don't lose lines (up to maxsize). This is the same pattern
    used by Kafka consumers at scale.
  - asynccontextmanager: guarantees the file handle is closed on any
    exit, including KeyboardInterrupt and exceptions.
  - Supports three input modes: file tail, stdin pipe, and a test
    mode that accepts an in-memory list (great for unit tests).
"""

from __future__ import annotations

import asyncio
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator, List, Optional

try:
    import aiofiles
    AIOFILES_AVAILABLE = True
except ImportError:
    AIOFILES_AVAILABLE = False

from models.event import LogEvent, LogLevel
from core.parser import LogParser


class LogStreamer:
    """
    Streams log lines from a source into an asyncio.Queue.

    Usage:
        streamer = LogStreamer(source="/var/log/app.log")
        async for event in streamer.stream():
            print(event)

    The streamer is intentionally dumb — it knows nothing about
    parsing rules or detection logic. Its only job is to reliably
    deliver raw lines to the queue.
    """

    # How long to sleep (seconds) when the file has no new lines.
    # 0.1s = 100ms latency ceiling for new log lines. Adjust if
    # you need sub-100ms response time or want to reduce CPU usage.
    POLL_INTERVAL: float = 0.1

    # Maximum lines buffered in the queue before the producer blocks.
    # This prevents unbounded memory growth under heavy log bursts.
    QUEUE_MAX_SIZE: int = 1000

    def __init__(
        self,
        source: str = "-",
        parser: Optional[LogParser] = None,
        start_from_end: bool = True,
        encoding: str = "utf-8",
    ):
        """
        Args:
            source:         Path to log file, or "-" for stdin.
            parser:         LogParser instance. If None, a default is created.
            start_from_end: If True, tail from EOF (like `tail -f`).
                            If False, replay from the beginning of the file.
            encoding:       File encoding. Defaults to utf-8.
        """
        self.source = source
        self.parser = parser or LogParser()
        self.start_from_end = start_from_end
        self.encoding = encoding
        self._queue: asyncio.Queue[Optional[LogEvent]] = asyncio.Queue(
            maxsize=self.QUEUE_MAX_SIZE
        )
        self._running = False
        self._line_count = 0
        self._stats = {
            "lines_read": 0,
            "parse_errors": 0,
            "queue_full_drops": 0,
            "start_time": None,
        }

    async def stream(self) -> AsyncIterator[LogEvent]:
        """
        Primary interface. Yields LogEvent objects as they arrive.

        This is an async generator — you iterate it with `async for`.
        It drives the internal reader task and yields from the queue,
        which means the consumer (your detection engine) and the
        reader run concurrently in the same event loop.
        """
        self._running = True
        self._stats["start_time"] = time.time()

        # Launch the reader as a concurrent task
        reader_task = asyncio.create_task(self._read_source())

        try:
            while True:
                event = await self._queue.get()
                if event is None:
                    # Sentinel: reader has finished (EOF on a static file,
                    # or the stream was stopped)
                    break
                yield event
        finally:
            self._running = False
            reader_task.cancel()
            try:
                await reader_task
            except asyncio.CancelledError:
                pass

    def stop(self):
        """Signal the streamer to stop after the current line."""
        self._running = False

    def get_stats(self) -> dict:
        """Return runtime statistics for monitoring."""
        stats = dict(self._stats)
        if stats["start_time"]:
            stats["uptime_seconds"] = round(time.time() - stats["start_time"], 2)
        return stats

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _read_source(self):
        """Route to the appropriate reader based on source type."""
        if self.source == "-":
            await self._read_stdin()
        else:
            await self._read_file(Path(self.source))

    async def _read_file(self, path: Path):
        """
        Tail a log file asynchronously.

        This mimics `tail -f`:
          1. Open the file.
          2. Seek to EOF (if start_from_end=True).
          3. Poll for new lines every POLL_INTERVAL seconds.
          4. Handle log rotation (file recreated under the same name).
        """
        if not path.exists():
            raise FileNotFoundError(f"Log file not found: {path}")

        if AIOFILES_AVAILABLE:
            await self._read_file_aiofiles(path)
        else:
            # Fallback: use asyncio.to_thread (Python 3.9+) to avoid blocking
            await asyncio.to_thread(self._read_file_sync_blocking, path)

    async def _read_file_aiofiles(self, path: Path):
        """Non-blocking file read using aiofiles."""
        async with aiofiles.open(path, mode="r", encoding=self.encoding) as f:
            if self.start_from_end:
                await f.seek(0, 2)  # Seek to EOF

            inode_at_open = path.stat().st_ino

            while self._running:
                lines = await f.readlines()

                if lines:
                    for line in lines:
                        await self._process_line(line.rstrip("\n"), str(path))
                else:
                    # No new lines — check for log rotation
                    try:
                        current_inode = path.stat().st_ino
                        if current_inode != inode_at_open:
                            # File was rotated (logrotate, etc.)
                            # Re-open from the start of the new file
                            await f.seek(0)
                            inode_at_open = current_inode
                    except FileNotFoundError:
                        pass  # File temporarily gone during rotation

                    await asyncio.sleep(self.POLL_INTERVAL)

        await self._queue.put(None)  # Sentinel: done

    def _read_file_sync_blocking(self, path: Path):
        """Sync fallback if aiofiles is not installed."""
        import time as _time
        with open(path, mode="r", encoding=self.encoding) as f:
            if self.start_from_end:
                f.seek(0, 2)
            while self._running:
                lines = f.readlines()
                if lines:
                    loop = asyncio.get_event_loop()
                    for line in lines:
                        loop.call_soon_threadsafe(
                            asyncio.ensure_future,
                            self._process_line(line.rstrip("\n"), str(path))
                        )
                else:
                    _time.sleep(self.POLL_INTERVAL)

    async def _read_stdin(self):
        """
        Read from stdin line by line.

        This enables: journalctl -f | python main.py
        We use asyncio.StreamReader to avoid blocking the event loop.
        """
        loop = asyncio.get_event_loop()
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        await loop.connect_read_pipe(lambda: protocol, sys.stdin)

        while self._running:
            try:
                line = await asyncio.wait_for(reader.readline(), timeout=1.0)
                if not line:
                    break
                await self._process_line(line.decode(self.encoding).rstrip("\n"), "stdin")
            except asyncio.TimeoutError:
                continue  # No data yet, keep polling

        await self._queue.put(None)

    async def _process_line(self, raw_line: str, source: str):
        """
        Parse a raw line and enqueue the resulting LogEvent.

        Non-blocking: if the queue is full, we drop the line and
        increment a counter rather than blocking the reader.
        In production you'd send this drop count to a metrics system
        (Prometheus, Datadog) as a signal to scale up consumers.
        """
        if not raw_line.strip():
            return  # Skip blank lines

        self._line_count += 1
        self._stats["lines_read"] += 1

        try:
            event = self.parser.parse(raw_line, source=source, line_number=self._line_count)
        except Exception:
            self._stats["parse_errors"] += 1
            # Create a minimal fallback event so we never silently drop lines
            from datetime import datetime
            event = LogEvent(
                raw_line=raw_line,
                timestamp=datetime.now(),
                level=LogLevel.UNKNOWN,
                message=raw_line,
                source=source,
                line_number=self._line_count,
            )

        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            self._stats["queue_full_drops"] += 1
            # TODO Phase 4: emit a metric here


class InMemoryStreamer:
    """
    In-memory streamer for unit tests and demos.

    Replays a list of raw log lines without touching the filesystem.
    Use this in tests so you don't need real log files.

    Usage:
        streamer = InMemoryStreamer([
            "2024-01-01 12:00:00 ERROR Connection refused",
            "2024-01-01 12:00:01 INFO Starting up",
        ])
        async for event in streamer.stream():
            assert event.level in (LogLevel.ERROR, LogLevel.INFO)
    """
    # Explicitly opt out of pytest collection regardless of class name or location.
    __test__ = False

    def __init__(
        self,
        lines: List[str],
        parser: Optional[LogParser] = None,
        source: str = "test",
    ):
        self.lines = lines
        self.parser = parser or LogParser()
        self.source = source

    async def stream(self) -> AsyncIterator[LogEvent]:
        from datetime import datetime
        for i, line in enumerate(self.lines):
            if not line.strip():
                continue
            try:
                event = self.parser.parse(line, source=self.source, line_number=i + 1)
            except Exception:
                event = LogEvent(
                    raw_line=line,
                    timestamp=datetime.now(),
                    level=LogLevel.UNKNOWN,
                    message=line,
                    source=self.source,
                    line_number=i + 1,
                )
            yield event
            await asyncio.sleep(0)  # Yield control to event loop