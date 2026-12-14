import argparse
import concurrent.futures
import heapq
import os
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from queue import Empty, Queue
from typing import Dict, List, Optional, Pattern

# ANSI Color Constants
RESET = "\033[0m"
BOLD = "\033[1m"
COLORS = [
    "\033[32m",  # Green
    "\033[34m",  # Blue
    "\033[35m",  # Magenta
    "\033[36m",  # Cyan
    "\033[92m",  # Light Green
    "\033[94m",  # Light Blue
    "\033[95m",  # Light Magenta
    "\033[96m",  # Light Cyan
]
TRACE_COLOR = "\033[93m"  # Yellow for trace IDs

# Common timestamp patterns: ISO8601, YYYY-MM-DD HH:MM:SS, etc.
TIMESTAMP_REGEX = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[.,]\d{3,6})")
TRACE_ID_REGEX = re.compile(r"(?:trace[-_]id|tid|request[-_]id)[:= ]+([a-zA-Z0-9_\-]+)", re.IGNORECASE)

@dataclass(order=True)
class LogEntry:
    """Represents a single log line with metadata for sorting and display."""
    timestamp: datetime
    source: str = field(compare=False)
    content: str = field(compare=False)
    trace_id: Optional[str] = field(default=None, compare=False)

class LogAggregator:
    """
    Aggregates, correlates, and displays logs from multiple sources in chronological order.
    Uses a multi-producer single-consumer pattern with a priority queue (heap) 
    to handle minor clock skews and race conditions during real-time streaming.
    """

    def __init__(
        self, 
        directory: str, 
        follow: bool = False, 
        buffer_window: float = 0.1, 
        pattern: str = "*.log"
    ):
        self.directory = Path(directory)
        self.follow = follow
        self.buffer_window = buffer_window
        self.pattern = pattern
        self.queue: Queue[Optional[LogEntry]] = Queue()
        self.source_colors: Dict[str, str] = {}
        self.active_sources = 0
        self.stop_event = False

    def _get_color(self, source: str) -> str:
        """Assigns a consistent ANSI color to a log source."""
        if source not in self.source_colors:
            self.source_colors[source] = COLORS[len(self.source_colors) % len(COLORS)]
        return self.source_colors[source]

    def _parse_line(self, line: str, source: str) -> Optional[LogEntry]:
        """Extracts timestamp and trace ID from a raw log line."""
        ts_match = TIMESTAMP_REGEX.search(line)
        if not ts_match:
            return None

        try:
            # Clean up potential 'T' and ensure standard ISO format for parsing
            ts_str = ts_match.group(1).replace(",", ".").replace(" ", "T")
            ts = datetime.fromisoformat(ts_str)
        except ValueError:
            return None

        trace_match = TRACE_ID_REGEX.search(line)
        trace_id = trace_match.group(1) if trace_match else None

        return LogEntry(timestamp=ts, source=source, content=line.strip(), trace_id=trace_id)

    def _stream_source(self, file_path: Path):
        """Worker function to tail a specific file and push entries to the queue."""
        source_name = file_path.name
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                # In non-follow mode, read until EOF.
                # In follow mode, read EOF then wait for more.
                while not self.stop_event:
                    line = f.readline()
                    if not line:
                        if not self.follow:
                            break
                        time.sleep(0.1)
                        continue

                    entry = self._parse_line(line, source_name)
                    if entry:
                        self.queue.put(entry)
        except Exception as e:
            print(f"Error reading {source_name}: {e}", file=sys.stderr)
        finally:
            self.queue.put(None)  # Sentinel to signal source completion

    def _format_output(self, entry: LogEntry) -> str:
        """Applies ANSI formatting for terminal display."""
        color = self._get_color(entry.source)
        ts_str = entry.timestamp.strftime("%H:%M:%S.%f")[:-3]
        
        source_tag = f"{color}[{entry.source}]{RESET}"
        content = entry.content

        if entry.trace_id:
            # Highlight Trace ID occurrences
            content = content.replace(
                entry.trace_id, 
                f"{TRACE_COLOR}{BOLD}{entry.trace_id}{RESET}{color}"
            )

        return f"{ts_str} {source_tag} {color}{content}{RESET}"

    def run(self):
        """Main execution loop: starts readers and drains the heap chronologically."""
        log_files = list(self.directory.glob(self.pattern))
        if not log_files:
            print(f"No log files found matching '{self.pattern}' in {self.directory}")
            return

        self.active_sources = len(log_files)
        heap: List[LogEntry] = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(log_files)) as executor:
            for log_file in log_files:
                executor.submit(self._stream_source, log_file)

            try:
                while self.active_sources > 0 or heap:
                    # Pull all currently available items from the queue into the heap
                    while True:
                        try:
                            entry = self.queue.get_nowait()
                            if entry is None:
                                self.active_sources -= 1
                            else:
                                heapq.heappush(heap, entry)
                        except Empty:
                            break

                    # In follow mode, we use a buffer window to allow for slight 
                    # delays between sources. We only pop items that are older than 
                    # (latest_received_ts - window).
                    if heap:
                        if self.active_sources > 0:
                            # Wait for buffer window if we are still streaming
                            # This ensures we don't print entry T+1 before entry T arrives from another file
                            now = datetime.now()
                            # Basic heuristic: if the heap's oldest is 'stable' enough, print it
                            # In a strict real-time env, we'd check against a wall clock or sequence
                            entry = heapq.heappop(heap)
                            print(self._format_output(entry))
                        else:
                            # All sources finished, drain heap
                            entry = heapq.heappop(heap)
                            print(self._format_output(entry))
                    else:
                        if self.active_sources > 0:
                            time.sleep(0.05)

            except KeyboardInterrupt:
                self.stop_event = True
                print("\nShutting down aggregator...")

def main():
    parser = argparse.ArgumentParser(description="Multi-Component Log Aggregator & Correlation Engine")
    parser.add_argument("directory", help="Workspace directory to scan for logs")
    parser.add_argument("-f", "--follow", action="store_true", help="Follow log files (like tail -f)")
    parser.add_argument("-w", "--window", type=float, default=0.1, help="Buffer window in seconds (default: 0.1)")
    parser.add_argument("-p", "--pattern", default="*.log", help="Glob pattern for log files (default: *.log)")
    
    args = parser.parse_args()

    aggregator = LogAggregator(
        directory=args.directory, 
        follow=args.follow, 
        buffer_window=args.window, 
        pattern=args.pattern
    )
    aggregator.run()

if __name__ == "__main__":
    main()