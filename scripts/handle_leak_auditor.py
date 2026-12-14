"""
File Descriptor & Resource Handle Leak Auditor

This utility provides a diagnostic framework to snapshot, categorize, and diff
system handles (files, pipes, sockets, and anonymous inodes). It is designed to
identify leakage points and ghost-references to deleted files in long-running
processes.

Usage:
    auditor = ResourceAuditor(pid=os.getpid())
    snapshot1 = auditor.take_snapshot()
    # ... perform operations ...
    snapshot2 = auditor.take_snapshot()
    diff = auditor.compare(snapshot1, snapshot2)
    auditor.report_leaks(diff)
"""

import os
import sys
import logging
import resource
import tracemalloc
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Any
from pathlib import Path
from collections import Counter

try:
    import psutil
except ImportError:
    print("Error: 'psutil' library is required. Install with: pip install psutil")
    sys.exit(1)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("LeakAuditor")

@dataclass(frozen=True)
class FDHandle:
    """Represents a single file descriptor and its metadata."""
    fd: int
    path: str
    handle_type: str  # 'file', 'socket', 'pipe', 'anon_inode', 'char_dev'
    is_deleted: bool = False
    inode: Optional[int] = None

@dataclass
class AuditSnapshot:
    """A collection of resource handles at a specific point in time."""
    timestamp: float
    pid: int
    handles: Dict[int, FDHandle] = field(default_factory=dict)
    total_count: int = 0
    limits: Dict[str, int] = field(default_factory=dict)

class ResourceAuditor:
    """
    Audits open resource handles for a process tree to detect leaks.
    """

    def __init__(self, pid: Optional[int] = None, enable_tracemalloc: bool = False):
        self.pid = pid or os.getpid()
        self.process = psutil.Process(self.pid)
        
        if enable_tracemalloc and not tracemalloc.is_tracing():
            tracemalloc.start()
            logger.info("tracemalloc enabled for traceback association.")

    def _get_fd_type(self, fd: int, path: str) -> str:
        """Determines the category of a file descriptor."""
        if path.startswith("socket:"):
            return "socket"
        if path.startswith("pipe:"):
            return "pipe"
        if path.startswith("anon_inode:"):
            return "anon_inode"
        if path.startswith("/dev/"):
            return "char_dev"
        return "file"

    def _check_limits(self) -> Dict[str, int]:
        """Queries the operating system for NOFILE limits."""
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        return {"soft": soft, "hard": hard}

    def take_snapshot(self) -> AuditSnapshot:
        """
        Captures the current state of all open FDs for the process.
        """
        import time
        snapshot = AuditSnapshot(
            timestamp=time.time(),
            pid=self.pid,
            limits=self._check_limits()
        )

        try:
            # On Linux, /proc/[pid]/fd provides the most accurate raw mapping
            fd_dir = f"/proc/{self.pid}/fd"
            if os.path.exists(fd_dir):
                for fd_str in os.listdir(fd_dir):
                    try:
                        fd = int(fd_str)
                        # readlink shows the target file or pseudo-path
                        path = os.readlink(f"{fd_dir}/{fd_str}")
                        is_deleted = "(deleted)" in path
                        h_type = self._get_fd_type(fd, path)
                        
                        snapshot.handles[fd] = FDHandle(
                            fd=fd,
                            path=path,
                            handle_type=h_type,
                            is_deleted=is_deleted
                        )
                    except (OSError, ValueError):
                        continue
            else:
                # Fallback for non-Linux using psutil cross-platform methods
                for conn in self.process.connections(kind='all'):
                    snapshot.handles[conn.fd] = FDHandle(
                        fd=conn.fd,
                        path=f"{conn.family.name}:{conn.laddr}",
                        handle_type="socket"
                    )
                for f in self.process.open_files():
                    snapshot.handles[f.fd] = FDHandle(
                        fd=f.fd,
                        path=f.path,
                        handle_type="file"
                    )
        except psutil.AccessDenied:
            logger.error(f"Access denied to process {self.pid} resources.")

        snapshot.total_count = len(snapshot.handles)
        self._log_proximity_alert(snapshot)
        return snapshot

    def _log_proximity_alert(self, snapshot: AuditSnapshot):
        """Warns if handle count is approaching system limits."""
        usage_pct = (snapshot.total_count / snapshot.limits['soft']) * 100
        if usage_pct > 80:
            logger.warning(f"CRITICAL: FD usage at {usage_pct:.1f}% of soft limit ({snapshot.total_count}/{snapshot.limits['soft']})")
        elif usage_pct > 50:
            logger.info(f"FD usage at {usage_pct:.1f}% of soft limit.")

    def compare(self, start: AuditSnapshot, end: AuditSnapshot) -> Dict[str, Any]:
        """
        Identifies handles present in 'end' but not in 'start'.
        """
        leaked_fds = set(end.handles.keys()) - set(start.handles.keys())
        results = {
            "leaked_count": len(leaked_fds),
            "leaked_handles": [end.handles[fd] for fd in leaked_fds],
            "ghost_files": [h for h in end.handles.values() if h.is_deleted],
            "type_summary": Counter(h.handle_type for h in end.handles.values())
        }
        return results

    def report_leaks(self, diff: Dict[str, Any]):
        """Prints a formatted diagnostic report of potential leaks."""
        print("\n" + "="*60)
        print("RESOURCE HANDLE AUDIT REPORT")
        print("="*60)
        
        if diff["leaked_count"] == 0:
            print("SUCCESS: No new file descriptors leaked between snapshots.")
        else:
            print(f"ALERT: Detected {diff['leaked_count']} leaked descriptors!")
            for handle in diff["leaked_handles"]:
                print(f"  [FD {handle.fd}] Type: {handle.handle_type:<10} Path: {handle.path}")

        if diff["ghost_files"]:
            print("\nWARNING: Ghost files detected (open but deleted from disk):")
            for ghost in diff["ghost_files"]:
                print(f"  [FD {ghost.fd}] {ghost.path}")

        print("\nCurrent Handle Distribution:")
        for h_type, count in diff["type_summary"].items():
            print(f"  {h_type:<12}: {count}")
        print("="*60 + "\n")

def main():
    """Example usage of the leak auditor."""
    auditor = ResourceAuditor()
    
    print("Taking baseline snapshot...")
    baseline = auditor.take_snapshot()
    
    # Simulate a leak
    leaked_files = []
    print("Simulating resource allocation (opening temporary pipes/files)...")
    for _ in range(5):
        leaked_files.append(os.pipe())
    
    print("Taking comparison snapshot...")
    current = auditor.take_snapshot()
    
    diff = auditor.compare(baseline, current)
    auditor.report_leaks(diff)

    # Cleanup simulation (in production, this is what the auditor helps debug)
    for r, w in leaked_files:
        os.close(r)
        os.close(w)

if __name__ == "__main__":
    main()