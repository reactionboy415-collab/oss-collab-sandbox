"""
Page Cache Dirty Ratio & Writeback Pressure Auditor.

This utility monitors kernel page cache saturation and writeback behavior to identify
potential I/O stalls in shared environments. It tracks 'dirty' and 'writeback' memory
levels against system-wide watermarks defined in /proc/sys/vm/.
"""

import time
import logging
import os
import sys
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("page_cache_auditor")

@dataclass
class VMMetrics:
    """Snapshot of virtual memory metrics."""
    mem_total_kb: int
    dirty_kb: int
    writeback_kb: int
    dirty_ratio: int
    dirty_bg_ratio: int
    nr_dirtied: int
    nr_vmscan_write: int
    iowait_ticks: int
    total_ticks: int

class PageCacheAuditor:
    """Audits and reports on page cache pressure and writeback stalls."""

    PROC_MEMINFO = "/proc/meminfo"
    PROC_VMSTAT = "/proc/vmstat"
    PROC_STAT = "/proc/stat"
    DIRTY_RATIO_PATH = "/proc/sys/vm/dirty_ratio"
    DIRTY_BG_RATIO_PATH = "/proc/sys/vm/dirty_background_ratio"

    def __init__(self, interval: float = 2.0):
        self.interval = interval
        self.prev_metrics: Optional[VMMetrics] = None

    def _read_proc_file(self, path: str) -> Dict[str, str]:
        """Parses colon-separated or space-separated proc files into a dict."""
        data = {}
        if not os.path.exists(path):
            return data
        with open(path, "r") as f:
            for line in f:
                parts = line.replace(":", " ").split()
                if len(parts) >= 2:
                    data[parts[0]] = parts[1]
        return data

    def _get_sysctl_int(self, path: str) -> int:
        """Reads an integer from a sysctl file."""
        try:
            with open(path, "r") as f:
                return int(f.read().strip())
        except (IOError, ValueError):
            return 0

    def _get_cpu_ticks(self) -> Tuple[int, int]:
        """Returns (iowait_ticks, total_ticks) from /proc/stat."""
        try:
            with open(self.PROC_STAT, "r") as f:
                line = f.readline()
                if not line.startswith("cpu "):
                    return 0, 0
                parts = [int(x) for x in line.split()[1:]]
                # user, nice, system, idle, iowait, irq, softirq, steal, guest, guest_nice
                iowait = parts[4]
                total = sum(parts)
                return iowait, total
        except (IOError, IndexError, ValueError):
            return 0, 0

    def collect_metrics(self) -> VMMetrics:
        """Collects a full snapshot of system VM and I/O state."""
        meminfo = self._read_proc_file(self.PROC_MEMINFO)
        vmstat = self._read_proc_file(self.PROC_VMSTAT)
        iowait, total_ticks = self._get_cpu_ticks()

        return VMMetrics(
            mem_total_kb=int(meminfo.get("MemTotal", 0)),
            dirty_kb=int(meminfo.get("Dirty", 0)),
            writeback_kb=int(meminfo.get("Writeback", 0)),
            dirty_ratio=self._get_sysctl_int(self.DIRTY_RATIO_PATH),
            dirty_bg_ratio=self._get_sysctl_int(self.DIRTY_BG_RATIO_PATH),
            nr_dirtied=int(vmstat.get("nr_dirtied", 0)),
            nr_vmscan_write=int(vmstat.get("nr_vmscan_write", 0)),
            iowait_ticks=iowait,
            total_ticks=total_ticks
        )

    def audit_cycle(self):
        """Performs a single audit cycle and logs findings."""
        current = self.collect_metrics()
        if not current.mem_total_kb:
            logger.error("Could not read MemTotal. Is /proc mounted?")
            return

        # Calculate thresholds
        bg_thresh_kb = (current.mem_total_kb * current.dirty_bg_ratio) // 100
        fg_thresh_kb = (current.mem_total_kb * current.dirty_ratio) // 100
        
        dirty_pct = (current.dirty_kb / current.mem_total_kb) * 100
        
        # Detect rate of change if we have previous metrics
        churn_msg = ""
        iowait_pct = 0.0
        if self.prev_metrics:
            dirtied_diff = current.nr_dirtied - self.prev_metrics.nr_dirtied
            scan_write_diff = current.nr_vmscan_write - self.prev_metrics.nr_vmscan_write
            tick_diff = current.total_ticks - self.prev_metrics.total_ticks
            
            if tick_diff > 0:
                iowait_pct = ((current.iowait_ticks - self.prev_metrics.iowait_ticks) / tick_diff) * 100
            
            churn_msg = f" | Rate: {dirtied_diff} pages dirtied, {scan_write_diff} vmscan writes"

        status = f"Dirty: {current.dirty_kb/1024:.1f}MB ({dirty_pct:.1f}%) | Writeback: {current.writeback_kb/1024:.1f}MB | IOWait: {iowait_pct:.1f}%{churn_msg}"

        if current.dirty_kb >= fg_thresh_kb:
            logger.warning("CRITICAL: Dirty pages exceed foreground dirty_ratio! Blocking I/O expected. %s", status)
        elif current.dirty_kb >= bg_thresh_kb:
            logger.warning("WARNING: Dirty pages exceed background threshold. Kernel flushing active. %s", status)
        else:
            logger.info("OK: %s", status)

        self.prev_metrics = current

    def run(self):
        """Main execution loop."""
        logger.info("Starting Page Cache Pressure Auditor (Interval: %ds)", self.interval)
        logger.info("Target thresholds: Background=%d%%, Foreground=%d%%", 
                    self._get_sysctl_int(self.DIRTY_BG_RATIO_PATH),
                    self._get_sysctl_int(self.DIRTY_RATIO_PATH))
        
        try:
            while True:
                self.audit_cycle()
                time.sleep(self.interval)
        except KeyboardInterrupt:
            logger.info("Auditor stopped by user.")

if __name__ == "__main__":
    # Check for Linux environment
    if not sys.platform.startswith("linux"):
        print("This script requires a Linux environment with /proc filesystem.")
        sys.exit(1)

    auditor = PageCacheAuditor(interval=2.0)
    auditor.run()",
  "commit_subject": "feat: add page cache dirty ratio and writeback stall auditor"
}