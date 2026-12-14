"""
Transparent Hugepage (THP) & Paging Latency Auditor.

This utility monitors and analyzes memory performance characteristics related to
Transparent Hugepages and kernel compaction stalls. It provides process-level
and system-wide metrics to diagnose non-deterministic latency spikes.
"""

import argparse
import json
import logging
import os
import re
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional, Any

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("thp_auditor")

@dataclass
class THPMetrics:
    enabled_state: str
    defrag_policy: str
    fault_fallback: int
    collapse_alloc: int
    compact_stall: int
    timestamp: float

@dataclass
class ProcessMemorySnapshot:
    pid: int
    comm: str
    anon_huge_pages_kb: int
    rss_kb: int
    swap_kb: int
    thp_utilization_pct: float

class THPLatencyAuditor:
    """
    Implements multi-layered memory audit for THP and compaction overhead.
    """

    SYS_THP_PATH = "/sys/kernel/mm/transparent_hugepage/"
    VMSTAT_PATH = "/proc/vmstat"

    def __init__(self, pid: Optional[int] = None):
        self.target_pid = pid

    def get_sysfs_value(self, filename: str) -> str:
        """Reads and parses bracketed sysfs values (e.g., [always] madvise never)."""
        path = Path(self.SYS_THP_PATH) / filename
        if not path.exists():
            return "unknown"
        
        content = path.read_text().strip()
        match = re.search(r'\[(.*?)\]', content)
        return match.group(1) if match else content

    def get_vmstat_metrics(self) -> Dict[str, int]:
        """Extracts global kernel memory event counters."""
        metrics = {}
        targets = {"thp_fault_fallback", "thp_collapse_alloc", "compact_stall"}
        
        try:
            with open(self.VMSTAT_PATH, "r") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) == 2 and parts[0] in targets:
                        metrics[parts[0]] = int(parts[1])
        except FileNotFoundError:
            logger.error(f"{self.VMSTAT_PATH} not found.")
            
        return {t: metrics.get(t, 0) for t in targets}

    def get_process_smaps(self, pid: int) -> Optional[ProcessMemorySnapshot]:
        """Parses /proc/[pid]/smaps to calculate THP and Swap usage."""
        smaps_path = Path(f"/proc/{pid}/smaps")
        comm_path = Path(f"/proc/{pid}/comm")
        
        if not smaps_path.exists():
            return None

        total_anon_huge_kb = 0
        total_rss_kb = 0
        total_swap_kb = 0
        
        try:
            with open(smaps_path, "r") as f:
                for line in f:
                    if line.startswith("AnonHugePages:"):
                        total_anon_huge_kb += int(line.split()[1])
                    elif line.startswith("Rss:"):
                        total_rss_kb += int(line.split()[1])
                    elif line.startswith("Swap:"):
                        total_swap_kb += int(line.split()[1])
            
            comm = comm_path.read_text().strip() if comm_path.exists() else "unknown"
            
            utilization = (total_anon_huge_kb / total_rss_kb * 100) if total_rss_kb > 0 else 0.0
            
            return ProcessMemorySnapshot(
                pid=pid,
                comm=comm,
                anon_huge_pages_kb=total_anon_huge_kb,
                rss_kb=total_rss_kb,
                swap_kb=total_swap_kb,
                thp_utilization_pct=round(utilization, 2)
            )
        except (IOError, ValueError) as e:
            logger.debug(f"Failed to read smaps for PID {pid}: {e}")
            return None

    def audit(self) -> Dict[str, Any]:
        """Performs a complete diagnostic audit."""
        vmstat = self.get_vmstat_metrics()
        sys_config = {
            "enabled": self.get_sysfs_value("enabled"),
            "defrag": self.get_sysfs_value("defrag")
        }

        process_data = None
        if self.target_pid:
            process_data = self.get_process_smaps(self.target_pid)

        report = {
            "system_config": sys_config,
            "vmstat_counters": vmstat,
            "process_snapshot": asdict(process_data) if process_data else None,
            "recommendations": self.generate_recommendations(sys_config, vmstat)
        }
        return report

    def generate_recommendations(self, config: Dict[str, str], vmstat: Dict[str, int]) -> List[str]:
        """Analyzes metrics to suggest performance optimizations."""
        rec = []
        
        if config["enabled"] == "always" and vmstat["thp_fault_fallback"] > 1000:
            rec.append("High THP fault fallbacks detected. Consider setting THP to 'madvise' to prevent allocation stalls in non-critical regions.")
        
        if config["defrag"] == "always" and vmstat["compact_stall"] > 0:
            rec.append("Direct compaction is enabled ('always'). This causes synchronous stalls. Suggest setting 'defrag' to 'madvise' or 'defer'.")

        if vmstat["compact_stall"] > 500:
            rec.append("High compaction stall count. Check for extreme memory fragmentation or increase vm.extfrag_threshold via sysctl.")

        if not rec:
            rec.append("No immediate THP bottlenecks detected.")
            
        return rec

def main():
    parser = argparse.ArgumentParser(description="THP and Paging Latency Auditor")
    parser.add_argument("--pid", type=int, help="Specific PID to audit in smaps")
    parser.add_argument("--interval", type=int, default=0, help="If set, monitor counters every N seconds")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")

    args = parser.parse_args()
    auditor = THPLatencyAuditor(pid=args.pid)

    try:
        if args.interval > 0:
            logger.info(f"Starting continuous monitoring every {args.interval}s. Press Ctrl+C to stop.")
            while True:
                report = auditor.audit()
                if args.json:
                    print(json.dumps(report))
                else:
                    logger.info(f"Stalls: {report['vmstat_counters']['compact_stall']} | Fallbacks: {report['vmstat_counters']['thp_fault_fallback']}")
                time.sleep(args.interval)
        else:
            report = auditor.audit()
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print("\n=== THP Latency Audit Report ===")
                print(f"THP Enabled: {report['system_config']['enabled']}")
                print(f"Defrag Policy: {report['system_config']['defrag']}")
                print(f"Global Compaction Stalls: {report['vmstat_counters']['compact_stall']}")
                print(f"Global THP Fallbacks: {report['vmstat_counters']['thp_fault_fallback']}")
                
                if report['process_snapshot']:
                    p = report['process_snapshot']
                    print(f"\n--- Process Stat (PID: {p['pid']} [{p['comm']}]) ---")
                    print(f"  RSS: {p['rss_kb']} KB")
                    print(f"  THP: {p['anon_huge_pages_kb']} KB ({p['thp_utilization_pct']}% of RSS)")
                    print(f"  Swap: {p['swap_kb']} KB")
                
                print("\n--- Recommendations ---")
                for r in report['recommendations']:
                    print(f"* {r}")
    except KeyboardInterrupt:
        logger.info("Audit stopped by user.")
        sys.exit(0)

if __name__ == "__main__":
    main()", "commit_subject": "feat: add THP and Paging Latency diagnostic utility"}