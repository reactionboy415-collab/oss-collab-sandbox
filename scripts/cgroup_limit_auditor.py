"""
Cgroup Resource Limit & OOM Killer Risk Auditor

This script inspects the Linux control group (cgroup) constraints applied to the current
process environment. It identifies memory and CPU limits, calculates headroom,
detects CPU throttling, and audits OOM scores for processes within the same namespace.
Works with both cgroup v1 and v2.
"""

import os
import sys
import json
import pathlib
from typing import Dict, List, Optional, Union, Any
from dataclasses import dataclass, asdict

# Constants for cgroup paths
CGROUP_ROOT = pathlib.Path("/sys/fs/cgroup")
PROC_SELF_CGROUP = pathlib.Path("/proc/self/cgroup")
PROC_DIR = pathlib.Path("/proc")

@dataclass
class MemoryMetrics:
    limit_bytes: Optional[int]
    usage_bytes: int
    utilization_pct: float
    headroom_bytes: Optional[int]
    oom_control_enabled: bool = True

@dataclass
class CPUMetrics:
    quota_us: Optional[int]
    period_us: Optional[int]
    cpu_count_limit: Optional[float]
    throttled_periods: int
    total_periods: int
    throttling_pct: float

@dataclass
class ProcessOOMInfo:
    pid: int
    comm: str
    oom_score: int
    oom_score_adj: int

class CgroupAuditor:
    """Audits cgroup constraints and resource usage for the current environment."""

    def __init__(self) -> None:
        self.is_v2 = self._detect_cgroup_v2()

    def _detect_cgroup_v2(self) -> bool:
        """Determines if the system is using cgroup v2."""
        # In v2, /sys/fs/cgroup/cgroup.controllers exists
        return (CGROUP_ROOT / "cgroup.controllers").exists()

    def _read_file(self, path: pathlib.Path) -> str:
        try:
            return path.read_text().strip()
        except (FileNotFoundError, PermissionError):
            return ""

    def _safe_int(self, value: str) -> Optional[int]:
        try:
            # Handle 'max' as a special case for cgroup v2
            if value == "max":
                return None
            return int(value)
        except (ValueError, TypeError):
            return None

    def get_memory_metrics(self) -> MemoryMetrics:
        """Parses memory controller data for the current cgroup."""
        limit = None
        usage = 0

        if self.is_v2:
            limit_str = self._read_file(CGROUP_ROOT / "memory.max")
            limit = self._safe_int(limit_str)
            usage = self._safe_int(self._read_file(CGROUP_ROOT / "memory.current")) or 0
        else:
            # Try to find memory controller path for v1
            # This assumes standard mounting logic
            mem_path = CGROUP_ROOT / "memory"
            limit = self._safe_int(self._read_file(mem_path / "memory.limit_in_bytes"))
            usage = self._safe_int(self._read_file(mem_path / "memory.usage_in_bytes")) or 0

        # Some environments return very large numbers (e.g. 2^63 - 4096) for 'no limit'
        if limit and limit > 2**60:
            limit = None

        utilization = (usage / limit * 100) if limit else 0.0
        headroom = (limit - usage) if limit else None

        return MemoryMetrics(
            limit_bytes=limit,
            usage_bytes=usage,
            utilization_pct=round(utilization, 2),
            headroom_bytes=headroom
        )

    def get_cpu_metrics(self) -> CPUMetrics:
        """Parses CPU controller data and throttling statistics."""
        quota, period = None, None
        throttled_periods, total_periods = 0, 0

        if self.is_v2:
            cpu_max = self._read_file(CGROUP_ROOT / "cpu.max").split()
            if len(cpu_max) >= 1:
                quota = self._safe_int(cpu_max[0])
            if len(cpu_max) >= 2:
                period = self._safe_int(cpu_max[1])
            
            stat_lines = self._read_file(CGROUP_ROOT / "cpu.stat").splitlines()
            for line in stat_lines:
                if line.startswith("nr_periods"):
                    total_periods = int(line.split()[1])
                elif line.startswith("nr_throttled"):
                    throttled_periods = int(line.split()[1])
        else:
            cpu_path = CGROUP_ROOT / "cpu"
            quota = self._safe_int(self._read_file(cpu_path / "cpu.cfs_quota_us"))
            period = self._safe_int(self._read_file(cpu_path / "cpu.cfs_period_us"))
            
            stat_lines = self._read_file(cpu_path / "cpu.stat").splitlines()
            for line in stat_lines:
                if line.startswith("nr_periods"):
                    total_periods = int(line.split()[1])
                elif line.startswith("nr_throttled"):
                    throttled_periods = int(line.split()[1])

        # Handle -1 (no limit) in v1
        if quota == -1: quota = None
        
        cpu_count_limit = (quota / period) if (quota and period) else None
        throttling_pct = (throttled_periods / total_periods * 100) if total_periods > 0 else 0.0

        return CPUMetrics(
            quota_us=quota,
            period_us=period,
            cpu_count_limit=cpu_count_limit,
            throttled_periods=throttled_periods,
            total_periods=total_periods,
            throttling_pct=round(throttling_pct, 2)
        )

    def get_oom_risks(self) -> List[ProcessOOMInfo]:
        """Audits /proc to find OOM scores for processes in the current namespace."""
        processes = []
        for pid_dir in PROC_DIR.glob("[0-9]*"):
            try:
                pid = int(pid_dir.name)
                comm = self._read_file(pid_dir / "comm")
                oom_score = int(self._read_file(pid_dir / "oom_score") or 0)
                oom_score_adj = int(self._read_file(pid_dir / "oom_score_adj") or 0)
                
                processes.append(ProcessOOMInfo(
                    pid=pid,
                    comm=comm,
                    oom_score=oom_score,
                    oom_score_adj=oom_score_adj
                ))
            except (ValueError, PermissionError):
                continue
        
        # Sort by oom_score descending (highest risk first)
        return sorted(processes, key=lambda x: x.oom_score, reverse=True)

    def audit(self) -> Dict[str, Any]:
        """Executes full audit and flags saturation and throttling risks."""
        mem = self.get_memory_metrics()
        cpu = self.get_cpu_metrics()
        oom = self.get_oom_risks()

        risks = []
        if mem.utilization_pct > 90:
            risks.append("Saturation Risk: Memory usage is > 90% of cgroup limit.")
        if cpu.throttling_pct > 5:
            risks.append("Throttling Risk: High frequency of CPU throttling detected.")
        
        # Find top targets for OOM killer
        high_risk_oom = [p for p in oom if p.oom_score > 500]
        if high_risk_oom:
            risks.append(f"OOM Risk: {len(high_risk_oom)} processes have high OOM scores (>500).")

        return {
            "cgroup_version": 2 if self.is_v2 else 1,
            "memory": asdict(mem),
            "cpu": asdict(cpu),
            "oom_leaderboard": [asdict(p) for p in oom[:5]],
            "saturation_risks": risks
        }

if __name__ == "__main__":
    auditor = CgroupAuditor()
    report = auditor.audit()
    
    print("=== Cgroup Resource Audit Report ===")
    print(f"Cgroup Version: v{report['cgroup_version']}")
    
    mem = report['memory']
    limit_display = f"{mem['limit_bytes'] / 1024**2:.2f} MiB" if mem['limit_bytes'] else "Unlimited"
    print(f"\nMemory:\n  Usage: {mem['usage_bytes'] / 1024**2:.2f} MiB / {limit_display}")
    print(f"  Utilization: {mem['utilization_pct']}% / Headroom: {((mem['headroom_bytes'] or 0) / 1024**2):.2f} MiB")

    cpu = report['cpu']
    quota_display = f"{cpu['cpu_count_limit']:.2f} cores" if cpu['cpu_count_limit'] else "Unlimited"
    print(f"\nCPU:\n  Limit: {quota_display}")
    print(f"  Throttling: {cpu['throttling_pct']}% of periods ({cpu['throttled_periods']}/{cpu['total_periods']})")

    print("\nTop OOM Killer Targets:")
    for proc in report['oom_leaderboard']:
        print(f"  PID {proc['pid']:<7} {proc['comm']:<20} Score: {proc['oom_score']:<5} Adj: {proc['oom_score_adj']}")

    if report['saturation_risks']:
        print("\n[!] DIAGNOSTIC ALERTS:")
        for risk in report['saturation_risks']:
            print(f"  - {risk}")
    else:
        print("\n[+] No immediate saturation risks detected.")

    # Exit code indicates if risks were found
    sys.exit(1 if report['saturation_risks'] else 0)
",
  "commit_subject": "feat: add cgroup resource constraint and OOM risk auditor"
}