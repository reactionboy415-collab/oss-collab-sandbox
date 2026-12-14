import os
import json
import time
import argparse
from dataclasses import dataclass, asdict, field
from typing import List, Dict, Optional, Any

@dataclass
class ThreadMetrics:
    """Container for individual thread scheduling metrics."""
    tid: int
    name: Optional[str] = None
    voluntary_switches: int = 0
    involuntary_switches: int = 0
    run_queue_wait_ns: int = 0

@dataclass
class ProcessMetrics:
    """Container for process-level scheduling metrics and its threads."""
    pid: int
    comm: str
    voluntary_switches: int = 0
    involuntary_switches: int = 0
    run_queue_wait_ns: int = 0
    starvation_ratio: float = 0.0
    threads: List[ThreadMetrics] = field(default_factory=list)

class CPUSchedulerAuditor:
    """
    Audits CPU scheduling health by analyzing /proc filesystem entries.
    Focuses on context switches and run-queue latency to detect CPU starvation.
    """

    def __init__(self, target_uid: Optional[int] = None):
        # Default to current user if no UID provided
        self.target_uid = target_uid if target_uid is not None else os.getuid()

    def _get_proc_value(self, path: str, key: str) -> int:
        """Helper to parse specific keys from /proc/[pid]/status."""
        try:
            with open(path, 'r') as f:
                for line in f:
                    if line.startswith(key):
                        return int(line.split(':')[1].strip())
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            pass
        return 0

    def _get_schedstat(self, path: str) -> int:
        """
        Parses /proc/[pid]/schedstat or /proc/[pid]/task/[tid]/schedstat.
        Format: <time_on_cpu> <run_queue_wait_ns> <timeslices>
        """
        try:
            with open(path, 'r') as f:
                content = f.read().split()
                if len(content) >= 2:
                    return int(content[1])  # Wait time is the second field
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            pass
        return 0

    def _get_comm(self, pid: int) -> str:
        """Get process name from /proc/[pid]/comm."""
        try:
            with open(f"/proc/{pid}/comm", 'r') as f:
                return f.read().strip()
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            return "unknown"

    def collect_metrics(self) -> List[ProcessMetrics]:
        """Scans /proc for processes owned by the target UID and aggregates stats."""
        metrics_list = []
        
        try:
            pids = [d for d in os.listdir('/proc') if d.isdigit()]
        except PermissionError:
            return []

        for pid_str in pids:
            pid = int(pid_str)
            try:
                stat_info = os.stat(f"/proc/{pid}")
                if stat_info.st_uid != self.target_uid:
                    continue

                # Process level data
                vol = self._get_proc_value(f"/proc/{pid}/status", "voluntary_ctxt_switches")
                invol = self._get_proc_value(f"/proc/{pid}/status", "nonvoluntary_ctxt_switches")
                wait_ns = self._get_schedstat(f"/proc/{pid}/schedstat")
                
                total_switches = vol + invol
                starvation = (invol / total_switches) if total_switches > 0 else 0.0

                p_metric = ProcessMetrics(
                    pid=pid,
                    comm=self._get_comm(pid),
                    voluntary_switches=vol,
                    involuntary_switches=invol,
                    run_queue_wait_ns=wait_ns,
                    starvation_ratio=starvation
                )

                # Thread level data
                task_dir = f"/proc/{pid}/task"
                if os.path.isdir(task_dir):
                    for tid_str in os.listdir(task_dir):
                        tid = int(tid_str)
                        t_vol = self._get_proc_value(f"{task_dir}/{tid}/status", "voluntary_ctxt_switches")
                        t_invol = self._get_proc_value(f"{task_dir}/{tid}/status", "nonvoluntary_ctxt_switches")
                        t_wait = self._get_schedstat(f"{task_dir}/{tid}/schedstat")
                        
                        p_metric.threads.append(ThreadMetrics(
                            tid=tid,
                            name=self._get_comm(tid), # Reads thread-specific name if set
                            voluntary_switches=t_vol,
                            involuntary_switches=t_invol,
                            run_queue_wait_ns=t_wait
                        ))
                
                metrics_list.append(p_metric)
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue

        return sorted(metrics_list, key=lambda x: x.involuntary_switches, reverse=True)

    def run(self, output_json: bool = False):
        """Executes the audit and prints results."""
        results = self.collect_metrics()
        
        summary = {
            "timestamp": time.time(),
            "total_processes_audited": len(results),
            "processes": [asdict(p) for p in results]
        }

        if output_json:
            print(json.dumps(summary, indent=2))
            return

        # CLI Table Output
        print(f"{'PID':<8} {'COMM':<20} {'VOL':<10} {'INVOL':<10} {'WAIT(ms)':<12} {'STARVE%'}")
        print("-" * 70)
        for p in results[:20]:  # Top 20
            wait_ms = p.run_queue_wait_ns / 1_000_000
            print(f"{p.pid:<8} {p.comm[:19]:<20} {p.voluntary_switches:<10} {p.involuntary_switches:<10} {wait_ms:<12.2f} {p.starvation_ratio*100:>7.1f}%")

        if not results:
            print("No processes found for current user sandbox.")

def main():
    parser = argparse.ArgumentParser(description="CPU Scheduler Latency & Context Switch Auditor")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    parser.add_argument("--uid", type=int, help="Target UID to audit (defaults to current user)")
    args = parser.parse_args()

    auditor = CPUSchedulerAuditor(target_uid=args.uid)
    auditor.run(output_json=args.json)

if __name__ == "__main__":
    main()