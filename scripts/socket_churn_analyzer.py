import os
import time
import sys
import collections
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Set

# TCP State Mapping (standard kernel hex codes)
TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

@dataclass
class SocketMetrics:
    """Container for snapshot metrics of the TCP stack."""
    timestamp: float
    state_counts: Dict[str, int]
    ephemeral_used: int
    ephemeral_total: int
    process_attribution: Dict[int, Dict[str, int]]  # PID -> {State: Count}
    inode_to_pid: Dict[int, int]

class SocketChurnAnalyzer:
    """
    Analyzes ephemeral port usage and socket state transitions to identify
    leaks and predict exhaustion in high-concurrency environments.
    """

    def __init__(self):
        self.history: collections.deque = collections.deque(maxlen=10)
        self.ephemeral_min, self.ephemeral_max = self._get_ephemeral_range()
        self.ephemeral_capacity = self.ephemeral_max - self.ephemeral_min + 1

    def _get_ephemeral_range(self) -> Tuple[int, int]:
        """Reads the system ephemeral port range from procfs."""
        try:
            with open("/proc/sys/net/ipv4/ip_local_port_range", "r") as f:
                parts = f.read().split()
                return int(parts[0]), int(parts[1])
        except (IOError, IndexError, ValueError):
            return 32768, 60999

    def _get_kernel_config(self) -> Dict[str, int]:
        """Reads relevant kernel parameters for TCP performance."""
        configs = {
            "tcp_tw_reuse": "/proc/sys/net/ipv4/tcp_tw_reuse",
            "tcp_fin_timeout": "/proc/sys/net/ipv4/tcp_fin_timeout",
            "tcp_max_tw_buckets": "/proc/sys/net/ipv4/tcp_max_tw_buckets"
        }
        results = {}
        for key, path in configs.items():
            try:
                with open(path, "r") as f:
                    results[key] = int(f.read().strip())
            except (IOError, ValueError):
                results[key] = -1
        return results

    def _map_inodes_to_pids(self) -> Dict[int, int]:
        """Scans /proc to map socket inodes to process IDs."""
        inode_map = {}
        for pid_dir in os.listdir("/proc"):
            if not pid_dir.isdigit():
                continue
            try:
                fd_path = f"/proc/{pid_dir}/fd"
                for fd in os.listdir(fd_path):
                    try:
                        link = os.readlink(os.path.join(fd_path, fd))
                        if link.startswith("socket:["):
                            inode = int(link[8:-1])
                            inode_map[inode] = int(pid_dir)
                    except (OSError, ValueError):
                        continue
            except (PermissionError, FileNotFoundError):
                continue
        return inode_map

    def _get_process_name(self, pid: int) -> str:
        """Retrieves the process name for a given PID."""
        try:
            with open(f"/proc/{pid}/comm", "r") as f:
                return f.read().strip()
        except (IOError, ValueError):
            return "unknown"

    def _parse_tcp_table(self, file_path: str, inode_to_pid: Dict[int, int]) -> Tuple[Dict[str, int], int, Dict[int, Dict[str, int]]]:
        """Parses /proc/net/tcp or /proc/net/tcp6."""
        state_counts = collections.Counter()
        ephemeral_used = 0
        process_attribution = collections.defaultdict(lambda: collections.defaultdict(int))

        try:
            with open(file_path, "r") as f:
                next(f)  # Skip header
                for line in f:
                    parts = line.split()
                    state_hex = parts[3]
                    state_name = TCP_STATES.get(state_hex, "UNKNOWN")
                    local_port = int(parts[1].split(":")[1], 16)
                    inode = int(parts[9])

                    state_counts[state_name] += 1
                    
                    if self.ephemeral_min <= local_port <= self.ephemeral_max:
                        ephemeral_used += 1

                    if inode in inode_to_pid:
                        pid = inode_to_pid[inode]
                        process_attribution[pid][state_name] += 1
        except (IOError, IndexError):
            pass

        return dict(state_counts), ephemeral_used, dict(process_attribution)

    def capture_snapshot(self) -> SocketMetrics:
        """Captures a current snapshot of system socket states."""
        inode_to_pid = self._map_inodes_to_pids()
        
        # Process IPv4
        s4_counts, s4_eph, s4_attr = self._parse_tcp_table("/proc/net/tcp", inode_to_pid)
        # Process IPv6
        s6_counts, s6_eph, s6_attr = self._parse_tcp_table("/proc/net/tcp6", inode_to_pid)

        # Merge Results
        total_counts = collections.Counter(s4_counts) + collections.Counter(s6_counts)
        total_eph = s4_eph + s6_eph
        
        merged_attr = s4_attr.copy()
        for pid, states in s6_attr.items():
            if pid not in merged_attr: 
                merged_attr[pid] = states
            else:
                for st, count in states.items():
                    merged_attr[pid][st] = merged_attr[pid].get(st, 0) + count

        metrics = SocketMetrics(
            timestamp=time.time(),
            state_counts=dict(total_counts),
            ephemeral_used=total_eph,
            ephemeral_total=self.ephemeral_capacity,
            process_attribution=merged_attr,
            inode_to_pid=inode_to_pid
        )
        self.history.append(metrics)
        return metrics

    def run_audit(self) -> List[str]:
        """Validates kernel settings against best practices."""
        configs = self._get_kernel_config()
        recommendations = []
        
        if configs.get("tcp_tw_reuse") == 0:
            recommendations.append("[WARN] net.ipv4.tcp_tw_reuse is 0. TIME_WAIT sockets may cause exhaustion.")
        if configs.get("tcp_fin_timeout", 60) > 30:
            recommendations.append(f"[INFO] net.ipv4.tcp_fin_timeout is {configs.get('tcp_fin_timeout')}. Consider reducing to 15-30s.")
        
        return recommendations

    def forecast_exhaustion(self) -> str:
        """Predicts seconds until ephemeral port exhaustion based on churn rate."""
        if len(self.history) < 2:
            return "Calculating..."

        first, last = self.history[0], self.history[-1]
        dt = last.timestamp - first.timestamp
        if dt <= 0:
            return "N/A"

        growth = last.ephemeral_used - first.ephemeral_used
        rate_per_sec = growth / dt

        if rate_per_sec <= 0:
            return "Stable"

        remaining = self.ephemeral_capacity - last.ephemeral_used
        time_to_exhaust = remaining / rate_per_sec
        
        if time_to_exhaust < 60:
            return f"CRITICAL: Exhaustion in {time_to_exhaust:.1f}s"
        return f"{time_to_exhaust/60:.1f} minutes remaining"

    def print_report(self):
        """Prints a formatted CLI report of the current networking state."""
        metrics = self.capture_snapshot()
        forecast = self.forecast_exhaustion()
        audits = self.run_audit()

        print("\n" + "="*60)
        print(f"SOCKET CHURN ANALYZER - {time.ctime(metrics.timestamp)}")
        print("="*60)

        print(f"\n[EPHEMERAL PORTS]")
        print(f"Range: {self.ephemeral_min} - {self.ephemeral_max} ({self.ephemeral_capacity} total)")
        print(f"Used:  {metrics.ephemeral_used} ({ (metrics.ephemeral_used/self.ephemeral_capacity)*100:.1f}%)")
        print(f"Trend: {forecast}")

        print(f"\n[STATE DISTRIBUTION]")
        for state in sorted(TCP_STATES.values()):
            count = metrics.state_counts.get(state, 0)
            if count > 0:
                print(f"{state:<15}: {count}")

        print(f"\n[TOP LEAK SUSPECTS (CLOSE_WAIT / TIME_WAIT)]")
        leakers = []
        for pid, states in metrics.process_attribution.items():
            leaky_count = states.get("CLOSE_WAIT", 0) + states.get("TIME_WAIT", 0)
            if leaky_count > 0:
                leakers.append((pid, leaky_count, states))

        # Sort by total leaky sockets
        for pid, total, states in sorted(leakers, key=lambda x: x[1], reverse=True)[:5]:
            pname = self._get_process_name(pid)
            cw = states.get('CLOSE_WAIT', 0)
            tw = states.get('TIME_WAIT', 0)
            est = states.get('ESTABLISHED', 0)
            print(f"PID {pid:<7} ({pname:<15}): {total} suspect sockets (CW:{cw}, TW:{tw}, EST:{est})")

        if audits:
            print(f"\n[KERNEL AUDIT]")
            for audit in audits:
                print(audit)

if __name__ == "__main__":
    analyzer = SocketChurnAnalyzer()
    try:
        print("Monitoring socket churn... Press Ctrl+C to stop.")
        while True:
            analyzer.print_report()
            time.sleep(5)
    except KeyboardInterrupt:
        print("\nAnalysis terminated.")
        sys.exit(0)