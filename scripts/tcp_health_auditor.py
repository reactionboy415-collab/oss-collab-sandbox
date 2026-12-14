import os
import re
import subprocess
import json
import sys
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict

@dataclass
class SocketMetrics:
    local_address: str
    peer_address: str
    state: str
    rtt_ms: float
    rtt_var_ms: float
    cwnd: int
    mss: int
    retrans_current: int
    retrans_total: int
    is_pathological: bool = False

class TCPHealthAuditor:
    """
    Aggregates and analyzes TCP transport health metrics from the Linux kernel.
    Uses /proc/net/snmp, /proc/net/netstat, and the 'ss' utility to diagnose
    retransmissions, CWND fluctuations, and potential PMTUD issues.
    """

    def __init__(self, retrans_threshold: float = 0.02, jitter_threshold_ms: float = 50.0):
        self.retrans_threshold = retrans_threshold  # 2% threshold for 'pathological'
        self.jitter_threshold_ms = jitter_threshold_ms

    def _read_proc_file(self, path: str, prefix: str) -> Dict[str, int]:
        """Parses standard /proc/net/ files structured with headers and value rows."""
        try:
            with open(path, "r") as f:
                lines = f.readlines()
                for i in range(len(lines)):
                    if lines[i].startswith(prefix):
                        headers = lines[i].strip().split()[1:]
                        values = lines[i+1].strip().split()[1:]
                        return dict(zip(headers, map(int, values)))
        except (FileNotFoundError, PermissionError, ValueError):
            pass
        return {}

    def get_global_metrics(self) -> Dict[str, Any]:
        """Aggregates global TCP stats from SNMP and Netstat."""
        snmp_tcp = self._read_proc_file("/proc/net/snmp", "Tcp:")
        netstat_tcp = self._read_proc_file("/proc/net/netstat", "TcpExt:")

        out_segs = snmp_tcp.get("OutSegs", 0)
        retrans_segs = snmp_tcp.get("RetransSegs", 0)
        
        retrans_ratio = retrans_segs / out_segs if out_segs > 0 else 0.0

        return {
            "total_segments_sent": out_segs,
            "total_retransmissions": retrans_segs,
            "retransmission_ratio": round(retrans_ratio, 6),
            "tcpext_fast_retrans": netstat_tcp.get("TCPFastRetrans", 0),
            "tcpext_timeouts": netstat_tcp.get("TCPTimeouts", 0),
            "tcpext_retrans_fail": netstat_tcp.get("TCPRetransFail", 0),
        }

    def _get_ss_output(self) -> str:
        """Executes ss utility to get internal TCP information."""
        try:
            # -t: TCP, -i: internal info, -n: numeric, -E: established (optional but common)
            result = subprocess.run(["ss", "-tin"], capture_output=True, text=True, check=True)
            return result.stdout
        except (subprocess.CalledProcessError, FileNotFoundError):
            return ""

    def get_per_socket_metrics(self) -> List[SocketMetrics]:
        """Parses 'ss -tin' output to extract fine-grained connection health."""
        raw_output = self._get_ss_output()
        sockets = []
        lines = raw_output.splitlines()
        
        # ss output usually alternates between a connection summary line and a metrics line
        for i in range(0, len(lines) - 1):
            if lines[i].startswith("State") or "\t" in lines[i]:
                continue
            
            header_parts = lines[i].split()
            if len(header_parts) < 5:
                continue
                
            state = header_parts[0]
            local = header_parts[3]
            peer = header_parts[4]
            
            # Next line contains the metrics
            metrics_line = lines[i+1]
            
            # Regex extractors
            rtt_match = re.search(r"rtt:([\d.]+)/([\d.]+)", metrics_line)
            cwnd_match = re.search(r"cwnd:(\d+)", metrics_line)
            mss_match = re.search(r"mss:(\d+)", metrics_line)
            retrans_match = re.search(r"retrans:(\d+)/(\d+)", metrics_line)

            if rtt_match:
                rtt_val = float(rtt_match.group(1))
                rtt_var = float(rtt_match.group(2))
                cwnd = int(cwnd_match.group(1)) if cwnd_match else 0
                mss = int(mss_match.group(1)) if mss_match else 0
                
                retrans_cur = 0
                retrans_tot = 0
                if retrans_match:
                    retrans_cur = int(retrans_match.group(1))
                    retrans_tot = int(retrans_match.group(2))

                is_pathological = (retrans_cur > 0) or (rtt_var > self.jitter_threshold_ms)

                sockets.append(SocketMetrics(
                    local_address=local,
                    peer_address=peer,
                    state=state,
                    rtt_ms=rtt_val,
                    rtt_var_ms=rtt_var,
                    cwnd=cwnd,
                    mss=mss,
                    retrans_current=retrans_cur,
                    retrans_total=retrans_tot,
                    is_pathological=is_pathological
                ))
        return sockets

    def calculate_health_score(self, global_metrics: Dict[str, Any], sockets: List[SocketMetrics]) -> float:
        """Calculates a 0-100 health score for the networking stack."""
        score = 100.0
        
        # Global retransmission penalty (1% retrans = -10 points)
        retrans_ratio = global_metrics.get("retransmission_ratio", 0.0)
        score -= (retrans_ratio * 1000)

        # Pathological socket penalty
        if sockets:
            pathological_count = sum(1 for s in sockets if s.is_pathological)
            pathological_ratio = pathological_count / len(sockets)
            score -= (pathological_ratio * 50)

        # PMTUD Detection (MTU < 1400 on non-loopback often indicates issues)
        pmtud_issues = sum(1 for s in sockets if s.mss < 1400 and not s.local_address.startswith("127.0.0.1"))
        if pmtud_issues > 0:
            score -= min(20, pmtud_issues * 5)

        return max(0.0, round(score, 2))

    def run_audit(self) -> Dict[str, Any]:
        """Executes the full audit and returns a structured report."""
        global_stats = self.get_global_metrics()
        socket_stats = self.get_per_socket_metrics()
        health_score = self.calculate_health_score(global_stats, socket_stats)

        pmtud_warning = any(s.mss < 1200 for s in socket_stats if "127.0.0.1" not in s.local_address)

        return {
            "timestamp": subprocess.check_output(["date", "--iso-8601=seconds"]).strip().decode(),
            "health_score": health_score,
            "global_metrics": global_stats,
            "pathological_connections": [asdict(s) for s in socket_stats if s.is_pathological],
            "pmtud_failure_risk": pmtud_warning,
            "summary": {
                "total_monitored_sockets": len(socket_stats),
                "pathological_count": sum(1 for s in socket_stats if s.is_pathological)
            }
        }

if __name__ == "__main__":
    auditor = TCPHealthAuditor()
    report = auditor.run_audit()
    
    # Output structured JSON for monitoring consumption
    print(json.dumps(report, indent=2))
    
    # Exit with non-zero if health is critical
    if report["health_score"] < 70:
        sys.exit(1)
    sys.exit(0)