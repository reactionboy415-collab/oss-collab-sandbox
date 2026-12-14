import sys
import time
import json
import argparse
import requests
import statistics
from typing import List, Dict, Optional, Any
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

# Attempt to integrate with internal service discovery if available
try:
    import service_discovery_mapper as discovery
except ImportError:
    discovery = None

@dataclass
class ClockSkewResult:
    """Data container for a single peer clock audit result."""
    peer_id: str
    endpoint: str
    rtt_ms: float
    offset_ms: float
    raw_remote_time: str
    status: str
    error: Optional[str] = None

class ClockSyncAuditor:
    """
    Implements a distributed clock skew auditor using Cristian's Algorithm.
    Used to ensure temporal consistency across the service mesh to prevent
    JWT validation issues and log interleaving discrepancies.
    """

    def __init__(self, threshold_ms: float = 500.0, timeout: float = 2.0):
        self.threshold_ms = threshold_ms
        self.timeout = timeout
        self.results: List[ClockSkewResult] = []

    def _get_remote_time(self, url: str) -> tuple[float, float, str]:
        """
        Performs a probe to a peer to capture RTT and Remote Time.
        Returns (T_send, T_receive, remote_time_string).
        """
        t_send = time.time()
        response = requests.get(url, timeout=self.timeout)
        t_receive = time.time()
        
        response.raise_for_status()

        # Priority: Custom high-precision header -> JSON body -> Standard Date header
        # Sandbox components are expected to provide 'X-Server-Time-Ms' (Unix epoch ms)
        remote_time_ms = response.headers.get("X-Server-Time-Ms")
        if remote_time_ms:
            return t_send, t_receive, remote_time_ms

        # Fallback to JSON payload if available
        try:
            data = response.json()
            if isinstance(data, dict) and "server_time_ms" in data:
                return t_send, t_receive, str(data["server_time_ms"])
        except (ValueError, KeyError):
            pass

        # Lowest precision fallback: HTTP Date header (1-second resolution)
        date_hdr = response.headers.get("Date")
        return t_send, t_receive, date_hdr or "0"

    def audit_node(self, peer_id: str, url: str) -> ClockSkewResult:
        """
        Calculates clock offset using Cristian's Algorithm:
        Offset = T_remote - (T_sent + RTT / 2)
        """
        try:
            t_send, t_receive, remote_time_raw = self._get_remote_time(url)
            rtt = (t_receive - t_send) * 1000
            
            # Attempt to parse remote time as MS epoch
            try:
                t_remote = float(remote_time_raw) / 1000.0
            except ValueError:
                # Fallback to RFC 1123 parse if it's a Date header string
                dt = datetime.strptime(remote_time_raw, "%a, %d %b %Y %H:%M:%S GMT")
                t_remote = dt.replace(tzinfo=timezone.utc).timestamp()

            # Cristian's Algorithm Estimate
            # Expected remote time at t_receive is t_remote + (RTT/2)
            expected_local_at_receive = t_remote + (rtt / 2000.0)
            offset_ms = (expected_local_at_receive - t_receive) * 1000

            status = "OK" if abs(offset_ms) <= self.threshold_ms else "SKEWED"
            
            return ClockSkewResult(
                peer_id=peer_id,
                endpoint=url,
                rtt_ms=round(rtt, 3),
                offset_ms=round(offset_ms, 3),
                raw_remote_time=remote_time_raw,
                status=status
            )
        except Exception as e:
            return ClockSkewResult(
                peer_id=peer_id,
                endpoint=url,
                rtt_ms=0.0,
                offset_ms=0.0,
                raw_remote_time="N/A",
                status="ERROR",
                error=str(e)
            )

    def run(self, peers: Dict[str, str]) -> bool:
        """
        Audits all peers and prints the dashboard.
        Returns True if all peers are within threshold, False otherwise.
        """
        print(f"[*] Starting Temporal Audit (Threshold: {self.threshold_ms}ms)")
        print(f"[*] Local Time: {datetime.now(timezone.utc).isoformat()}\n")
        
        self.results = [self.audit_node(pid, url) for pid, url in peers.items()]
        
        # Print Dashboard
        header = f"| {'Node ID':<20} | {'Status':<8} | {'RTT (ms)':<10} | {'Offset (ms)':<12} |"
        divider = "-" * len(header)
        print(divider)
        print(header)
        print(divider)
        
        all_passed = True
        offsets = []

        for res in self.results:
            if res.status != "OK":
                all_passed = False
            
            if res.status != "ERROR":
                offsets.append(res.offset_ms)

            print(f"| {res.peer_id[:20]:<20} | {res.status:<8} | {res.rtt_ms:<10} | {res.offset_ms:<12} |")
            if res.error:
                print(f"  └─ Error: {res.error}")

        print(divider)
        
        if offsets:
            jitter = statistics.stdev(offsets) if len(offsets) > 1 else 0.0
            avg_offset = statistics.mean(offsets)
            print(f"[*] Cluster Stats: Mean Offset: {avg_offset:.2f}ms | Jitter: {jitter:.2f}ms")
        
        if all_passed:
            print("\n[+] Audit Passed: All nodes are temporally synchronized.")
        else:
            print("\n[!] Audit Failed: Clock skew detected or nodes unreachable.")
        
        return all_passed

def main():
    parser = argparse.ArgumentParser(description="Distributed Clock Sync & Time Drift Auditor")
    parser.add_argument("--threshold", type=float, default=500.0, help="Skew threshold in ms")
    parser.add_argument("--peers", type=str, help="Comma-separated list of key=url pairs")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    
    args = parser.parse_args()

    # Resolve peers from service discovery or CLI args
    peer_map = {}
    if discovery and hasattr(discovery, 'get_active_endpoints'):
        peer_map.update(discovery.get_active_endpoints())
    
    if args.peers:
        for pair in args.peers.split(","):
            k, v = pair.split("=")
            peer_map[k.strip()] = v.strip()

    if not peer_map:
        print("[!] No peers provided for audit.")
        sys.exit(1)

    auditor = ClockSyncAuditor(threshold_ms=args.threshold)
    success = auditor.run(peer_map)

    if args.json:
        print(json.dumps([asdict(r) for r in auditor.results], indent=2))

    sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()
