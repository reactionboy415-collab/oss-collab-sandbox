"""
NUMA Locality & Memory Affinity Auditor

This module diagnoses non-deterministic performance spikes caused by cross-NUMA 
memory access by auditing process-level memory allocation across NUMA nodes, 
calculating locality scores, and identifying processes suffering from remote 
memory latency.
"""

import os
import re
import sys
import argparse
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

@dataclass
class NUMANode:
    id: int
    cpus: Set[int] = field(default_factory=set)
    total_pages: int = 0

@dataclass
class ProcessLocalityReport:
    pid: int
    comm: str
    current_cpu: int
    current_node: int
    policy: str
    node_pages: Dict[int, int] = field(default_factory=dict)
    total_rss_pages: int = 0
    locality_score: float = 0.0
    is_misaligned: bool = False

class NUMAAuditor:
    """Audits NUMA topology and process memory distribution."""

    def __init__(self):
        self.nodes: Dict[int, NUMANode] = self._discover_topology()
        self.cpu_to_node_map: Dict[int, int] = {}
        for node_id, node in self.nodes.items():
            for cpu in node.cpus:
                self.cpu_to_node_map[cpu] = node_id

    def _discover_topology(self) -> Dict[int, NUMANode]:
        """Parses /sys/devices/system/node/ to map CPUs to NUMA nodes."""
        nodes = {}
        base_path = "/sys/devices/system/node"
        if not os.path.exists(base_path):
            return {0: NUMANode(id=0, cpus=set(range(os.cpu_count() or 1)))}

        node_dirs = [d for d in os.listdir(base_path) if re.match(r"node\d+", d)]
        for d in node_dirs:
            node_id = int(d[4:])
            cpulist_path = os.path.join(base_path, d, "cpulist")
            cpus = set()
            if os.path.exists(cpulist_path):
                with open(cpulist_path, "r") as f:
                    line = f.read().strip()
                    if line:
                        cpus = self._parse_cpulist(line)
            nodes[node_id] = NUMANode(id=node_id, cpus=cpus)
        return nodes

    @staticmethod
    def _parse_cpulist(cpulist: str) -> Set[int]:
        """Converts formats like '0-3,5,7-9' to a set of integers."""
        ranges = []
        for part in cpulist.split(","):
            if "-" in part:
                start, end = part.split("-")
                ranges.extend(range(int(start), int(end) + 1))
            else:
                ranges.append(int(part))
        return set(ranges)

    def get_process_report(self, pid: int) -> Optional[ProcessLocalityReport]:
        """Extracts NUMA locality data for a specific PID."""
        try:
            # Get process command and current CPU
            with open(f"/proc/{pid}/stat", "r") as f:
                stat_content = f.read().split()
                # Field 2 is (comm), Field 39 is processor
                comm = stat_content[1].strip("()")
                current_cpu = int(stat_content[38])
            
            current_node = self.cpu_to_node_map.get(current_cpu, -1)
            
            numa_maps_path = f"/proc/{pid}/numa_maps"
            if not os.path.exists(numa_maps_path):
                return None

            node_pages = {node_id: 0 for node_id in self.nodes}
            policy = "unknown"
            total_rss = 0

            with open(numa_maps_path, "r") as f:
                for line in f:
                    parts = line.split()
                    if not parts: continue
                    
                    # Policy is usually the second token
                    if policy == "unknown" and len(parts) > 1:
                        policy = parts[1]
                    
                    for part in parts:
                        if re.match(r"N\d+=\d+", part):
                            n_id, pages = part[1:].split("=")
                            n_id_int = int(n_id)
                            pages_int = int(pages)
                            node_pages[n_id_int] = node_pages.get(n_id_int, 0) + pages_int
                            total_rss += pages_int

            locality_score = 0.0
            if total_rss > 0:
                local_pages = node_pages.get(current_node, 0)
                locality_score = (local_pages / total_rss) * 100

            # A process is misaligned if its current CPU is on a node 
            # that doesn't hold the majority of its memory
            primary_node = max(node_pages, key=node_pages.get) if node_pages else -1
            is_misaligned = (current_node != primary_node) and total_rss > 0

            return ProcessLocalityReport(
                pid=pid,
                comm=comm,
                current_cpu=current_cpu,
                current_node=current_node,
                policy=policy,
                node_pages=node_pages,
                total_rss_pages=total_rss,
                locality_score=locality_score,
                is_misaligned=is_misaligned
            )
        except (PermissionError, FileNotFoundError, IndexError):
            return None

    def audit_all(self, min_rss_pages: int = 1000) -> List[ProcessLocalityReport]:
        """Audits all processes meeting the RSS threshold."""
        reports = []
        for pid_str in os.listdir("/proc"):
            if pid_str.isdigit():
                report = self.get_process_report(int(pid_str))
                if report and report.total_rss_pages >= min_rss_pages:
                    reports.append(report)
        return sorted(reports, key=lambda x: x.locality_score)

    def print_heatmap(self, reports: List[ProcessLocalityReport]):
        """Generates a locality heatmap matrix."""
        node_ids = sorted(self.nodes.keys())
        header = f"{ 'PID':>7} { 'COMMAND':<15} { 'CPU':>4} { 'POLICY':<10}" 
        for n in node_ids:
            header += f"  Node{n}(%)"
        header += "  Score"
        
        print("\nNUMA Locality Heatmap (Memory distribution across nodes)")
        print("=" * len(header))
        print(header)
        print("-" * len(header))

        for r in reports:
            row = f"{r.pid:>7} {r.comm[:15]:<15} {r.current_cpu:>4} {r.policy[:10]:<10}"
            for n in node_ids:
                pct = (r.node_pages.get(n, 0) / r.total_rss_pages * 100) if r.total_rss_pages > 0 else 0
                marker = "*" if n == r.current_node else " "
                row += f" {marker}{pct:6.1f}%"
            
            status = "[!]" if r.is_misaligned else "   "
            row += f"  {r.locality_score:5.1f}% {status}"
            print(row)
        
        print("\n[*] Note: Asterisk (*) indicates the node where the process is currently executing.")
        print("[!] Note: Misalignment detected (Process running on node with non-primary memory).")

def main():
    parser = argparse.ArgumentParser(description="NUMA Locality & Memory Affinity Auditor")
    parser.add_argument("--min-pages", type=int, default=1024, help="Minimum RSS pages to report (default 1024)")
    parser.add_argument("--pid", type=int, help="Audit a specific PID only")
    args = parser.parse_args()

    if os.getuid() != 0:
        print("Warning: Running as non-root. Access to /proc/[pid]/numa_maps may be restricted.")

    auditor = NUMAAuditor()
    
    if args.pid:
        report = auditor.get_process_report(args.pid)
        reports = [report] if report else []
    else:
        reports = auditor.audit_all(min_rss_pages=args.min_pages)

    if not reports:
        print("No processes found matching criteria or insufficient permissions.")
        return

    auditor.print_heatmap(reports)

if __name__ == "__main__":
    main()