#!/usr/bin/env python3
"""
Virtual Memory Fragmentation & Buddy System Auditor

This utility monitors kernel memory fragmentation by analyzing the buddy allocator's state.
It parses /proc/buddyinfo and /proc/pagetypeinfo to identify memory exhaustion scenarios
where total free memory may be high, but contiguous blocks are scarce.
"""

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Any

# Standard page size for x86_64; usually 4KB.
PAGE_SIZE_KB = os.sysconf("SC_PAGE_SIZE") // 1024
MAX_ORDER = 11  # Orders 0 through 10


@dataclass
class ZoneMetrics:
    node: int
    zone: str
    free_pages_by_order: List[int]
    total_free_pages: int
    fragmentation_index: float
    max_contiguous_kb: int
    unmovable_pages: int = 0
    reclaimable_pages: int = 0


class VMemAuditor:
    """
    Analyzes kernel memory state via /proc filesystem interfaces.
    """

    def __init__(self):
        self.buddy_path = "/proc/buddyinfo"
        self.pagetype_path = "/proc/pagetypeinfo"

    def _check_access(self) -> None:
        """Ensures the required /proc files are accessible."""
        for path in [self.buddy_path, self.pagetype_path]:
            if not os.path.exists(path):
                raise FileNotFoundError(f"Required file {path} not found. Are you on Linux?")
            if not os.access(path, os.R_OK):
                raise PermissionError(f"Permission denied reading {path}. Try running as root.")

    def parse_buddyinfo(self) -> List[ZoneMetrics]:
        """
        Parses /proc/buddyinfo to extract free page counts for orders 0-10.
        Example line: Node 0, zone Normal 10 5 2 ...
        """
        metrics_list = []
        pattern = re.compile(r"Node\s+(\d+),\s+zone\s+(\w+)\s+(.*)")

        with open(self.buddy_path, "r") as f:
            for line in f:
                match = pattern.search(line)
                if match:
                    node_id = int(match.group(1))
                    zone_name = match.group(2)
                    counts = [int(x) for x in match.group(3).split()]

                    total_pages = sum(count * (2**order) for order, count in enumerate(counts))
                    
                    # Calculate Fragmentation Index (FI)
                    # FI = 1 - (pages in the largest available order / total pages)
                    # High FI indicates most memory is in small blocks.
                    if total_pages > 0:
                        max_order_present = 0
                        for order in reversed(range(len(counts))):
                            if counts[order] > 0:
                                max_order_present = order
                                break
                        
                        pages_in_max_order = counts[max_order_present] * (2**max_order_present)
                        fi = 1.0 - (pages_in_max_order / total_pages)
                        max_kb = (2**max_order_present) * PAGE_SIZE_KB
                    else:
                        fi = 0.0
                        max_kb = 0

                    metrics_list.append(ZoneMetrics(
                        node=node_id,
                        zone=zone_name,
                        free_pages_by_order=counts,
                        total_free_pages=total_pages,
                        fragmentation_index=round(fi, 4),
                        max_contiguous_kb=max_kb
                    ))
        return metrics_list

    def augment_with_pagetypeinfo(self, zones: List[ZoneMetrics]) -> List[ZoneMetrics]:
        """
        Parses /proc/pagetypeinfo to add context on Unmovable/Reclaimable pages.
        Identify if fragmentation is driven by kernel drivers (Unmovable) or Cache (Reclaimable).
        """
        # Regex to match: Node 0, zone Normal, type Unmovable 1 2 3 ...
        pattern = re.compile(r"Node\s+(\d+),\s+zone\s+([^,]+),\s+type\s+(\w+)\s+(.*)")
        
        type_data: Dict[str, Dict[str, int]] = {} # Key: "node_id:zone_name", Value: {type: sum_pages}

        with open(self.pagetype_path, "r") as f:
            for line in f:
                match = pattern.search(line)
                if match:
                    node_id = match.group(1)
                    zone_name = match.group(2).strip()
                    p_type = match.group(3)
                    counts = [int(x) for x in match.group(4).split()]
                    
                    total_type_pages = sum(count * (2**order) for order, count in enumerate(counts))
                    
                    key = f"{node_id}:{zone_name}"
                    if key not in type_data:
                        type_data[key] = {}
                    type_data[key][p_type] = total_type_pages

        for zone in zones:
            key = f"{zone.node}:{zone.zone}"
            if key in type_data:
                zone.unmovable_pages = type_data[key].get("Unmovable", 0)
                zone.reclaimable_pages = type_data[key].get("Reclaimable", 0)
        
        return zones

    def run_audit(self, threshold_fi: float) -> Dict[str, Any]:
        """Executes full audit and returns results."""
        self._check_access()
        zones = self.parse_buddyinfo()
        zones = self.augment_with_pagetypeinfo(zones)

        critical_zones = [z for z in zones if z.fragmentation_index > threshold_fi]
        
        return {
            "zones": [asdict(z) for z in zones],
            "summary": {
                "total_zones": len(zones),
                "critical_zones_count": len(critical_zones),
                "status": "CRITICAL" if critical_zones else "OK"
            }
        }


def main():
    parser = argparse.ArgumentParser(description="Audit Linux Virtual Memory Fragmentation state.")
    parser.add_argument("--threshold", type=float, default=0.8, 
                        help="Fragmentation Index threshold (0.0 - 1.0) to trigger failure. Default 0.8.")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format.")
    args = parser.parse_args()

    auditor = VMemAuditor()
    try:
        report = auditor.run_audit(args.threshold)
    except (FileNotFoundError, PermissionError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(2)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"--- Virtual Memory Fragmentation Report (Threshold: {args.threshold}) ---")
        print(f"Status: {report['summary']['status']}\n")
        print(f"{ 'NODE':<5} {'ZONE':<12} {'FREE_MB':<10} {'MAX_CONTIG_MB':<15} {'FRAG_INDEX':<10} {'UNMOVABLE_MB':<12}")
        for z in report["zones"]:
            free_mb = (z['total_free_pages'] * PAGE_SIZE_KB) / 1024
            max_mb = z['max_contiguous_kb'] / 1024
            unmovable_mb = (z['unmovable_pages'] * PAGE_SIZE_KB) / 1024
            print(f"{z['node']:<5} {z['zone']:<12} {free_mb:<10.2f} {max_mb:<15.2f} {z['fragmentation_index']:<10.4f} {unmovable_mb:<12.2f}")
        
        if report['summary']['status'] == "CRITICAL":
            print("\n[!] Alert: High fragmentation detected in one or more zones.")

    if report['summary']['status'] == "CRITICAL":
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
