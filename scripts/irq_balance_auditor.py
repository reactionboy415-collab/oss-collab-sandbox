#!/usr/bin/env python3
"""
IRQ Distribution & CPU Affinity Auditor

This utility performs high-resolution sampling of /proc/interrupts to calculate
the rate of change per IRQ per CPU core. It identifies 'interrupt storms',
calculates the Gini Coefficient for core load inequality, and detects
misalignments between hardware interrupt affinity and actual distribution.
"""

import os
import re
import time
import argparse
import sys
from typing import Dict, List, NamedTuple, Optional, Set, Tuple
from dataclasses import dataclass

# --- Constants ---
PROC_INTERRUPTS = "/proc/interrupts"
PROC_IRQ_AFFINITY_FMT = "/proc/irq/{irq}/smp_affinity_list"
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

@dataclass
class IRQStats:
    irq_id: str
    counts: List[int]  # Count per CPU core
    irq_type: str
    device_info: str

class IRQSample(NamedTuple):
    timestamp: float
    stats: Dict[str, IRQStats]
    cpu_count: int

class IRQAuditor:
    def __init__(self, interval: float = 1.0, threshold_gini: float = 0.5):
        self.interval = interval
        self.threshold_gini = threshold_gini
        self.cpu_count = os.cpu_count() or 1

    def _parse_interrupts(self) -> IRQSample:
        """Parses /proc/interrupts into a structured format."""
        stats_map: Dict[str, IRQStats] = {}
        timestamp = time.time()
        
        try:
            with open(PROC_INTERRUPTS, 'r') as f:
                lines = f.readlines()
        except IOError as e:
            print(f"Error reading {PROC_INTERRUPTS}: {e}")
            sys.exit(1)

        # Header contains CPU labels: CPU0 CPU1 ...
        header = lines[0].split()
        cpu_indices = list(range(len(header)))
        num_cpus = len(cpu_indices)

        for line in lines[1:]:
            parts = line.split()
            if not parts:
                continue

            # IRQ ID is the first element (stripped of colon)
            irq_id = parts[0].replace(':', '')
            
            # Extract counts for each CPU core
            try:
                counts = [int(parts[i+1]) for i in cpu_indices]
            except (ValueError, IndexError):
                # Some lines (like ERR or MIS) have different formats
                continue

            # The remaining parts describe the IRQ type and devices
            remaining = parts[num_cpus + 1:]
            irq_type = remaining[0] if remaining else "Unknown"
            device_info = " ".join(remaining[1:]) if len(remaining) > 1 else ""

            stats_map[irq_id] = IRQStats(
                irq_id=irq_id,
                counts=counts,
                irq_type=irq_type,
                device_info=device_info
            )

        return IRQSample(timestamp=timestamp, stats=stats_map, cpu_count=num_cpus)

    def _get_configured_affinity(self, irq_id: str) -> Set[int]:
        """Reads smp_affinity_list for a given IRQ numeric ID."""
        if not irq_id.isdigit():
            return set() # Non-numeric IRQs (NMI, LOC) usually can't be pinned easily
            
        path = PROC_IRQ_AFFINITY_FMT.format(irq=irq_id)
        if not os.path.exists(path):
            return set()

        try:
            with open(path, 'r') as f:
                content = f.read().strip()
                cores = set()
                for part in content.split(','):
                    if '-' in part:
                        start, end = map(int, part.split('-'))
                        cores.update(range(start, end + 1))
                    else:
                        cores.add(int(part))
                return cores
        except (IOError, ValueError):
            return set()

    @staticmethod
    def calculate_gini(values: List[float]) -> float:
        """Calculates the Gini Coefficient (0 = perfect equality, 1 = maximum inequality)."""
        if not values or sum(values) == 0:
            return 0.0
        sorted_list = sorted(values)
        n = len(values)
        index = sum((i + 1) * val for i, val in enumerate(sorted_list))
        return (2 * index) / (n * sum(sorted_list)) - (n + 1) / n

    def run_audit(self):
        print(f"{BOLD}{CYAN}Starting IRQ Balance Audit (Interval: {self.interval}s)...{RESET}\n")
        
        sample1 = self._parse_interrupts()
        time.sleep(self.interval)
        sample2 = self._parse_interrupts()

        duration = sample2.timestamp - sample1.timestamp
        cpu_totals = [0.0] * sample2.cpu_count
        irq_deltas: Dict[str, List[float]] = {}

        for irq_id, s2 in sample2.stats.items():
            if irq_id in sample1.stats:
                s1 = sample1.stats[irq_id]
                deltas = [(s2.counts[i] - s1.counts[i]) / duration for i in range(sample2.cpu_count)]
                
                if sum(deltas) > 0:
                    irq_deltas[irq_id] = deltas
                    for i, d in enumerate(deltas):
                        cpu_totals[i] += d

        self._print_heatmap(cpu_totals)
        self._analyze_inequality(cpu_totals)
        self._check_affinity_misalignment(irq_deltas, sample2.stats)
        self._detect_storms(irq_deltas, sample2.stats)

    def _print_heatmap(self, cpu_totals: List[float]):
        print(f"{BOLD}CPU Core IRQ Load Heatmap (ints/sec):{RESET}")
        max_val = max(cpu_totals) if cpu_totals and max(cpu_totals) > 0 else 1.0
        
        for i, val in enumerate(cpu_totals):
            norm = val / max_val
            bar_len = int(norm * 40)
            color = GREEN if norm < 0.3 else YELLOW if norm < 0.7 else RED
            bar = "█" * bar_len + "░" * (40 - bar_len)
            print(f"CPU {i:03d}: [{color}{bar}{RESET}] {val:10.1f} ints/s")
        print()

    def _analyze_inequality(self, cpu_totals: List[float]):
        gini = self.calculate_gini(cpu_totals)
        print(f"{BOLD}Interrupt Gini Coefficient: {gini:.4f}{RESET}")
        if gini > self.threshold_gini:
            print(f"{YELLOW}WARNING: High core-load inequality detected. IRQ distribution is skewed.{RESET}")
        else:
            print(f"{GREEN}SUCCESS: IRQ load is reasonably distributed.{RESET}")
        print()

    def _check_affinity_misalignment(self, irq_deltas: Dict[str, List[float]], meta: Dict[str, IRQStats]):
        print(f"{BOLD}Affinity Alignment Check:{RESET}")
        found_misalignment = False
        for irq_id, deltas in irq_deltas.items():
            configured_cores = self._get_configured_affinity(irq_id)
            if not configured_cores:
                continue

            active_cores = {i for i, d in enumerate(deltas) if d > 0}
            
            # If interrupts are firing on cores NOT in the affinity mask
            leaked_cores = active_cores - configured_cores
            if leaked_cores:
                found_misalignment = True
                info = meta[irq_id]
                print(f"{RED}[!] MISALIGNMENT: IRQ {irq_id} ({info.device_info}) firing on CPUs {leaked_cores} "
                      f"but affinity is set to {configured_cores}{RESET}")
        
        if not found_misalignment:
            print(f"{GREEN}All hardware IRQs respect configured smp_affinity masks.{RESET}")
        print()

    def _detect_storms(self, irq_deltas: Dict[str, List[float]], meta: Dict[str, IRQStats]):
        print(f"{BOLD}Interrupt Storm / Bottleneck Detection:{RESET}")
        storm_detected = False
        # Heuristic: > 10,000 ints/sec on a single core for a single IRQ
        STORM_THRESHOLD = 10000.0 
        
        for irq_id, deltas in irq_deltas.items():
            for cpu_idx, rate in enumerate(deltas):
                if rate > STORM_THRESHOLD:
                    storm_detected = True
                    info = meta[irq_id]
                    print(f"{RED}[!] BOTTLENECK: IRQ {irq_id} ({info.irq_type}/{info.device_info}) "
                          f"is saturating CPU {cpu_idx} at {rate:.1f} ints/s{RESET}")
        
        if not storm_detected:
            print(f"{GREEN}No individual interrupt storms detected.{RESET}")
        print()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Audit hardware IRQ distribution and CPU affinity.")
    parser.add_argument("--interval", type=float, default=2.0, help="Sampling interval in seconds")
    parser.add_argument("--gini-limit", type=float, default=0.4, help="Gini coefficient warning threshold")
    
    args = parser.parse_args()
    
    if os.getuid() != 0:
        print("Warning: Running as non-root. Some affinity data may be inaccessible.")

    auditor = IRQAuditor(interval=args.interval, threshold_gini=args.gini_limit)
    try:
        auditor.run_audit()
    except KeyboardInterrupt:
        print("\nAudit aborted by user.")
        sys.exit(0)