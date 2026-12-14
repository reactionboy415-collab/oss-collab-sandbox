#!/usr/bin/env python3
"""
Network Interface Ring Buffer & Driver-Level Drop Auditor

This utility monitors Layer 2/3 interface health by analyzing /proc/net/dev
and ethtool statistics. It identifies packet loss caused by ring buffer 
exhaustion, driver-level drops, and hardware-reported errors.
"""

import os
import sys
import time
import re
import subprocess
import json
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Any

# Thresholds and Constants
DROP_RATIO_THRESHOLD = 0.0001  # 0.01%
DEFAULT_INTERVAL = 5

@dataclass
class RingConfig:
    rx_max: int = 0
    rx_current: int = 0
    tx_max: int = 0
    tx_current: int = 0

@dataclass
class InterfaceSnapshot:
    timestamp: float
    rx_packets: int
    rx_dropped: int
    rx_errors: int
    tx_packets: int
    tx_dropped: int
    tx_errors: int
    driver_stats: Dict[str, int]

class NICAuditor:
    def __init__(self, interval: int = DEFAULT_INTERVAL):
        self.interval = interval
        self.interfaces = self._get_active_interfaces()

    def _get_active_interfaces(self) -> List[str]:
        """Enumerates non-loopback active interfaces from /sys/class/net/."""
        ifaces = []
        try:
            for entry in os.scandir('/sys/class/net/'):
                if entry.name != 'lo' and entry.is_dir():
                    with open(os.path.join(entry.path, 'operstate'), 'r') as f:
                        if f.read().strip() in ['up', 'unknown']:  # unknown often used for virtual taps
                            ifaces.append(entry.name)
        except FileNotFoundError:
            print("Error: /sys/class/net/ not found. Are you on Linux?", file=sys.stderr)
            sys.exit(1)
        return ifaces

    def _get_ethtool_stats(self, iface: str) -> Dict[str, int]:
        """Parses ethtool -S output for hardware/driver-specific counters."""
        stats = {}
        try:
            result = subprocess.run(['ethtool', '-S', iface], capture_output=True, text=True, check=False)
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    match = re.search(r'\s*([^:]+):\s*(\d+)', line)
                    if match:
                        key = match.group(1).strip()
                        val = int(match.group(2))
                        # Capture relevant error/drop keys
                        if any(kw in key.lower() for kw in ['drop', 'error', 'missed', 'fifo', 'overrun', 'no_resource']):
                            stats[key] = val
        except FileNotFoundError:
            pass # ethtool might not be installed
        return stats

    def _get_ring_settings(self, iface: str) -> Optional[RingConfig]:
        """Parses ethtool -g output to identify buffer utilization context."""
        try:
            result = subprocess.run(['ethtool', '-g', iface], capture_output=True, text=True, check=False)
            if result.returncode != 0:
                return None
            
            lines = result.stdout.splitlines()
            cfg = RingConfig()
            
            # Simple parsing for ethtool -g output structure
            mode = None
            for line in lines:
                if "Pre-set maximums:" in line: mode = "max"
                elif "Current hardware settings:" in line: mode = "cur"
                
                rx_match = re.search(r'RX:\s+(\d+)', line)
                tx_match = re.search(r'TX:\s+(\d+)', line)
                
                if mode == "max":
                    if rx_match: cfg.rx_max = int(rx_match.group(1))
                    if tx_match: cfg.tx_max = int(tx_match.group(1))
                elif mode == "cur":
                    if rx_match: cfg.rx_current = int(rx_match.group(1))
                    if tx_match: cfg.tx_current = int(tx_match.group(1))
            return cfg
        except Exception:
            return None

    def _take_snapshot(self) -> Dict[str, InterfaceSnapshot]:
        """Captures cumulative counters from /proc/net/dev and ethtool."""
        snapshots = {}
        with open('/proc/net/dev', 'r') as f:
            lines = f.readlines()[2:]  # Skip headers
            
        for line in lines:
            parts = line.split()
            iface = parts[0].strip(':')
            if iface not in self.interfaces:
                continue
            
            snapshots[iface] = InterfaceSnapshot(
                timestamp=time.time(),
                rx_packets=int(parts[2]),
                rx_errors=int(parts[3]),
                rx_dropped=int(parts[4]),
                tx_packets=int(parts[10]),
                tx_errors=int(parts[11]),
                tx_dropped=int(parts[12]),
                driver_stats=self._get_ethtool_stats(iface)
            )
        return snapshots

    def audit(self):
        """Main execution loop for sampling and reporting."""
        print(f"[*] Baseline initialized. Sampling {len(self.interfaces)} interfaces for {self.interval}s...")
        t0 = self._take_snapshot()
        time.sleep(self.interval)
        t1 = self._take_snapshot()

        print(f"\n{'INTERFACE':<12} {'PKTS/s':<10} {'DROPS/s':<10} {'RATIO':<10} {'STATUS':<10}")
        print("-" * 55)

        for iface in self.interfaces:
            if iface not in t0 or iface not in t1:
                continue

            s0, s1 = t0[iface], t1[iface]
            rx_delta = s1.rx_packets - s0.rx_packets
            dr_delta = s1.rx_dropped - s0.rx_dropped
            er_delta = s1.rx_errors - s0.rx_errors
            
            # Total throughput during window
            total_pkts = rx_delta if rx_delta > 0 else 1
            drop_ratio = dr_delta / total_pkts
            pps = rx_delta / self.interval
            dps = dr_delta / self.interval

            status = "OK" if drop_ratio < DROP_RATIO_THRESHOLD else "CRITICAL"
            print(f"{iface:<12} {pps:<10.1f} {dps:<10.1f} {drop_ratio:<10.4%} {status:<10}")

            if status == "CRITICAL" or dr_delta > 0 or er_delta > 0:
                self._provide_recs(iface, s0, s1, dr_delta, er_delta)

    def _provide_recs(self, iface: str, s0: InterfaceSnapshot, s1: InterfaceSnapshot, dr: int, er: int):
        """Generates diagnostic insights based on delta statistics."""
        print(f"  [!] Analysis for {iface}:")
        
        # Check granular driver stats
        for key in s1.driver_stats:
            d_stat = s1.driver_stats[key] - s0.driver_stats.get(key, 0)
            if d_stat > 0:
                print(f"      - Driver counter '{key}' increased by {d_stat}")

        # Check Ring Buffers
        ring = self._get_ring_settings(iface)
        if ring and ring.rx_max > 0:
            utilization = (ring.rx_current / ring.rx_max) * 100
            print(f"      - RX Ring Buffer: {ring.rx_current}/{ring.rx_max} ({utilization:.1f}% of max)")
            
            if dr > 0 and ring.rx_current < ring.rx_max:
                print(f"      - RECOMMENDATION: Increase ring buffer: 'ethtool -G {iface} rx {ring.rx_max}'")
            elif dr > 0 and ring.rx_current == ring.rx_max:
                print(f"      - RECOMMENDATION: Buffers at MAX. Consider tuning 'net.core.netdev_max_backlog' or 'dev_weight'.")

        if er > 0:
            print(f"      - RECOMMENDATION: Check physical layer (cables/SFP) or duplex mismatches.")
        print("")

if __name__ == "__main__":
    # Check for root/sudo for ethtool
    if os.geteuid() != 0:
        print("[!] Warning: Not running as root. Some 'ethtool' statistics will be unavailable.")

    import argparse
    parser = argparse.ArgumentParser(description="NIC Health Auditor")
    parser.add_argument("-i", "--interval", type=int, default=5, help="Sampling interval in seconds")
    args = parser.parse_args()

    auditor = NICAuditor(interval=args.interval)
    try:
        auditor.audit()
    except KeyboardInterrupt:
        print("\nAudit cancelled by user.")
        sys.exit(0)
