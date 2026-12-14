#!/usr/bin/env python3
"""
Linux Pipe Capacity & Backpressure Auditor

This script diagnoses IPC bottlenecks by inspecting anonymous pipes and FIFOs
across the system. It measures kernel buffer utilization, identifies
producer/consumer pairs, and flags pipelines at risk of stalling.

Requirements:
    - Linux Kernel (supports fcntl F_GETPIPE_SZ)
    - Root privileges (to inspect all process FDs)
"""

import os
import sys
import fcntl
import array
import logging
from collections import defaultdict
from typing import Dict, List, Optional, Set, Tuple

# Linux kernel constants
F_GETPIPE_SZ = 1032  # fcntl command to get pipe capacity
FIONREAD = 0x541B    # ioctl command to get bytes in buffer

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s"
)

class PipeMetrics:
    def __init__(self, inode: str):
        self.inode = inode
        self.capacity: int = 0
        self.used: int = 0
        self.producers: List[int] = []
        self.consumers: List[int] = []

    @property
    def saturation(self) -> float:
        if self.capacity == 0:
            return 0.0
        return (self.used / self.capacity) * 100

    def is_stalled(self, process_states: Dict[int, str]) -> bool:
        """
        Determines if the pipeline is potentially stalled.
        Logic: Buffer has data, but all consumers are in non-running states.
        """
        if self.used == 0 or not self.consumers:
            return False
        
        # Check if any consumer is in 'R' (Running) state
        return all(process_states.get(pid) != 'R' for pid in self.consumers)

def get_process_state(pid: int) -> str:
    """Reads /proc/[pid]/status to get the process state char (R, S, D, etc)."""
    try:
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith("State:"):
                    return line.split()[1]
    except (FileNotFoundError, IndexError, PermissionError):
        return "?"
    return "?"

def get_fd_info(pid: int, fd: str) -> Tuple[Optional[str], Optional[int]]:
    """
    Parses /proc/[pid]/fdinfo/[fd] to determine the access mode.
    Returns (inode, flags).
    """
    try:
        fd_path = f"/proc/{pid}/fd/{fd}"
        target = os.readlink(fd_path)
        if not (target.startswith("pipe:[") or "fifo" in target.lower()):
            return None, None
        
        inode = target.strip("pipe:[]")
        
        flags = 0
        with open(f"/proc/{pid}/fdinfo/{fd}", "r") as f:
            for line in f:
                if line.startswith("flags:"):
                    # Flags are in octal
                    flags = int(line.split()[1], 8)
                    break
        return inode, flags
    except (FileNotFoundError, OSError, PermissionError):
        return None, None

def collect_pipes() -> Dict[str, PipeMetrics]:
    """Scans /proc for all pipe/fifo file descriptors and maps them by inode."""
    pipes: Dict[str, PipeMetrics] = {}
    pids = [d for d in os.listdir("/proc") if d.isdigit()]

    for pid_str in pids:
        pid = int(pid_str)
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except (PermissionError, FileNotFoundError):
            continue

        for fd in fds:
            inode, flags = get_fd_info(pid, fd)
            if not inode:
                continue

            if inode not in pipes:
                pipes[inode] = PipeMetrics(inode)

            # Mask flags for O_ACCMODE (3)
            # O_RDONLY=0, O_WRONLY=1, O_RDWR=2
            access_mode = flags & 3
            
            if access_mode == 0: # O_RDONLY
                pipes[inode].consumers.append(pid)
            elif access_mode == 1: # O_WRONLY
                pipes[inode].producers.append(pid)
            elif access_mode == 2: # O_RDWR
                pipes[inode].consumers.append(pid)
                pipes[inode].producers.append(pid)

            # Populate metrics if not already done for this inode
            if pipes[inode].capacity == 0:
                try:
                    # Use the specific proc FD to query the kernel
                    target_path = f"/proc/{pid}/fd/{fd}"
                    fd_ptr = os.open(target_path, os.O_RDONLY | os.O_NONBLOCK)
                    try:
                        pipes[inode].capacity = fcntl.fcntl(fd_ptr, F_GETPIPE_SZ)
                        buf = array.array('i', [0])
                        fcntl.ioctl(fd_ptr, FIONREAD, buf)
                        pipes[inode].used = buf[0]
                    finally:
                        os.close(fd_ptr)
                except (OSError, PermissionError):
                    pass

    return pipes

def run_audit():
    """Main execution flow for auditing pipes."""
    if os.geteuid() != 0:
        logging.warning("Script not running as root. Results will be restricted to own processes.")

    print(f"{'INODE':<12} {'CAPACITY':>10} {'USED':>10} {'SAT%':>8} {'PROCS (P->C)':<20}")
    print("-" * 80)

    pipe_map = collect_pipes()
    process_states = {pid: get_process_state(pid) for pid in set(
        p for pm in pipe_map.values() for p in pm.producers + pm.consumers
    )}

    high_risk_count = 0
    stalled_count = 0

    for inode, metrics in pipe_map.items():
        if metrics.capacity == 0:
            continue

        sat = metrics.saturation
        status_flag = ""
        if sat >= 80:
            status_flag = " [HIGH SATURATION]"
            high_risk_count += 1
        
        stalled = metrics.is_stalled(process_states)
        if stalled:
            status_flag += " [STALLED PIPELINE]"
            stalled_count += 1

        p_list = ",".join(map(str, metrics.producers[:3]))
        c_list = ",".join(map(str, metrics.consumers[:3]))
        
        print(f"{inode:<12} {metrics.capacity:>10} {metrics.used:>10} {sat:>7.1f}% {p_list} -> {c_list}{status_flag}")

    print("\nSummary:")
    print(f"  Total Pipes Monitored: {len(pipe_map)}")
    print(f"  High-Saturation (>80%): {high_risk_count}")
    print(f"  Stalled Pipelines:     {stalled_count}")

if __name__ == "__main__":
    try:
        run_audit()
    except KeyboardInterrupt:
        sys.exit(0)
    except Exception as e:
        logging.error(f"Audit failed: {e}")
        sys.exit(1)
