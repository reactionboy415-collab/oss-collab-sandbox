#!/usr/bin/env python3
"""
Inotify Watch Limit & Resource Pressure Auditor

This script diagnoses kernel inotify resource exhaustion. It identifies processes
consuming inotify watches and instances by scanning the proc filesystem, mapping
them to system limits, and highlighting potential bottlenecks in developer
environments (e.g., IDE agents, build watchers).
"""

import os
import sys
import pwd
from pathlib import Path
from collections import defaultdict
from typing import Dict, List, Optional, NamedTuple

# System limit paths
LIMIT_WATCHES_PATH = "/proc/sys/fs/inotify/max_user_watches"
LIMIT_INSTANCES_PATH = "/proc/sys/fs/inotify/max_user_instances"
PROC_PATH = "/proc"

# Exhaustion threshold (80%)
CRITICAL_THRESHOLD_PERCENT = 80.0


class InotifyMetrics(NamedTuple):
    pid: int
    uid: int
    username: str
    command: str
    instances: int
    watches: int


def get_sysctl_limit(path: str) -> int:
    """Reads a sysctl integer limit from the filesystem."""
    try:
        return int(Path(path).read_text().strip())
    except (FileNotFoundError, ValueError, PermissionError):
        return -1


def get_process_cmdline(pid: int) -> str:
    """Retrieves the command line for a given PID."""
    try:
        cmd = Path(f"{PROC_PATH}/{pid}/cmdline").read_text().replace("\x00", " ").strip()
        return cmd if cmd else "[kernel_task/unknown]"
    except (FileNotFoundError, PermissionError):
        return "[access_denied]"


def get_username(uid: int) -> str:
    """Maps a UID to a username."""
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, ImportError):
        return str(uid)


def collect_inotify_usage() -> List[InotifyMetrics]:
    """
    Scans /proc for all processes to aggregate inotify watch and instance counts.
    Reads /proc/[pid]/fdinfo/[fd] to count 'inotify wd:' entries.
    """
    metrics_list = []

    # Iterate over all PIDs in /proc
    for pid_dir in Path(PROC_PATH).iterdir():
        if not pid_dir.is_dir() or not pid_dir.name.isdigit():
            continue

        pid = int(pid_dir.name)
        fd_dir = pid_dir / "fd"
        fdinfo_dir = pid_dir / "fdinfo"

        try:
            uid = pid_dir.stat().st_uid
            total_watches = 0
            total_instances = 0

            if not fd_dir.exists():
                continue

            # Scan file descriptors for inotify links
            for fd_link in fd_dir.iterdir():
                try:
                    target = os.readlink(fd_link)
                    if "anon_inode:inotify" in target:
                        total_instances += 1
                        # Parse fdinfo to count watch descriptors (wd)
                        info_path = fdinfo_dir / fd_link.name
                        if info_path.exists():
                            with info_path.open("r") as f:
                                total_watches += sum(1 for line in f if "inotify wd:" in line)
                except (FileNotFoundError, PermissionError, OSError):
                    continue

            if total_instances > 0:
                metrics_list.append(InotifyMetrics(
                    pid=pid,
                    uid=uid,
                    username=get_username(uid),
                    command=get_process_cmdline(pid),
                    instances=total_instances,
                    watches=total_watches
                ))

        except (FileNotFoundError, PermissionError):
            continue

    return metrics_list


def run_audit() -> None:
    """Executes the audit and prints a formatted report."""
    max_watches = get_sysctl_limit(LIMIT_WATCHES_PATH)
    max_instances = get_sysctl_limit(LIMIT_INSTANCES_PATH)

    print("--- Inotify Resource Pressure Audit ---")
    print(f"System Limits: Max Watches={max_watches}, Max Instances={max_instances}\n")

    metrics = collect_inotify_usage()
    if not metrics:
        print("No active inotify consumers found.")
        return

    # Aggregation by User for Limit comparison (Limits are per-UID)
    user_watches = defaultdict(int)
    user_instances = defaultdict(int)
    for m in metrics:
        user_watches[m.uid] += m.watches
        user_instances[m.uid] += m.instances

    # Sort metrics by watch count descending
    sorted_metrics = sorted(metrics, key=lambda x: x.watches, reverse=True)

    print(f"{'PID':<8} {'USER':<15} {'WATCHES':<10} {'INST':<8} {'COMMAND'}")
    print("-" * 80)

    for m in sorted_metrics:
        print(f"{m.pid:<8} {m.username[:14]:<15} {m.watches:<10} {m.instances:<8} {m.command[:40]}")

    print("\n--- Resource Pressure Analysis ---")
    
    all_healthy = True
    for uid, count in user_watches.items():
        if max_watches > 0:
            usage_pct = (count / max_watches) * 100
            user_name = get_username(uid)
            if usage_pct >= CRITICAL_THRESHOLD_PERCENT:
                all_healthy = False
                print(f"[!] CRITICAL: User '{user_name}' (UID {uid}) is using {count} watches "
                      f"({usage_pct:.1f}% of limit).")
            elif usage_pct > 50:
                print(f"[?] WARNING: User '{user_name}' (UID {uid}) is using {count} watches "
                      f"({usage_pct:.1f}% of limit).")

    if all_healthy:
        print("System resource usage is within healthy thresholds.")


if __name__ == "__main__":
    if os.getuid() != 0:
        print("Warning: Running as non-root user. Some process details may be inaccessible.", file=sys.stderr)
    
    try:
        run_audit()
    except KeyboardInterrupt:
        print("\nAudit aborted by user.")
        sys.exit(130)
