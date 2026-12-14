"""
IPC Resource & Semaphore Leak Auditor

This module provides tools to monitor, attribute, and clean up System V Inter-Process
Communication (IPC) resources. It targets shared memory segments, semaphore arrays,
and message queues that may have been orphaned by crashed processes.

Supported Platforms: Linux, macOS
"""

import os
import re
import subprocess
import sys
import platform
import argparse
import json
from dataclasses import dataclass, asdict
from typing import List, Dict, Optional, Any


@dataclass
class IPCResource:
    type: str  # 'shm', 'sem', 'msg'
    id: str
    key: str
    owner: str
    perms: str
    size_or_nsems: int
    nattch_or_msgs: int
    cpid: Optional[int] = None
    lpid: Optional[int] = None
    status: str = ""


class IPCAuditor:
    """Audits and manages System V IPC resources."""

    def __init__(self):
        self.system = platform.system().lower()

    def _run_cmd(self, cmd: List[str]) -> str:
        try:
            return subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True)
        except subprocess.CalledProcessError as e:
            return e.output
        except FileNotFoundError:
            return ""

    def get_shm_resources(self) -> List[IPCResource]:
        """Parses shared memory segments."""
        resources = []
        # Use -p to get PIDs where supported
        output = self._run_cmd(["ipcs", "-m", "-p"] if self.system == "linux" else ["ipcs", "-m"])
        lines = output.splitlines()

        parsing_data = False
        for line in lines:
            if line.startswith("key") or line.startswith("------") or not line.strip():
                if "shmid" in line.lower():
                    parsing_data = True
                continue
            
            if parsing_data:
                parts = line.split()
                if len(parts) >= 5:
                    # Basic format: key shmid owner perms bytes nattch
                    # With -p: key shmid owner cpid lpid
                    try:
                        res = IPCResource(
                            type="shm",
                            key=parts[0],
                            id=parts[1],
                            owner=parts[2],
                            perms=parts[3],
                            size_or_nsems=0, # Updated in second pass if needed
                            nattch_or_msgs=0
                        )
                        # Re-query with standard ipcs to get attachments if -p changed layout
                        detail = self._run_cmd(["ipcs", "-m", "-i", res.id])
                        res.nattch_or_msgs = self._extract_val(detail, r"nattch\s+(:|=)\s+(\d+)")
                        res.size_or_nsems = self._extract_val(detail, r"bytes\s+(:|=)\s+(\d+)")
                        res.cpid = self._extract_val(detail, r"cpid\s+(:|=)\s+(\d+)")
                        res.lpid = self._extract_val(detail, r"lpid\s+(:|=)\s+(\d+)")
                        
                        if res.nattch_or_msgs == 0:
                            res.status = "GHOST"
                        resources.append(res)
                    except (IndexError, ValueError):
                        continue
        return resources

    def get_sem_resources(self) -> List[IPCResource]:
        """Parses semaphore arrays."""
        resources = []
        output = self._run_cmd(["ipcs", "-s"])
        lines = output.splitlines()

        parsing_data = False
        for line in lines:
            if "semid" in line.lower():
                parsing_data = True
                continue
            if parsing_data and line.strip() and not line.startswith("-----"):
                parts = line.split()
                if len(parts) >= 5:
                    res = IPCResource(
                        type="sem",
                        key=parts[0],
                        id=parts[1],
                        owner=parts[2],
                        perms=parts[3],
                        size_or_nsems=int(parts[4]),
                        nattch_or_msgs=0
                    )
                    resources.append(res)
        return resources

    def _extract_val(self, text: str, pattern: str) -> int:
        match = re.search(pattern, text, re.IGNORECASE)
        return int(match.group(2)) if match else 0

    def get_limits(self) -> Dict[str, Any]:
        """Fetches kernel IPC limits."""
        limits = {}
        if self.system == "linux":
            try:
                with open("/proc/sys/kernel/sem", "r") as f:
                    val = f.read().split()
                    limits["semmsl"] = int(val[0]) # max sem per array
                    limits["semmns"] = int(val[1]) # max sem system wide
                    limits["semopm"] = int(val[2]) # max ops per call
                    limits["semmni"] = int(val[3]) # max arrays
            except FileNotFoundError:
                pass
        elif self.system == "darwin":
            out = self._run_cmd(["sysctl", "kern.sysv"])
            for line in out.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    limits[k.strip()] = v.strip()
        return limits

    def audit_report(self) -> Dict[str, Any]:
        """Generates a comprehensive audit report."""
        shm = self.get_shm_resources()
        sem = self.get_sem_resources()
        
        ghost_shm = [r for r in shm if r.status == "GHOST"]
        
        limits = self.get_limits()
        sem_usage_pct = 0
        if "semmni" in limits and len(sem) > 0:
            sem_usage_pct = (len(sem) / float(limits["semmni"])) * 100

        return {
            "summary": {
                "total_shm": len(shm),
                "ghost_shm": len(ghost_shm),
                "total_sem_arrays": len(sem),
                "sem_capacity_usage_pct": round(sem_usage_pct, 2)
            },
            "resources": [asdict(r) for r in shm + sem],
            "warnings": self._generate_warnings(ghost_shm, sem_usage_pct)
        }

    def _generate_warnings(self, ghost_shm: List[IPCResource], sem_usage: float) -> List[str]:
        warnings = []
        if ghost_shm:
            warnings.append(f"Detected {len(ghost_shm)} ghost shared memory segments (0 attachments).")
        if sem_usage > 80:
            warnings.append(f"Semaphore array usage is critical: {sem_usage}%.")
        return warnings

    def sweep(self, dry_run: bool = True) -> List[str]:
        """Removes orphaned (ghost) resources."""
        shm = self.get_shm_resources()
        removed = []
        for res in shm:
            if res.status == "GHOST":
                cmd = ["ipcrm", "-m", res.id]
                if not dry_run:
                    subprocess.run(cmd, check=False)
                removed.append(f"shm:{res.id}")
        return removed


def main():
    parser = argparse.ArgumentParser(description="IPC Resource Auditor")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
    parser.add_argument("--sweep", action="store_true", help="Clean up orphaned resources")
    parser.add_argument("--force", action="store_true", help="Actually perform cleanup (disable dry-run)")
    
    args = parser.parse_args()
    auditor = IPCAuditor()

    if args.sweep:
        dry_run = not args.force
        removed = auditor.sweep(dry_run=dry_run)
        if args.json:
            print(json.dumps({"action": "sweep", "dry_run": dry_run, "removed": removed}))
        else:
            mode = "[DRY RUN] " if dry_run else ""
            for item in removed:
                print(f"{mode}Cleaned up {item}")
            if not removed:
                print("No orphaned resources found.")
        return

    report = auditor.audit_report()
    
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("=== IPC Resource Audit ===")
        print(f"SHM Segments: {report['summary']['total_shm']} ({report['summary']['ghost_shm']} ghost)")
        print(f"SEM Arrays:   {report['summary']['total_sem_arrays']} ({report['summary']['sem_capacity_usage_pct']}% capacity)")
        
        if report["warnings"]:
            print("\nWARNINGS:")
            for w in report["warnings"]:
                print(f"  - {w}")
        
        print("\nResource Map:")
        print(f"{'TYPE':<5} {'ID':<10} {'KEY':<12} {'OWNER':<10} {'NATTCH':<6} {'STATUS':<8}")
        for r in report["resources"]:
            print(f"{r['type']:<5} {r['id']:<10} {r['key']:<12} {r['owner']:<10} {r['nattch_or_msgs']:<6} {r['status']:<8}")


if __name__ == "__main__":
    main()
