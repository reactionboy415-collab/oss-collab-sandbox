"""
I/O Scheduler & Block Device Queue Depth Auditor

This utility inspects the Linux storage stack via the sysfs filesystem (/sys/block)
to identify performance bottlenecks, sub-optimal scheduler choices, and 
configuration mismatches across physical and logical block devices.
"""

import json
import logging
import os
import pathlib
import sys
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Any

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger(__name__)

@dataclass
class DeviceAudit:
    name: str
    scheduler: str
    nr_requests: int
    rotational: bool
    read_ahead_kb: int
    max_sectors_kb: int
    is_nvme: bool
    recommendations: List[str]
    warnings: List[str]

class IOSchedulerAuditor:
    """Audits block device configurations for performance optimization."""

    SYS_BLOCK = pathlib.Path("/sys/block")

    def __init__(self, min_nr_requests: int = 128):
        self.min_nr_requests = min_nr_requests

    def _read_sysfs(self, path: pathlib.Path) -> str:
        """Reads a sysfs file and returns the stripped content."""
        try:
            return path.read_text().strip()
        except (FileNotFoundError, PermissionError):
            return ""

    def _get_active_scheduler(self, raw_scheduler: str) -> str:
        """Parses '[none] mq-deadline' style strings to return the active one."""
        if not raw_scheduler:
            return "unknown"
        import re
        match = re.search(r'\[(.*?)\]', raw_scheduler)
        return match.group(1) if match else raw_scheduler.split()[0]

    def audit_device(self, dev_path: pathlib.Path) -> Optional[DeviceAudit]:
        """Performs audit on a specific block device."""
        dev_name = dev_path.name
        
        # Filter out virtual devices like loopback or ram disks
        if dev_name.startswith(("loop", "ram", "zram")):
            return None

        queue_path = dev_path / "queue"
        if not queue_path.exists():
            return None

        # Extraction
        raw_sched = self._read_sysfs(queue_path / "scheduler")
        active_sched = self._get_active_scheduler(raw_sched)
        
        try:
            nr_requests = int(self._read_sysfs(queue_path / "nr_requests") or 0)
            rotational = self._read_sysfs(queue_path / "rotational") == "1"
            read_ahead_kb = int(self._read_sysfs(queue_path / "read_ahead_kb") or 0)
            max_sectors_kb = int(self._read_sysfs(queue_path / "max_sectors_kb") or 0)
        except ValueError:
            logger.debug(f"Could not parse integer values for {dev_name}")
            return None

        is_nvme = dev_name.startswith("nvme")
        
        recommendations = []
        warnings = []

        # Rule Engine
        if is_nvme:
            if active_sched not in ("none", "mq-deadline"):
                warnings.append(f"Complex scheduler '{active_sched}' detected on NVMe; 'none' is usually preferred for low latency.")
        elif not rotational:
            # SSD but not NVMe (e.g. SATA SSD)
            if active_sched == "cfq":
                warnings.append("Legacy CFQ scheduler detected on SSD; recommend mq-deadline or kyber.")
        else:
            # HDD
            if active_sched == "none":
                warnings.append("No scheduler (none) on rotational HDD may cause head thrashing under load.")

        if nr_requests < self.min_nr_requests:
            recommendations.append(f"Increase nr_requests from {nr_requests} to at least {self.min_nr_requests} for high-concurrency workloads.")

        if read_ahead_kb < 128:
            recommendations.append(f"Low read_ahead_kb ({read_ahead_kb}) may throttle sequential throughput.")

        return DeviceAudit(
            name=dev_name,
            scheduler=active_sched,
            nr_requests=nr_requests,
            rotational=rotational,
            read_ahead_kb=read_ahead_kb,
            max_sectors_kb=max_sectors_kb,
            is_nvme=is_nvme,
            recommendations=recommendations,
            warnings=warnings
        )

    def run(self) -> List[DeviceAudit]:
        """Scans /sys/block and returns list of audits."""
        if not self.SYS_BLOCK.exists():
            logger.error(f"{self.SYS_BLOCK} not found. This script must run on Linux.")
            return []

        audits = []
        for dev_path in self.SYS_BLOCK.iterdir():
            audit = self.audit_device(dev_path)
            if audit:
                audits.append(audit)
        return audits

def main():
    auditor = IOSchedulerAuditor()
    results = auditor.run()
    
    report = {
        "devices": [asdict(r) for r in results],
        "summary": {
            "total_scanned": len(results),
            "warnings_found": sum(len(r.warnings) for r in results),
            "recommendations_found": sum(len(r.recommendations) for r in results)
        }
    }

    print(json.dumps(report, indent=2))
    
    if report["summary"]["warnings_found"] > 0:
        sys.exit(0)  # Logic success even with warnings, but typically used for CI signaling

if __name__ == "__main__":
    main()",
  "commit_subject": "feat: add block device I/O scheduler and queue depth auditor"
}