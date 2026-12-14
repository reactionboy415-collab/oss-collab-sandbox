import os
import sys
import time
import signal
import psutil
import json
import logging
from dataclasses import dataclass, asdict, field
from typing import Dict, List, Optional, Set

# Configure logging for production visibility
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("quota-guard")

# Configuration Constants
TAG_ENV_VAR = "SANDBOX_USER_ID"
DEFAULT_SOFT_MEMORY_LIMIT_MB = 1024  # 1GB
DEFAULT_HARD_MEMORY_LIMIT_MB = 2048  # 2GB
DEFAULT_CPU_PERCENT_LIMIT = 80.0     # 80% of total system
TERMINATION_GRACE_PERIOD = 5         # seconds

@dataclass
class ResourceUsage:
    cpu_percent: float = 0.0
    memory_rss_mb: float = 0.0
    read_bytes: int = 0
    write_bytes: int = 0
    process_count: int = 0
    pids: List[int] = field(default_factory=list)

@dataclass
class QuotaLimits:
    max_memory_mb: float
    max_cpu_percent: float
    max_duration_seconds: Optional[int] = None

class AttributionEngine:
    """Traverses the process tree to attribute resources to specific sandbox users."""

    @staticmethod
    def get_user_from_proc(proc: psutil.Process) -> Optional[str]:
        """Attempts to identify the sandbox user from environment variables or process owner."""
        try:
            env = proc.environ()
            if TAG_ENV_VAR in env:
                return env[TAG_ENV_VAR]
            return proc.username()
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            return None

    def collect_usage(self) -> Dict[str, ResourceUsage]:
        """Aggregates resource consumption per user."""
        stats: Dict[str, ResourceUsage] = {}

        for proc in psutil.process_iter(['pid', 'name', 'username']):
            try:
                user_id = self.get_user_from_proc(proc)
                if not user_id or user_id == "root":
                    continue

                if user_id not in stats:
                    stats[user_id] = ResourceUsage()

                mem_info = proc.memory_info()
                io_info = proc.io_counters() if hasattr(proc, 'io_counters') else None
                
                stats[user_id].cpu_percent += proc.cpu_percent(interval=None)
                stats[user_id].memory_rss_mb += mem_info.rss / (1024 * 1024)
                if io_info:
                    stats[user_id].read_bytes += io_info.read_bytes
                    stats[user_id].write_bytes += io_info.write_bytes
                stats[user_id].process_count += 1
                stats[user_id].pids.append(proc.pid)

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        return stats

class QuotaController:
    """Determines if users have exceeded their allocated resource quotas."""

    def __init__(self, soft_limit_mb: float, hard_limit_mb: float):
        self.soft_limit_mb = soft_limit_mb
        self.hard_limit_mb = hard_limit_mb

    def check_violations(self, usage_map: Dict[str, ResourceUsage]) -> List[str]:
        """Returns a list of user IDs that exceed the hard memory limit."""
        violators = []
        for user_id, usage in usage_map.items():
            if usage.memory_rss_mb > self.hard_limit_mb:
                logger.warning(f"User {user_id} violated hard limit: {usage.memory_rss_mb:.2f}MB > {self.hard_limit_mb}MB")
                violators.append(user_id)
            elif usage.memory_rss_mb > self.soft_limit_mb:
                logger.info(f"User {user_id} above soft limit: {usage.memory_rss_mb:.2f}MB")
        return violators

class FairUseEnforcer:
    """Handles termination of processes for non-compliant sessions."""

    @staticmethod
    def enforce(user_id: str, pids: List[int]):
        """Issues SIGTERM followed by SIGKILL if processes persist."""
        logger.error(f"Enforcing quota on user {user_id}. Terminating {len(pids)} processes.")
        
        procs = []
        for pid in pids:
            try:
                p = psutil.Process(pid)
                p.terminate()
                procs.append(p)
            except psutil.NoSuchProcess:
                continue

        # Wait for processes to exit gracefully
        gone, alive = psutil.wait_procs(procs, timeout=TERMINATION_GRACE_PERIOD)
        
        for p in alive:
            logger.warning(f"Process {p.pid} ignored SIGTERM, issuing SIGKILL.")
            try:
                p.kill()
            except psutil.NoSuchProcess:
                continue

class UsageReporter:
    """Generates reports on current sandbox utilization."""

    @staticmethod
    def report_json(usage_map: Dict[str, ResourceUsage]):
        """Outputs a JSON summary for dashboarding."""
        report = {uid: asdict(usage) for uid, usage in usage_map.items()}
        print(json.dumps(report, indent=2))

class QuotaGuard:
    """Main Orchestrator for the Resource Guard utility."""

    def __init__(self):
        self.engine = AttributionEngine()
        self.controller = QuotaController(
            soft_limit_mb=float(os.getenv("QUOTA_SOFT_LIMIT_MB", DEFAULT_SOFT_MEMORY_LIMIT_MB)),
            hard_limit_mb=float(os.getenv("QUOTA_HARD_LIMIT_MB", DEFAULT_HARD_MEMORY_LIMIT_MB))
        )
        self.enforcer = FairUseEnforcer()

    def run_once(self, dry_run: bool = False):
        """Performs a single scan and enforcement cycle."""
        usage_map = self.engine.collect_usage()
        
        # Basic JSON report to stdout
        UsageReporter.report_json(usage_map)

        violators = self.controller.check_violations(usage_map)
        
        if not dry_run:
            for user_id in violators:
                self.enforcer.enforce(user_id, usage_map[user_id].pids)
        else:
            if violators:
                logger.info(f"Dry run: would have terminated processes for {violators}")

def main():
    """Entry point for the quota guard script."""
    dry_run = "--dry-run" in sys.argv
    daemon_mode = "--daemon" in sys.argv
    interval = int(os.getenv("QUOTA_CHECK_INTERVAL", "30"))

    guard = QuotaGuard()
    
    logger.info("Starting Quota Management Guard...")
    if dry_run:
        logger.info("Mode: DRY RUN (No processes will be killed)")

    try:
        while True:
            guard.run_once(dry_run=dry_run)
            if not daemon_mode:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        logger.info("Quota Guard stopped by user.")

if __name__ == "__main__":
    main()