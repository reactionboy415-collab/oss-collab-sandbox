import os
import sys
import signal
import time
import logging
import subprocess
import collections
from pathlib import Path
from typing import Dict, List, Set, Optional, NamedTuple

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("shutdown-integrity")

class ComponentConfig(NamedTuple):
    """Configuration for a service component managed by the orchestrator."""
    name: str
    stop_command: str
    pid_file: Path
    dependencies: List[str]
    timeout: int = 30
    check_sockets: bool = True

class ExitReport(NamedTuple):
    """Results of a component's shutdown sequence."""
    name: str
    exit_code: Optional[int]
    leaked_processes: List[int]
    stale_files: List[str]
    socket_drain_success: bool
    duration: float

class ShutdownOrchestrator:
    """
    Orchestrates the graceful teardown of service components based on a DAG.
    Verifies integrity via socket monitoring and leakage detection.
    """

    def __init__(self, components: List[ComponentConfig]):
        self.components = {c.name: c for c in components}
        self.shutdown_order = self._compute_shutdown_order()
        self._interrupted = False
        signal.signal(signal.SIGINT, self._handle_signal)
        signal.signal(signal.SIGTERM, self._handle_signal)

    def _handle_signal(self, signum, frame):
        logger.warning(f"Received signal {signum}, initiating emergency halt...")
        self._interrupted = True

    def _compute_shutdown_order(self) -> List[str]:
        """
        Computes the topological sort of the component DAG to determine
        shutdown order (dependencies must be shut down AFTER their dependents).
        """
        adj = collections.defaultdict(list)
        in_degree = {name: 0 for name in self.components}
        
        for name, config in self.components.items():
            for dep in config.dependencies:
                # Dependency link: dep -> name (Startup order)
                # For shutdown, we want the inverse of startup order
                adj[dep].append(name)
                in_degree[name] += 1

        # Standard Kahn's algorithm for startup order
        queue = collections.deque([n for n in in_degree if in_degree[n] == 0])
        startup_order = []

        while queue:
            u = queue.popleft()
            startup_order.append(u)
            for v in adj[u]:
                in_degree[v] -= 1
                if in_degree[v] == 0:
                    queue.append(v)

        if len(startup_order) != len(self.components):
            raise ValueError("Circular dependency detected in service graph")

        # Shutdown is the reverse of startup
        return list(reversed(startup_order))

    def _get_pid_from_file(self, pid_file: Path) -> Optional[int]:
        if not pid_file.exists():
            return None
        try:
            return int(pid_file.read_text().strip())
        except (ValueError, OSError):
            return None

    def _get_active_sockets(self, pid: int) -> Set[str]:
        """
        Parses /proc/net/tcp and /proc/net/tcp6 to find open sockets for a PID.
        In a real production env, this maps inodes via /proc/[pid]/fd.
        """
        active_inodes = set()
        try:
            fd_path = f"/proc/{pid}/fd"
            if os.path.exists(fd_path):
                for fd in os.listdir(fd_path):
                    target = os.readlink(os.path.join(fd_path, fd))
                    if target.startswith("socket:["):
                        inode = target[len("socket:["):-1]
                        active_inodes.add(inode)
        except (OSError, PermissionError):
            pass
        return active_inodes

    def _verify_socket_draining(self, pid: int, timeout: int) -> bool:
        """Monitors /proc/net/tcp to ensure established connections are closed."""
        start_time = time.time()
        while time.time() - start_time < timeout:
            inodes = self._get_active_sockets(pid)
            if not inodes:
                return True
            
            # Check if any of these inodes are in ESTABLISHED state (01)
            # in /proc/net/tcp
            found_active = False
            for net_file in ["/proc/net/tcp", "/proc/net/tcp6"]:
                if not os.path.exists(net_file): continue
                with open(net_file, 'r') as f:
                    f.readline() # skip header
                    for line in f:
                        parts = line.split()
                        state = parts[3]
                        inode = parts[9]
                        if inode in inodes and state == "01":
                            found_active = True
                            break
                if found_active: break
            
            if not found_active:
                return True
            time.sleep(0.5)
        return False

    def _get_child_pids(self, parent_pid: int) -> List[int]:
        children = []
        try:
            for pid_dir in Path("/proc").glob("[0-9]*"):
                try:
                    with open(pid_dir / "stat", "r") as f:
                        parts = f.read().split()
                        # PPID is at index 3 in /proc/pid/stat
                        if int(parts[3]) == parent_pid:
                            children.append(int(parts[0]))
                except (OSError, ValueError, IndexError):
                    continue
        except Exception:
            pass
        return children

    def run_shutdown(self) -> List[ExitReport]:
        """Executes the shutdown sequence and returns integrity reports."""
        reports = []
        logger.info(f"Starting orchestrated shutdown. Order: {' -> '.join(self.shutdown_order)}")

        for name in self.shutdown_order:
            if self._interrupted:
                logger.error("Shutdown sequence interrupted by user.")
                break

            config = self.components[name]
            pid = self._get_pid_from_file(config.pid_file)
            start_ts = time.time()
            
            logger.info(f"Shutting down component: {name} (PID: {pid or 'Unknown'})")
            
            # Execute stop command
            try:
                subprocess.run(config.stop_command, shell=True, check=True, capture_output=True)
            except subprocess.CalledProcessError as e:
                logger.error(f"Stop command failed for {name}: {e.stderr.decode()}")

            # Wait and Monitor
            exit_code = None
            socket_drained = True
            if pid:
                # Monitor sockets
                if config.check_sockets:
                    socket_drained = self._verify_socket_draining(pid, config.timeout // 2)
                
                # Wait for process to exit
                wait_start = time.time()
                while time.time() - wait_start < config.timeout:
                    if not os.path.exists(f"/proc/{pid}"):
                        exit_code = 0 # Simplified assumption for external stop commands
                        break
                    time.sleep(0.5)
                else:
                    logger.warning(f"Component {name} (PID {pid}) failed to exit within timeout.")
                    exit_code = -1
            
            duration = time.time() - start_ts

            # Post-exit Leakage Scan
            leaked = []
            if pid:
                leaked = self._get_child_pids(pid)
            
            stale_files = []
            if config.pid_file.exists():
                stale_files.append(str(config.pid_file))

            reports.append(ExitReport(
                name=name,
                exit_code=exit_code,
                leaked_processes=leaked,
                stale_files=stale_files,
                socket_drain_success=socket_drained,
                duration=duration
            ))

        return reports

    def print_integrity_report(self, reports: List[ExitReport]):
        """Formats and prints the final integrity audit."""
        print("\n" + "="*60)
        print("SHUTDOWN INTEGRITY AUDIT REPORT")
        print("="*60)
        
        all_clean = True
        for r in reports:
            status = "OK" if (r.exit_code == 0 and not r.leaked_processes and not r.stale_files and r.socket_drain_success) else "DIRTY"
            if status == "DIRTY": all_clean = False
            
            print(f"\nComponent: {r.name}")
            print(f"  Status:         {status}")
            print(f"  Exit Code:      {r.exit_code}")
            print(f"  Duration:       {r.duration:.2f}s")
            print(f"  Socket Drain:   {'SUCCESS' if r.socket_drain_success else 'FAILED'}")
            
            if r.leaked_processes:
                print(f"  [!] LEAKED PROCS: {r.leaked_processes}")
            if r.stale_files:
                print(f"  [!] STALE FILES:  {r.stale_files}")
        
        print("\n" + "="*60)
        if all_clean:
            print("FINAL VERDICT: CLEAN SHUTDOWN")
            sys.exit(0)
        else:
            print("FINAL VERDICT: DIRTY SHUTDOWN DETECTED")
            sys.exit(1)

if __name__ == "__main__":
    # Example configuration matching technical spec requirements
    # In a real scenario, this could be loaded from a YAML/JSON file.
    configs = [
        ComponentConfig(
            name="gateway",
            stop_command="kill $(cat /tmp/gateway.pid)",
            pid_file=Path("/tmp/gateway.pid"),
            dependencies=["api-server"],
            timeout=15
        ),
        ComponentConfig(
            name="api-server",
            stop_command="kill $(cat /tmp/api.pid)",
            pid_file=Path("/tmp/api.pid"),
            dependencies=["database"],
            timeout=20
        ),
        ComponentConfig(
            name="database",
            stop_command="kill $(cat /tmp/db.pid)",
            pid_file=Path("/tmp/db.pid"),
            dependencies=[],
            timeout=30
        )
    ]

    orchestrator = ShutdownOrchestrator(configs)
    try:
        results = orchestrator.run_shutdown()
        orchestrator.print_integrity_report(results)
    except Exception as exc:
        logger.critical(f"Fatal orchestrator error: {exc}", exc_info=True)
        sys.exit(1)
