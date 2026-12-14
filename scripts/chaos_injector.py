import argparse
import logging
import multiprocessing
import os
import re
import signal
import subprocess
import sys
import time
from typing import List, NoReturn, Optional

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger(__name__)

class ChaosInjector:
    """
    A utility for injecting controlled environmental failures to test system resilience.
    Includes mechanisms for CPU saturation, network degradation, process termination,
    and memory pressure with an automated fail-safe watchdog.
    """

    def __init__(self, duration: int):
        self.duration = duration
        self.processes: List[multiprocessing.Process] = []
        self._active_network_dev: Optional[str] = None

    def _fail_safe_handler(self, signum: int, frame: object) -> None:
        """Signal handler to ensure cleanup on interrupt or timeout."""
        logger.warning(f"Fail-safe triggered via signal {signum}. Restoring system state...")
        self.cleanup()
        sys.exit(1)

    def cleanup(self) -> None:
        """Terminates all background chaos processes and reverts system configurations."""
        # Terminate stress processes
        for p in self.processes:
            if p.is_alive():
                logger.info(f"Stopping chaos worker process {p.pid}")
                p.terminate()
                p.join(timeout=2)
                if p.is_alive():
                    p.kill()

        # Revert network mangling if applied
        if self._active_network_dev:
            logger.info(f"Removing network constraints from {self._active_network_dev}")
            subprocess.run(
                ["sudo", "tc", "qdisc", "del", "dev", self._active_network_dev, "root"],
                capture_output=True,
                check=False
            )

    def run_with_timeout(self) -> None:
        """Monitors the chaos duration and triggers cleanup."""
        signal.signal(signal.SIGINT, self._fail_safe_handler)
        signal.signal(signal.SIGTERM, self._fail_safe_handler)

        logger.info(f"Chaos injection active for {self.duration} seconds...")
        try:
            time.sleep(self.duration)
        except KeyboardInterrupt:
            pass
        finally:
            logger.info("Duration reached or interrupted. Cleaning up.")
            self.cleanup()

    def stress_cpu(self, core_count: int) -> None:
        """Spawns workers to saturate specified number of CPU cores."""
        def _load_cpu() -> NoReturn:
            while True:
                _ = 1000 * 1000

        logger.info(f"Injecting CPU stress on {core_count} cores")
        for _ in range(core_count):
            p = multiprocessing.Process(target=_load_cpu, daemon=True)
            p.start()
            self.processes.append(p)

    def stress_memory(self, megabytes: int) -> None:
        """Allocates and holds a specific amount of memory."""
        def _load_mem(size_mb: int) -> NoReturn:
            # Allocate memory as a list of bytearrays
            hold = [bytearray(1024 * 1024) for _ in range(size_mb)]
            logger.info(f"Worker {os.getpid()} allocated {len(hold)} MB")
            while True:
                time.sleep(10)

        logger.info(f"Injecting memory pressure: {megabytes} MB")
        p = multiprocessing.Process(target=_load_mem, args=(megabytes,), daemon=True)
        p.start()
        self.processes.append(p)

    def mangle_network(self, interface: str, delay_ms: int, loss_percent: float) -> None:
        """Uses Linux Traffic Control (tc) to induce latency and packet loss."""
        self._active_network_dev = interface
        cmd = [
            "sudo", "tc", "qdisc", "add", "dev", interface, "root", "netem",
            "delay", f"{delay_ms}ms", "loss", f"{loss_percent}%"
        ]
        logger.info(f"Injecting network degradation on {interface}: {delay_ms}ms delay, {loss_percent}% loss")
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            logger.error(f"Failed to apply network mangling: {result.stderr}")
            self._active_network_dev = None

    def reap_processes(self, pattern: str, interval: int) -> None:
        """Periodically kills processes matching the regex pattern."""
        def _reaper_loop(regex_pattern: str, loop_interval: int) -> NoReturn:
            compiled_re = re.compile(regex_pattern)
            while True:
                # Use ps to get pids and commands
                try:
                    output = subprocess.check_output(["ps", "-e", "-o", "pid,args"], text=True)
                    for line in output.splitlines()[1:]:
                        parts = line.strip().split(None, 1)
                        if len(parts) < 2:
                            continue
                        pid, cmd = parts[0], parts[1]
                        if compiled_re.search(cmd) and int(pid) != os.getpid():
                            logger.warning(f"Reaper: Killing process {pid} ({cmd})")
                            os.kill(int(pid), signal.SIGKILL)
                except Exception as e:
                    logger.error(f"Reaper error: {e}")
                time.sleep(loop_interval)

        logger.info(f"Process Reaper active: killing matches for '{pattern}' every {interval}s")
        p = multiprocessing.Process(target=_reaper_loop, args=(pattern, interval), daemon=True)
        p.start()
        self.processes.append(p)


def main() -> None:
    parser = argparse.ArgumentParser(description="Chaos Injector: Resilience Testing Utility")
    parser.add_argument("--duration", type=int, default=60, help="Duration of the chaos event in seconds")
    
    subparsers = parser.add_subparsers(dest="command", help="Chaos type")

    # CPU Stress
    cpu_parser = subparsers.add_parser("cpu", help="CPU saturation")
    cpu_parser.add_argument("--cores", type=int, default=multiprocessing.cpu_count(), help="Number of cores to saturate")

    # Memory Pressure
    mem_parser = subparsers.add_parser("memory", help="Memory pressure")
    mem_parser.add_argument("--mb", type=int, required=True, help="Amount of memory to consume in MB")

    # Network Mangling
    net_parser = subparsers.add_parser("network", help="Network degradation")
    net_parser.add_argument("--interface", type=str, default="eth0", help="Network interface to target")
    net_parser.add_argument("--delay", type=int, default=100, help="Latency to add (ms)")
    net_parser.add_argument("--loss", type=float, default=1.0, help="Packet loss percentage")

    # Process Reaper
    reap_parser = subparsers.add_parser("reap", help="Kill processes by pattern")
    reap_parser.add_argument("--pattern", type=str, required=True, help="Regex pattern of process command line")
    reap_parser.add_argument("--interval", type=int, default=5, help="Check interval in seconds")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    injector = ChaosInjector(duration=args.duration)

    try:
        if args.command == "cpu":
            injector.stress_cpu(args.cores)
        elif args.command == "memory":
            injector.stress_memory(args.mb)
        elif args.command == "network":
            injector.mangle_network(args.interface, args.delay, args.loss)
        elif args.command == "reap":
            injector.reap_processes(args.pattern, args.interval)

        injector.run_with_timeout()
    except Exception as e:
        logger.error(f"Execution error: {e}")
        injector.cleanup()
        sys.exit(1)

if __name__ == "__main__":
    main()