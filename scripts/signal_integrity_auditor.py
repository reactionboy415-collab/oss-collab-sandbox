import argparse
import logging
import os
import signal
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set

import psutil

# Configure logging for production-level feedback
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("signal_integrity_auditor")

@dataclass
class SignalDisposition:
    """Represents the signal handling state of a process."""
    pid: int
    name: str
    blocked: Set[int]
    ignored: Set[int]
    caught: Set[int]
    pending: Set[int]

class SignalAuditor:
    """
    Utility to audit POSIX signal dispositions and identify process lifecycle issues.
    """

    def __init__(self):
        # Map signal numbers to names for human-readable output
        self.signame_map = {
            getattr(signal, s): s
            for s in dir(signal)
            if s.startswith("SIG") and "_" not in s
        }

    def _parse_mask(self, hex_mask: str) -> Set[int]:
        """
        Parses a 64-bit hex mask from /proc/[pid]/status into a set of signal numbers.
        The bitmask follows the bit position = signal number - 1 rule.
        """
        try:
            mask_val = int(hex_mask, 16)
            return {i + 1 for i in range(64) if (mask_val >> i) & 1}
        except (ValueError, TypeError):
            return set()

    def get_disposition(self, pid: int) -> Optional[SignalDisposition]:
        """
        Reads /proc/[pid]/status to extract signal masks.
        """
        status_path = Path(f"/proc/{pid}/status")
        if not status_path.exists():
            return None

        try:
            content = status_path.read_text()
            data: Dict[str, str] = {}
            for line in content.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    data[k.strip()] = v.strip()

            return SignalDisposition(
                pid=pid,
                name=data.get("Name", "unknown"),
                blocked=self._parse_mask(data.get("SigBlk", "0")),
                ignored=self._parse_mask(data.get("SigIgn", "0")),
                caught=self._parse_mask(data.get("SigCgt", "0")),
                pending=self._parse_mask(data.get("SigPnd", "0")),
            )
        except (PermissionError, ProcessLookupError):
            logger.error(f"Access denied or process vanished for PID {pid}")
            return None

    def audit_wrapper_propagation(self, pid: int):
        """
        Inspects a process and its children to detect if the parent is a wrapper script
        failing to propagate signals like SIGTERM.
        """
        try:
            parent = psutil.Process(pid)
            children = parent.children(recursive=True)
        except psutil.NoSuchProcess:
            logger.error(f"PID {pid} not found.")
            return

        logger.info(f"--- Wrapper Propagation Audit for PID {pid} [{parent.name()}] ---")
        p_disp = self.get_disposition(pid)
        if not p_disp:
            return

        # Standard bad behavior: Shell wrappers often ignore or block signals they should forward
        if signal.SIGTERM in p_disp.ignored or signal.SIGTERM in p_disp.blocked:
            logger.warning(f"[CRITICAL] Parent {pid} is ignoring/blocking SIGTERM. Children may become orphaned.")

        for child in children:
            c_disp = self.get_disposition(child.pid)
            if not c_disp:
                continue
            
            # If parent ignores SIGTERM but child catches it, the parent is likely a 'signal swallower'
            if signal.SIGTERM in p_disp.ignored and signal.SIGTERM in c_disp.caught:
                logger.warning(
                    f"[MISMATCH] Potential signal swallowing detected: "
                    f"Parent {pid} ignores SIGTERM, but Child {child.pid} [{child.name()}] expects it."
                )

    def trace_signal_latency(self, pid: int, signum: int = signal.SIGUSR1, iterations: int = 3):
        """
        Measures how quickly a process handles a non-destructive signal.
        Requires the process to have a handler (SigCgt) for the signal to be meaningful.
        """
        disp = self.get_disposition(pid)
        if not disp:
            return

        if signum not in disp.caught:
            logger.error(f"Process {pid} does not catch {self.signame_map.get(signum, signum)}. Trace aborted.")
            return

        logger.info(f"--- Signal Trace: Sending {self.signame_map.get(signum, signum)} to PID {pid} --- ")
        
        for i in range(iterations):
            start_time = time.perf_counter()
            try:
                os.kill(pid, signum)
                # We poll the SigPnd mask. When it clears, the signal has been delivered/handled.
                # Note: This is an approximation of kernel-level delivery latency.
                delivered = False
                for _ in range(1000): # 1 second max timeout
                    d = self.get_disposition(pid)
                    if d and signum not in d.pending:
                        delivered = True
                        break
                    time.sleep(0.001)
                
                duration = (time.perf_counter() - start_time) * 1000
                if delivered:
                    logger.info(f"Iteration {i+1}: Response latency {duration:.4f}ms")
                else:
                    logger.warning(f"Iteration {i+1}: Signal timed out or remained pending.")
            except PermissionError:
                logger.error("Permission denied when sending signal.")
                break

    def run_full_audit(self, pid: int):
        """
        Performs a comprehensive check of the process's signal state.
        """
        disp = self.get_disposition(pid)
        if not disp:
            return

        print(f"\nSignal Audit Report for {disp.name} (PID: {pid})")
        print("=" * 50)
        
        critical_sigs = [signal.SIGTERM, signal.SIGINT, signal.SIGHUP]
        
        print(f"{'Signal':<15} | {'Status':<15}")
        print("-" * 32)
        for sig in critical_sigs:
            name = self.signame_map.get(sig, str(sig))
            status = "DEFAULT"
            if sig in disp.blocked: status = "BLOCKED (!!)"
            elif sig in disp.ignored: status = "IGNORED (!)"
            elif sig in disp.caught: status = "CAUGHT"
            print(f"{name:<15} | {status:<15}")

        if any(s in disp.blocked for s in critical_sigs):
            logger.warning("Warning: Critical termination signals are BLOCKED. Process might hang during teardown.")

def main():
    parser = argparse.ArgumentParser(description="Process Signal Lifecycle & Masking Auditor")
    parser.add_argument("pid", type=int, help="Process ID to audit")
    parser.add_argument("--trace", action="store_true", help="Perform signal latency trace using SIGUSR1")
    parser.add_argument("--audit-wrappers", action="store_true", help="Detect signal propagation issues in process tree")
    
    args = parser.parse_args()
    auditor = SignalAuditor()

    if args.audit_wrappers:
        auditor.audit_wrapper_propagation(args.pid)
    
    auditor.run_full_audit(args.pid)

    if args.trace:
        auditor.trace_signal_latency(args.pid)

if __name__ == "__main__":
    main()
