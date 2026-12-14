"""
Engineering Context Packager & Reproducibility Bundler.

This utility snapshots the current runtime context of a sandbox session, capturing
environment variables, process trees, network states, and filesystem diffs.
It facilitates rapid issue reproduction by creating a portable 'frozen' state.
"""

import argparse
import json
import os
import platform
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore


class ContextPackager:
    """Captures and verifies the runtime state of the engineering environment."""

    SENSITIVE_KEYS = {"TOKEN", "SECRET", "PASSWORD", "KEY", "AUTH", "CREDENTIAL", "CERT"}

    def __init__(self, output_dir: str = "repro_bundles"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def _sanitize_env(self) -> Dict[str, str]:
        """Filters out sensitive environment variables."""
        sanitized = {}
        for key, value in os.environ.items():
            if any(s in key.upper() for s in self.SENSITIVE_KEYS):
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = value
        return sanitized

    def _get_process_tree(self) -> List[Dict[str, Any]]:
        """Captures the current process hierarchy using psutil."""
        if not psutil:
            return [{"error": "psutil not installed; process tree unavailable"}]

        processes = []
        try:
            current_process = psutil.Process()
            children = current_process.children(recursive=True)
            for proc in [current_process] + children:
                try:
                    with proc.oneshot():
                        processes.append({
                            "pid": proc.pid,
                            "ppid": proc.ppid(),
                            "name": proc.name(),
                            "cmdline": proc.cmdline(),
                            "cpu_percent": proc.cpu_percent(),
                            "memory_info": proc.memory_info()._asdict(),
                            "create_time": proc.create_time(),
                        })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as e:
            processes.append({"error": str(e)})
        return processes

    def _get_network_sockets(self) -> List[Dict[str, Any]]:
        """Captures active network connections and listening ports."""
        if not psutil:
            return [{"error": "psutil not installed; network state unavailable"}]

        connections = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                connections.append({
                    "fd": conn.fd,
                    "family": str(conn.family),
                    "type": str(conn.type),
                    "laddr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                    "raddr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                    "status": conn.status,
                    "pid": conn.pid
                })
        except (psutil.AccessDenied, Exception) as e:
            connections.append({"error": str(e)})
        return connections

    def _get_git_delta(self) -> Dict[str, str]:
        """Captures uncommitted git changes and HEAD hash."""
        delta = {"head": "unknown", "diff": "", "status": ""}
        try:
            delta["head"] = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
            delta["diff"] = subprocess.check_output(["git", "diff", "HEAD"], text=True)
            delta["status"] = subprocess.check_output(["git", "status", "--porcelain"], text=True)
        except (subprocess.CalledProcessError, FileNotFoundError):
            delta["error"] = "Not a git repository or git not found"
        return delta

    def bundle(self) -> str:
        """Aggregates all context into a timestamped JSON file."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        manifest = {
            "metadata": {
                "timestamp": timestamp,
                "os": platform.platform(),
                "python_version": sys.version,
                "arch": platform.machine(),
            },
            "environment": self._sanitize_env(),
            "process_tree": self._get_process_tree(),
            "network_sockets": self._get_network_sockets(),
            "filesystem_delta": self._get_git_delta(),
        }

        file_path = self.output_dir / f"repro_context_{timestamp}.json"
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)

        return str(file_path)

    def verify(self, bundle_path: str):
        """Compares current environment against a provided bundle."""
        with open(bundle_path, "r", encoding="utf-8") as f:
            bundle = json.load(f)

        print(f"--- Verifying Context against Bundle: {bundle_path} ---")
        
        # Check Python version
        if bundle["metadata"]["python_version"].split()[0] != sys.version.split()[0]:
            print(f"[WARN] Python version mismatch: Bundle({bundle['metadata']['python_version']}) vs Local({sys.version})")

        # Check for port conflicts
        local_sockets = self._get_network_sockets()
        bundle_ports = {s['laddr'].split(':')[-1] for s in bundle['network_sockets'] if s.get('laddr')}
        local_ports = {s['laddr'].split(':')[-1] for s in local_sockets if s.get('laddr')}
        
        conflicts = bundle_ports.intersection(local_ports)
        if conflicts:
            print(f"[WARN] Potential port conflicts found: {conflicts}")

        # Git HEAD check
        current_git = self._get_git_delta()
        if current_git.get("head") != bundle["filesystem_delta"].get("head"):
            print(f"[CRIT] Git HEAD mismatch! Bundle is at {bundle['filesystem_delta'].get('head')}")
        
        print("--- Verification Complete ---")


def main():
    parser = argparse.ArgumentParser(description="Engineering Context Packager")
    parser.add_argument("--bundle", action="store_true", help="Create a new context bundle")
    parser.add_argument("--verify", type=str, help="Verify local context against a JSON bundle")
    parser.add_argument("--output-dir", type=str, default="repro_bundles", help="Directory for bundles")

    args = parser.parse_args()
    packager = ContextPackager(output_dir=args.output_dir)

    if args.bundle:
        path = packager.bundle()
        print(f"Context bundled successfully: {path}")
    elif args.verify:
        packager.verify(args.verify)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()",
  "commit_subject": "feat: add Engineering Context Packager for rapid issue reproduction"
}