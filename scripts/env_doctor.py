"""
Environment Diagnostic & Dependency Auditor

This utility performs a comprehensive check of the local development environment
to ensure compatibility with project requirements. It validates Python runtime,
virtual environment isolation, system binaries, hardware resources, and
python package dependencies.
"""

import argparse
import dataclasses
import json
import os
import platform
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple


@dataclasses.dataclass
class ProbeResult:
    """Represents the outcome of an individual diagnostic probe."""
    name: str
    passed: bool
    message: str
    details: Dict[str, Any] = dataclasses.field(default_factory=dict)


class DiagnosticRunner:
    """Orchestrates and executes a suite of environment probes."""

    def __init__(self, manifest_path: Optional[str] = None):
        self.manifest_path = manifest_path or "requirements.txt"
        self.results: List[ProbeResult] = []

    def run_all(self) -> bool:
        """Executes all probes and returns True if all critical ones pass."""
        self.results = [
            self.probe_runtime(),
            self.probe_venv(),
            self.probe_binaries(),
            self.probe_resources(),
            self.probe_dependencies(),
        ]
        return all(r.passed for r in self.results)

    def probe_runtime(self) -> ProbeResult:
        """Validates Python version (>=3.9) and architecture."""
        major, minor = sys.version_info.major, sys.version_info.minor
        passed = (major == 3 and minor >= 9)
        details = {
            "version": f"{major}.{minor}.{sys.version_info.micro}",
            "arch": platform.machine(),
            "implementation": platform.python_implementation()
        }
        msg = f"Python {details['version']} ({details['arch']}) detected."
        if not passed:
            msg += " Minimum requirement is Python 3.9."
        return ProbeResult("Runtime", passed, msg, details)

    def probe_venv(self) -> ProbeResult:
        """Inspects sys.prefix vs sys.base_prefix to ensure isolation."""
        # In a virtual environment, prefix != base_prefix
        is_venv = sys.prefix != sys.base_prefix
        details = {
            "prefix": sys.prefix,
            "base_prefix": sys.base_prefix,
            "is_isolated": is_venv
        }
        msg = "Running inside a virtual environment." if is_venv else "No virtual environment detected (Global Python)."
        return ProbeResult("VirtualEnv", is_venv, msg, details)

    def probe_binaries(self) -> ProbeResult:
        """Verifies existence of git and container runtimes via shutil.which."""
        required = ["git"]
        optional = ["docker", "podman"]
        found = []
        missing = []

        for b in required:
            path = shutil.which(b)
            if path:
                found.append(f"{b} ({path})")
            else:
                missing.append(b)

        optional_found = [b for b in optional if shutil.which(b)]
        
        passed = len(missing) == 0
        details = {"found": found, "missing": missing, "optional": optional_found}
        msg = f"Required binaries: {', '.join(found) if found else 'None'}. Missing: {', '.join(missing) if missing else 'None'}."
        return ProbeResult("Binaries", passed, msg, details)

    def probe_resources(self) -> ProbeResult:
        """Queries CPU count and system memory."""
        cpus = os.cpu_count() or 0
        mem_gb = 0.0

        try:
            if sys.platform == "linux":
                with open("/proc/meminfo", "r") as f:
                    for line in f:
                        if "MemTotal" in line:
                            mem_kb = int(line.split()[1])
                            mem_gb = mem_kb / (1024 * 1024)
                            break
            elif sys.platform == "darwin":
                out = subprocess.check_output(["sysctl", "-n", "hw.memsize"])
                mem_gb = int(out.strip()) / (1024**3)
            elif sys.platform == "win32":
                out = subprocess.check_output(["wmic", "ComputerSystem", "get", "TotalPhysicalMemory"], text=True)
                mem_gb = int(out.split()[1]) / (1024**3)
        except Exception:
            mem_gb = -1.0

        passed = cpus >= 2 and mem_gb >= 4.0
        details = {"cpus": cpus, "memory_gb": round(mem_gb, 2)}
        msg = f"{cpus} CPUs, {details['memory_gb']}GB RAM detected."
        return ProbeResult("Resources", passed, msg, details)

    def probe_dependencies(self) -> ProbeResult:
        """Checks installed packages against a project manifest."""
        manifest_file = os.path.join(os.path.dirname(__file__), "..", self.manifest_path)
        if not os.path.exists(manifest_file):
            return ProbeResult("Dependencies", True, f"Manifest {self.manifest_path} not found; skipping check.", {"skipped": True})

        try:
            # Get installed packages via pip list
            cmd = [sys.executable, "-m", "pip", "list", "--format", "json"]
            installed_raw = subprocess.check_output(cmd, stderr=subprocess.DEVNULL)
            installed_pkgs = {p["name"].lower(): p["version"] for p in json.loads(installed_raw)}
            
            # Simple requirements.txt parser (ignores versions/constraints for basic check)
            required_pkgs = []
            with open(manifest_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        # Extract name before comparison operators
                        name = line.split("=")[0].split(">")[0].split("<")[0].split("~")[0].strip().lower()
                        required_pkgs.append(name)

            missing = [p for p in required_pkgs if p not in installed_pkgs]
            passed = len(missing) == 0
            details = {"installed_count": len(installed_pkgs), "missing": missing}
            msg = f"{len(missing)} dependencies missing." if missing else "All dependencies from manifest satisfied."
            return ProbeResult("Dependencies", passed, msg, details)
        except Exception as e:
            return ProbeResult("Dependencies", False, f"Failed to audit dependencies: {str(e)}", {})


def print_report(results: List[ProbeResult]):
    """Prints a human-readable summary of probe results."""
    print(f"\n{'='*20} Environment Diagnostic {'='*20}")
    for r in results:
        status = "[PASS]" if r.passed else "[FAIL]"
        print(f"{status:<8} {r.name:<15}: {r.message}")
    print("="*63 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Diagnostic utility for contributor environment validation.")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format.")
    parser.add_argument("--manifest", type=str, default="requirements.txt", help="Path to requirements file.")
    args = parser.parse_args()

    runner = DiagnosticRunner(manifest_path=args.manifest)
    all_passed = runner.run_all()

    if args.json:
        print(json.dumps([dataclasses.asdict(r) for r in runner.results], indent=2))
    else:
        print_report(runner.results)
        if not all_passed:
            print("Some checks failed. Please resolve the issues above before proceeding.")
    
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
