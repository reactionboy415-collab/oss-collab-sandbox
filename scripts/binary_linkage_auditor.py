import argparse
import os
import platform
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set


@dataclass
class DependencyReport:
    """Data class representing the audit results for a single binary file."""
    path: str
    architecture: str
    is_valid: bool = True
    dependencies: List[str] = field(default_factory=list)
    missing_libs: List[str] = field(default_factory=list)
    arch_mismatches: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


class BinaryLinkageAuditor:
    """
    Audits binaries for architecture compatibility and shared library linkage.
    Supports Linux (ldd) and macOS (otool).
    """

    def __init__(self, verbose: bool = False):
        self.system = platform.system().lower()
        self.host_arch = self._normalize_arch(platform.machine())
        self.verbose = verbose
        self.visited: Set[str] = set()

    @staticmethod
    def _normalize_arch(arch: str) -> str:
        arch = arch.lower()
        if arch in ["amd64", "x86_64", "x64"]:
            return "x86_64"
        if arch in ["arm64", "aarch64"]:
            return "arm64"
        return arch

    def _get_binary_arch(self, path: Path) -> Optional[str]:
        """Uses the 'file' command to determine the architecture of a binary."""
        try:
            result = subprocess.run(["file", str(path)], capture_output=True, text=True, check=True)
            output = result.stdout.lower()
            if "x86-64" in output or "x86_64" in output:
                return "x86_64"
            if "arm64" in output or "aarch64" in output:
                return "arm64"
            return "unknown"
        except subprocess.CalledProcessError:
            return None

    def _get_dependencies_linux(self, path: Path) -> List[str]:
        """Parses ldd output on Linux systems."""
        libs = []
        try:
            # ldd returns non-zero if it's not a dynamic executable, which is fine
            result = subprocess.run(["ldd", str(path)], capture_output=True, text=True)
            for line in result.stdout.splitlines():
                line = line.strip()
                if "=>" in line:
                    parts = line.split("=>")
                    lib_path_raw = parts[1].split("(")[0].strip()
                    if lib_path_raw and lib_path_raw != "not found":
                        libs.append(lib_path_raw)
                    elif "not found" in line:
                        # Extract the name before '=>'
                        missing_name = parts[0].strip()
                        libs.append(f"MISSING:{missing_name}")
        except Exception as e:
            if self.verbose:
                print(f"Error running ldd on {path}: {e}")
        return libs

    def _get_dependencies_macos(self, path: Path) -> List[str]:
        """Parses otool -L output on macOS systems."""
        libs = []
        try:
            result = subprocess.run(["otool", "-L", str(path)], capture_output=True, text=True, check=True)
            lines = result.stdout.splitlines()
            # First line is the path of the binary itself
            for line in lines[1:]:
                match = re.search(r"\t(.*?)\(compatible", line)
                if match:
                    lib_path = match.group(1).strip()
                    if not lib_path.startswith("/usr/lib") and not lib_path.startswith("/System"):
                        libs.append(lib_path)
        except Exception as e:
            if self.verbose:
                print(f"Error running otool on {path}: {e}")
        return libs

    def audit_file(self, path: Path, recursive: bool = False) -> Optional[DependencyReport]:
        """Audits a single binary file for architecture and linkage issues."""
        if str(path) in self.visited:
            return None
        self.visited.add(str(path))

        if not path.is_file() or os.path.islink(path):
            return None

        arch = self._get_binary_arch(path)
        if not arch or arch == "unknown":
            return None

        report = DependencyReport(path=str(path), architecture=arch)
        
        if arch != self.host_arch:
            report.errors.append(f"Architecture mismatch: Binary is {arch}, Host is {self.host_arch}")
            report.is_valid = False

        deps = []
        if self.system == "linux":
            deps = self._get_dependencies_linux(path)
        elif self.system == "darwin":
            deps = self._get_dependencies_macos(path)

        for dep in deps:
            if dep.startswith("MISSING:"):
                report.missing_libs.append(dep.replace("MISSING:", ""))
                report.is_valid = False
            else:
                dep_path = Path(dep)
                if not dep_path.exists():
                    report.missing_libs.append(dep)
                    report.is_valid = False
                else:
                    report.dependencies.append(dep)
                    dep_arch = self._get_binary_arch(dep_path)
                    if dep_arch and dep_arch != arch:
                        report.arch_mismatches.append(f"{dep} ({dep_arch})")
                        report.is_valid = False

                    if recursive:
                        self.audit_file(dep_path, recursive=True)

        return report


def main():
    parser = argparse.ArgumentParser(description="Audit binary architectures and shared library linkage.")
    parser.add_argument("path", help="Path to binary or directory to scan")
    parser.add_argument("--recursive", "-r", action="store_true", help="Recursively audit dependencies")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable verbose logging")
    args = parser.parse_args()

    root_path = Path(args.path)
    if not root_path.exists():
        print(f"Error: Path {args.path} does not exist.")
        sys.exit(1)

    auditor = BinaryLinkageAuditor(verbose=args.verbose)
    
    print(f"--- Starting Linkage Audit ---")
    print(f"Host Arch: {auditor.host_arch}")
    print(f"Scanning:  {root_path.absolute()}\n")

    targets = [root_path] if root_path.is_file() else list(root_path.rglob("*"))
    
    failures = 0
    total_scanned = 0

    for target in targets:
        if target.is_dir():
            continue
            
        report = auditor.audit_file(target, recursive=args.recursive)
        if report:
            total_scanned += 1
            if not report.is_valid:
                failures += 1
                print(f"[!] ISSUE DETECTED: {report.path}")
                print(f"    Arch: {report.architecture}")
                for err in report.errors:
                    print(f"    Error: {err}")
                for lib in report.missing_libs:
                    print(f"    Missing Lib: {lib}")
                for mismatch in report.arch_mismatches:
                    print(f"    Arch Mismatch in Dep: {mismatch}")
                print("")
            elif args.verbose:
                print(f"[✓] OK: {report.path} ({report.architecture})")

    print("--- Audit Summary ---")
    print(f"Total Binaries Audited: {total_scanned}")
    print(f"Total Issues Found:     {failures}")

    if failures > 0:
        sys.exit(1)
    else:
        print("No architecture or linkage issues found.")
        sys.exit(0)


if __name__ == "__main__":
    main()
