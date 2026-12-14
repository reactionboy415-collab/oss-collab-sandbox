"""
Kernel Parameter & Sysctl Baseline Auditor.

This utility monitors and enforces kernel-level configurations (sysctl) to prevent
environment pollution in shared sandboxes. It detects drifts from a baseline and
generates remediation scripts to restore system state.
"""

import argparse
import json
import os
import subprocess
import sys
from typing import Dict, List, Any, Optional, Tuple

# Critical namespaces and high-impact parameters to monitor
CRITICAL_NAMESPACES = [
    "net.core.",
    "kernel.sched_",
    "vm.dirty_",
]

HIGH_IMPACT_PARAMS = [
    "fs.file-max",
    "kernel.shmmax",
    "kernel.shmall",
    "kernel.msgmax",
    "kernel.threads-max",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.tcp_max_syn_backlog",
]

class KernelAuditor:
    def __init__(self, baseline_path: str = "sysctl_baseline.json"):
        self.baseline_path = baseline_path

    def check_capabilities(self) -> bool:
        """
        Validates if the current process has administrative privileges.
        Typically requires CAP_SYS_ADMIN or root UID.
        """
        is_root = os.getuid() == 0
        if not is_root:
            print("[!] Warning: Script not running as root. Capabilities may be restricted.")
        return is_root

    def _get_sysctl_value(self, key: str) -> str:
        """Fetch a single sysctl value using the command line utility."""
        try:
            result = subprocess.run(
                ["sysctl", "-n", key],
                capture_output=True,
                text=True,
                check=True
            )
            return result.stdout.strip()
        except subprocess.CalledProcessError:
            return "UNKNOWN"

    def _get_all_relevant_params(self) -> Dict[str, str]:
        """Scans the system for all parameters in the critical namespaces and high-impact list."""
        params = {}
        try:
            # Get all sysctl params
            result = subprocess.run(["sysctl", "-a"], capture_output=True, text=True, check=True)
            for line in result.stdout.splitlines():
                if " = " not in line:
                    continue
                key, value = line.split(" = ", 1)
                key = key.strip()
                
                # Filter by critical namespaces or high-impact list
                is_critical = any(key.startswith(ns) for ns in CRITICAL_NAMESPACES)
                is_high_impact = key in HIGH_IMPACT_PARAMS
                
                if is_critical or is_high_impact:
                    params[key] = value.strip()
        except subprocess.CalledProcessError as e:
            print(f"[-] Error reading sysctl: {e}")
        return params

    def create_baseline(self) -> None:
        """Captures the current kernel state and saves it as a known-good baseline."""
        print(f"[*] Capturing kernel baseline to {self.baseline_path}...")
        current_state = self._get_all_relevant_params()
        with open(self.baseline_path, "w") as f:
            json.dump(current_state, f, indent=4)
        print(f"[+] Baseline captured with {len(current_state)} parameters.")

    def audit(self) -> Tuple[Dict[str, Dict[str, str]], List[str]]:
        """
        Compares current system state against the baseline.
        Returns a dictionary of deviations and a list of high-impact flags.
        """
        if not os.path.exists(self.baseline_path):
            print(f"[-] Baseline file {self.baseline_path} not found. Run --baseline first.")
            sys.exit(1)

        with open(self.baseline_path, "r") as f:
            baseline = json.load(f)

        current = self._get_all_relevant_params()
        deviations = {}
        impact_flags = []

        for key, expected_value in baseline.items():
            actual_value = current.get(key)
            if actual_value != expected_value:
                deviations[key] = {
                    "expected": expected_value,
                    "actual": actual_value
                }
                if key in HIGH_IMPACT_PARAMS:
                    impact_flags.append(key)

        return deviations, impact_flags

    def generate_remediation_script(self, deviations: Dict[str, Dict[str, str]], output_path: str = "remediate_sysctl.sh") -> None:
        """Generates a shell script to revert drifted parameters to baseline values."""
        if not deviations:
            print("[*] No deviations detected. No remediation script needed.")
            return

        with open(output_path, "w") as f:
            f.write("#!/bin/bash\n")
            f.write("# Auto-generated remediation script to restore sysctl baseline\n")
            f.write("# Requires sudo/root privileges\n\n")
            for key, values in deviations.items():
                f.write(f"sysctl -w {key}='{values['expected']}'\n")
        
        os.chmod(output_path, 0o755)
        print(f"[+] Remediation script generated: {output_path}")

def main():
    parser = argparse.ArgumentParser(description="Kernel Parameter & Sysctl Baseline Auditor")
    parser.add_argument("--baseline", action="store_true", help="Capture current state as baseline")
    parser.add_argument("--audit", action="store_true", help="Audit current state against baseline")
    parser.add_argument("--path", type=str, default="sysctl_baseline.json", help="Path to baseline JSON file")
    parser.add_argument("--remediate", type=str, help="Path to generate remediation shell script")

    args = parser.parse_args()
    auditor = KernelAuditor(args.path)

    auditor.check_capabilities()

    if args.baseline:
        auditor.create_baseline()
    
    if args.audit:
        deviations, impact_flags = auditor.audit()
        if not deviations:
            print("[+] Environment Integrity Verified: No drift detected.")
        else:
            print(f"[!] Found {len(deviations)} deviations from baseline!")
            for key, vals in deviations.items():
                impact_marker = " [HIGH-IMPACT]" if key in impact_flags else ""
                print(f"  - {key}: expected '{vals['expected']}', found '{vals['actual']}'{impact_marker}")
            
            if args.remediate:
                auditor.generate_remediation_script(deviations, args.remediate)
            else:
                print("[*] Run with --remediate <path.sh> to generate a fix script.")

if __name__ == "__main__":
    main()