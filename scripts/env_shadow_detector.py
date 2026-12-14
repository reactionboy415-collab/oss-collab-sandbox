"""
Environment Variable Shadowing & Conflict Resolver.

This utility performs a three-tier audit of the environment to ensure consistency
across the sandbox, detecting 'split-brain' configurations and hidden shadowing.
"""

import os
import sys
import re
import glob
from pathlib import Path
from typing import Dict, List, Set, Tuple, Optional, NamedTuple
from collections import defaultdict

# Critical keys that must remain consistent across all processes and configs
CRITICAL_KEYS = {
    "DATABASE_URL",
    "REDIS_URL",
    "API_BASE_URL",
    "ENVIRONMENT",
    "NODE_ENV",
    "PYTHONPATH",
}

# Order of precedence (lowest to highest)
ENV_FILE_PRECEDENCE = [".env", ".env.shared", ".env.local"]

class EnvSource(NamedTuple):
    source_type: str  # 'process' or 'file'
    source_id: str    # PID or filename
    value: str

class EnvShadowDetector:
    def __init__(self, root_dir: str = "."):
        self.root_dir = Path(root_dir).resolve()
        self.env_map: Dict[str, List[EnvSource]] = defaultdict(list)
        self.process_info: Dict[str, str] = {}  # PID -> Command line

    def _parse_env_content(self, content: str) -> Dict[str, str]:
        """Parses the content of an env file or environment block."""
        results = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, val = line.split("=", 1)
                results[key.strip()] = val.strip().strip('"').strip("'")
        return results

    def audit_active_processes(self) -> None:
        """Tier 1: Active Process Inspection via /proc filesystem."""
        if sys.platform != "linux":
            # Fallback/stub for non-linux environments
            return

        for pid_dir in glob.glob("/proc/[0-9]*"):
            pid = pid_dir.split("/")[-1]
            try:
                with open(os.path.join(pid_dir, "environ"), "rb") as f:
                    # /proc/pid/environ is null-byte separated
                    data = f.read().decode("utf-8", errors="ignore")
                    env_vars = {kv[0]: kv[1] for pair in data.split("\0") if (kv := pair.split("=", 1)) and len(kv) == 2}
                
                with open(os.path.join(pid_dir, "cmdline"), "rb") as f:
                    cmd = f.read().decode("utf-8", errors="ignore").replace("\0", " ")
                
                if cmd.strip():
                    self.process_info[pid] = cmd[:50] + "..." if len(cmd) > 50 else cmd
                    for key, val in env_vars.items():
                        self.env_map[key].append(EnvSource("process", pid, val))
            except (PermissionError, FileNotFoundError):
                continue

    def audit_config_files(self) -> None:
        """Tier 2: Layered Configuration Analysis."""
        for filename in ENV_FILE_PRECEDENCE:
            path = self.root_dir / filename
            if path.exists():
                content = path.read_text(errors="ignore")
                vars_found = self._parse_env_content(content)
                for key, val in vars_found.items():
                    self.env_map[key].append(EnvSource("file", filename, val))

    def detect_conflicts(self) -> Dict[str, List[EnvSource]]:
        """Tier 3: Semantic Validation and Conflict Detection."""
        conflicts = {}
        for key, sources in self.env_map.items():
            unique_values = {s.value for s in sources}
            if len(unique_values) > 1:
                conflicts[key] = sources
            elif key in CRITICAL_KEYS and len(sources) > 0:
                # Also check if critical keys differ from the current script's environment
                current_val = os.getenv(key)
                if current_val and any(s.value != current_val for s in sources):
                    conflicts[key] = sources + [EnvSource("current_shell", "shell", current_val)]
        return conflicts

    def generate_report(self) -> None:
        """Prints a Unified Env Report and synchronization suggestions."""
        conflicts = self.detect_conflicts()
        
        print("=" * 60)
        print("UNIFIED ENVIRONMENT SHADOW REPORT")
        print("=" * 60)

        if not conflicts:
            print("No environment conflicts or shadowing detected.")
            return

        suggestions: List[str] = []

        for key, sources in conflicts.items():
            print(f"\n[!] Conflict detected for: {key}")
            
            # Sort sources by type for readability
            for src in sources:
                desc = f" (Process: {self.process_info.get(src.source_id, 'unknown')})" if src.source_type == "process" else ""
                print(f"  - {src.source_type:<10} [{src.source_id:>10}] -> {src.value}{desc}")

            # Generate suggestions based on .env.local being the preferred local source
            local_override = next((s for s in sources if s.source_id == ".env.local"), None)
            if local_override:
                suggestions.append(f"export {key}='{local_override.value}'")
            else:
                # If no local override, suggest unsetting to fallback to defaults
                suggestions.append(f"unset {key}")

        print("\n" + "=" * 60)
        print("REMEDIATION STEPS")
        print("=" * 60)
        print("To synchronize your current shell with the detected baseline, run:")
        print("\n" + " && ".join(suggestions) if suggestions else "# No immediate shell actions required.")
        print("\nNote: Restart processes identified by PIDs above to pick up new configurations.")

def main():
    detector = EnvShadowDetector()
    print("Scanning active processes...")
    detector.audit_active_processes()
    print("Parsing configuration files...")
    detector.audit_config_files()
    detector.generate_report()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScan aborted by user.")
        sys.exit(1)
",
  "commit_subject": "feat: Implement Environment Variable Shadowing & Conflict Resolver"
}