import os
import sys
import json
import re
import argparse
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, Union
from urllib.request import urlopen
from urllib.error import URLError

class ConfigDriftAnalyzer:
    """
    Utility to identify and synchronize discrepancies between the local environment
    and the project's Golden Configuration manifest.
    """

    def __init__(self,
                 manifest_path: str = "env_manifest.json",
                 env_file: str = ".env",
                 remote_url: Optional[str] = None):
        self.manifest_path = Path(manifest_path)
        self.env_file = Path(env_file)
        self.remote_url = remote_url
        self.manifest: Dict[str, Any] = {}
        self.current_env: Dict[str, str] = {}
        self.report: List[Dict[str, Any]] = []

    def load_manifest(self) -> None:
        """Loads the local configuration manifest and merges with remote if available."""
        if not self.manifest_path.exists():
            raise FileNotFoundError(f"Manifest not found at {self.manifest_path}")

        with open(self.manifest_path, "r", encoding="utf-8") as f:
            self.manifest = json.load(f)

        if self.remote_url:
            try:
                with urlopen(self.remote_url, timeout=5) as response:
                    remote_manifest = json.loads(response.read().decode("utf-8"))
                    # Deep merge logic for manifest vars
                    self.manifest["vars"].update(remote_manifest.get("vars", {}))
            except (URLError, json.JSONDecodeError) as e:
                print(f"[WARNING] Could not fetch remote manifest: {e}")

    def load_active_config(self) -> None:
        """Aggregates environment variables from os.environ and local .env file."""
        # Start with system env
        self.current_env = dict(os.environ)

        # Override/augment with .env if it exists
        if self.env_file.exists():
            with open(self.env_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "=" in line:
                        key, val = line.split("=", 1)
                        self.current_env[key.strip()] = val.strip().strip('"').strip("'")

    def validate_type(self, value: str, expected_type: str) -> bool:
        """Checks if a string value can be cast to the expected type."""
        try:
            if expected_type == "int":
                int(value)
            elif expected_type == "float":
                float(value)
            elif expected_type == "bool":
                if value.lower() not in ["true", "false", "1", "0"]:
                    return False
            return True
        except ValueError:
            return False

    def analyze(self) -> List[Dict[str, Any]]:
        """Performs 3-way diff between manifest, local .env, and os.environ."""
        self.report = []
        vars_spec = self.manifest.get("vars", {})

        for var_name, spec in vars_spec.items():
            current_val = self.current_env.get(var_name)
            required = spec.get("required", False)
            expected_type = spec.get("type", "str")
            regex_pattern = spec.get("regex")

            # 1. Check Existence
            if current_val is None:
                if required:
                    self.report.append({
                        "var": var_name,
                        "issue": "MISSING",
                        "severity": "HIGH",
                        "message": "Required variable is not set."
                    })
                continue

            # 2. Check Type
            if not self.validate_type(current_val, expected_type):
                self.report.append({
                    "var": var_name,
                    "issue": "TYPE_MISMATCH",
                    "severity": "MEDIUM",
                    "message": f"Expected type {expected_type}, got value '{current_val}'."
                })

            # 3. Check Regex Constraints
            if regex_pattern and not re.match(regex_pattern, current_val):
                self.report.append({
                    "var": var_name,
                    "issue": "CONSTRAINT_VIOLATION",
                    "severity": "MEDIUM",
                    "message": f"Value '{current_val}' does not match pattern {regex_pattern}."
                })

        return self.report

    def run_remediation(self, dry_run: bool = True) -> None:
        """Generates remediation commands or updates .env file."""
        if not self.report:
            print("Environment is in sync with Golden Configuration.")
            return

        updates = []
        for entry in self.report:
            if entry["issue"] == "MISSING":
                var_name = entry["var"]
                default = self.manifest["vars"][var_name].get("default", "PLACEHOLDER")
                updates.append(f"{var_name}={default}")

        if not updates:
            print("No automatic remediation available for existing malformed values. Please fix manually.")
            return

        if dry_run:
            print("\n--- Remediation Script (Dry Run) ---")
            print("# Run the following commands to fix missing variables:")
            for upd in updates:
                print(f"export {upd}")
            print("------------------------------------\n")
        else:
            # Append missing vars to .env
            with open(self.env_file, "a", encoding="utf-8") as f:
                f.write("\n# Added by Config Drift Analyzer\n")
                for upd in updates:
                    f.write(f"{upd}\n")
            print(f"Successfully updated {self.env_file} with {len(updates)} missing variables.")

    def print_report(self) -> None:
        """Displays the drift report in a readable format."""
        if not self.report:
            print("✅ No configuration drift detected.")
            return

        print(f"\n{'VARIABLE':<25} | {'ISSUE':<20} | {'SEVERITY':<10} | {'MESSAGE'}")
        print("-" * 100)
        for entry in self.report:
            print(f"{entry['var']:<25} | {entry['issue']:<20} | {entry['severity']:<10} | {entry['message']}")
        print("-" * 100)

def main():
    parser = argparse.ArgumentParser(description="Environment Configuration Drift & Sync Utility")
    parser.add_argument("--manifest", default="env_manifest.json", help="Path to the configuration manifest JSON")
    parser.add_argument("--env", default=".env", help="Path to the local .env file")
    parser.add_argument("--remote", help="Optional URL to a remote manifest for 3-way sync")
    parser.add_argument("--remediate", action="store_true", help="Apply fixes to local .env or output shell commands")
    parser.add_argument("--apply", action="store_true", help="Actually write to .env instead of printing shell commands")

    args = parser.parse_args()

    analyzer = ConfigDriftAnalyzer(manifest_path=args.manifest, env_file=args.env, remote_url=args.remote)

    try:
        analyzer.load_manifest()
        analyzer.load_active_config()
        drift = analyzer.analyze()
        analyzer.print_report()

        if args.remediate:
            analyzer.run_remediation(dry_run=not args.apply)

        if drift:
            sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()