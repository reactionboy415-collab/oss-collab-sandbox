"""
API Contract Guardrail & Schema Compatibility Validator.

This utility ensures that running services adhere to their defined JSON Schema/OpenAPI contracts.
It identifies breaking changes (missing fields, type mismatches) versus non-breaking 
changes (additive fields) in live service responses.
"""

import json
import os
import sys
import argparse
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

import requests
from jsonschema import Draft7Validator, validate, ValidationError

# --- Constants ---
DEFAULT_CONTRACTS_DIR = "contracts"
ENV_SERVICE_METADATA = "SERVICE_ENDPOINTS"  # Expected format: '{"service_name": "http://localhost:8080/health"}'

class ContractValidator:
    """Enforces interface integrity by validating live responses against authoritative schemas."""

    def __init__(self, contracts_dir: str, strict: bool = False):
        self.contracts_dir = Path(contracts_dir)
        self.strict = strict
        self.report = {
            "breaking": [],
            "non_breaking": [],
            "errors": []
        }

    def discover_services(self) -> Dict[str, str]:
        """Extracts service mapping from environment metadata."""
        metadata_raw = os.getenv(ENV_SERVICE_METADATA)
        if not metadata_raw:
            print(f"[!] Warning: {ENV_SERVICE_METADATA} environment variable not set.")
            return {}
        try:
            return json.loads(metadata_raw)
        except json.JSONDecodeError as e:
            print(f"[!] Error decoding service metadata: {e}")
            return {}

    def load_schema(self, service_name: str) -> Optional[Dict[str, Any]]:
        """Loads the JSON schema for a specific service from the contracts directory."""
        schema_path = self.contracts_dir / f"{service_name}.schema.json"
        if not schema_path.exists():
            return None
        
        with open(schema_path, "r", encoding="utf-16" if schema_path.suffix == ".utf16" else "utf-8") as f:
            return json.load(f)

    def validate_service(self, service_name: str, endpoint: str) -> None:
        """Performs deep validation of a service's live response against its contract."""
        schema = self.load_schema(service_name)
        if not schema:
            self.report["errors"].append(f"No schema found for service: {service_name}")
            return

        try:
            response = requests.get(endpoint, timeout=5)
            response.raise_for_status()
            payload = response.json()
        except Exception as e:
            self.report["errors"].append(f"Failed to harvest payload from {service_name} at {endpoint}: {str(e)}")
            return

        # Initialize validator
        validator = Draft7Validator(schema)
        errors = list(validator.iter_errors(payload))

        if not errors:
            # Detect shadow changes (additive changes)
            # If validation passes, check if there are keys in payload not defined in schema
            # This assumes the schema doesn't use 'additionalProperties: false'
            self._check_for_additive_changes(service_name, payload, schema)
        else:
            for error in errors:
                path = " -> ".join([str(p) for p in error.path]) or "root"
                self.report["breaking"].append({
                    "service": service_name,
                    "path": path,
                    "message": error.message,
                    "validator": error.validator
                })

    def _check_for_additive_changes(self, service_name: str, payload: Any, schema: Dict[str, Any]) -> None:
        """Identifies fields present in payload but missing from schema (Non-Breaking)."""
        if not isinstance(payload, dict) or "properties" not in schema:
            return

        schema_properties = schema.get("properties", {}).keys()
        payload_keys = payload.keys()
        
        diff = set(payload_keys) - set(schema_properties)
        for extra_key in diff:
            self.report["non_breaking"].append({
                "service": service_name,
                "field": extra_key,
                "status": "Additive (Non-Breaking)"
            })

    def print_report(self) -> bool:
        """Prints the compatibility report. Returns True if breaking changes found."""
        print("\n=== API Contract Compatibility Report ===\n")
        
        if self.report["errors"]:
            print("[!] Connectivity/Configuration Errors:")
            for err in self.report["errors"]:
                print(f"  - {err}")
            print()

        if self.report["breaking"]:
            print("[✖] BREAKING CHANGES DETECTED:")
            for item in self.report["breaking"]:
                print(f"  - [{item['service']}] at '{item['path']}': {item['message']}")
        else:
            print("[✓] No breaking changes detected.")

        if self.report["non_breaking"]:
            print("\n[i] Non-Breaking Changes (Additive):")
            for item in self.report["non_breaking"]:
                print(f"  - [{item['service']}] New field detected: '{item['field']}'")
        
        return len(self.report["breaking"]) > 0


def main():
    parser = argparse.ArgumentParser(description="API Contract Guardrail & Compatibility Validator")
    parser.add_argument("--contracts", default=DEFAULT_CONTRACTS_DIR, help="Path to directory containing .schema.json files")
    parser.add_argument("--strict", action="store_true", help="Treat any deviation as an error")
    parser.add_argument("--exit-code", action="store_true", help="Exit with non-zero code on breaking changes")
    
    args = parser.parse_args()

    validator = ContractValidator(args.contracts, args.strict)
    services = validator.discover_services()

    if not services:
        print("No services discovered. Check your environment configuration.")
        sys.exit(0)

    for name, url in services.items():
        print(f"[*] Validating {name} against contract...")
        validator.validate_service(name, url)

    has_breaking = validator.print_report()

    if args.exit_code and (has_breaking or (args.strict and validator.report["errors"])):
        sys.exit(1)
    sys.exit(0)

if __name__ == "__main__":
    main()
",
  "commit_subject": "feat: add API contract validation and breaking change detection"
}