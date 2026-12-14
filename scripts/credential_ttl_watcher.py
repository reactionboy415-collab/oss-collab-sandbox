"""
Credential TTL Watcher

Diagnostic utility to monitor the Time-To-Live (TTL) of ephemeral credentials
(JWTs, Cloud provider tokens, and Vault leases) to prevent mid-flight session failures.
"""

import os
import sys
import json
import base64
import time
import re
import threading
import logging
from datetime import datetime, timezone
from urllib import request, error
from typing import Dict, List, Optional, Any

# Configuration
DEFAULT_THRESHOLD_MINUTES = 15
IMDS_TIMEOUT_SECONDS = 2
JWT_PATTERN = re.compile(r"^[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*$")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("ttl_watcher")

class CredentialInfo:
    def __init__(self, name: str, source: str, expiry: Optional[float], type_info: str):
        self.name = name
        self.source = source
        self.expiry = expiry  # Unix timestamp
        self.type_info = type_info

    def time_remaining(self) -> Optional[float]:
        if self.expiry is None:
            return None
        return self.expiry - time.time()

    def is_expired(self) -> bool:
        rem = self.time_remaining()
        return rem is not None and rem <= 0

class TTLWatcher:
    def __init__(self, threshold_minutes: int = DEFAULT_THRESHOLD_MINUTES):
        self.threshold_seconds = threshold_minutes * 60
        self.findings: List[CredentialInfo] = []
        self._lock = threading.Lock()

    def _safe_base64_decode(self, data: str) -> str:
        """Decodes base64 string, adding padding if necessary."""
        missing_padding = len(data) % 4
        if missing_padding:
            data += '=' * (4 - missing_padding)
        try:
            return base64.urlsafe_b64decode(data).decode('utf-8')
        except Exception:
            return ""

    def extract_jwt_expiry(self, token: str) -> Optional[float]:
        """Decodes JWT 'exp' claim without external libraries."""
        parts = token.split('.')
        if len(parts) < 2:
            return None
        try:
            payload_json = self._safe_base64_decode(parts[1])
            payload = json.loads(payload_json)
            return payload.get('exp')
        except Exception:
            return None

    def query_aws_imds(self):
        """Queries AWS IMDS for IAM role session expiry."""
        try:
            # Get Role Name
            role_url = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
            with request.urlopen(role_url, timeout=IMDS_TIMEOUT_SECONDS) as response:
                role_name = response.read().decode('utf-8').strip()
            
            # Get Credentials
            cred_url = f"{role_url}{role_name}"
            with request.urlopen(cred_url, timeout=IMDS_TIMEOUT_SECONDS) as response:
                data = json.loads(response.read().decode('utf-8'))
                expiry_str = data.get('Expiration')
                if expiry_str:
                    # Format: 2023-10-27T18:30:00Z
                    dt = datetime.strptime(expiry_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                    with self._lock:
                        self.findings.append(CredentialInfo("AWS_IMDS_ROLE", "IMDS", dt.timestamp(), "AWS IAM Session"))
        except Exception:
            pass

    def query_gcp_imds(self):
        """Queries GCP IMDS for service account token expiry."""
        try:
            url = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
            req = request.Request(url, headers={"Metadata-Flavor": "Google"})
            with request.urlopen(req, timeout=IMDS_TIMEOUT_SECONDS) as response:
                data = json.loads(response.read().decode('utf-8'))
                # GCP provides 'expires_in' (seconds relative to now)
                expires_in = data.get('expires_in')
                if expires_in:
                    with self._lock:
                        self.findings.append(CredentialInfo("GCP_IMDS_TOKEN", "IMDS", time.time() + expires_in, "GCP OAuth2"))
        except Exception:
            pass

    def scan_env_vars(self):
        """Scans environment variables for JWTs or keys."""
        for key, value in os.environ.items():
            if JWT_PATTERN.match(value):
                exp = self.extract_jwt_expiry(value)
                if exp:
                    with self._lock:
                        self.findings.append(CredentialInfo(key, "ENV", float(exp), "JWT"))
            elif "VAULT_TOKEN" in key and len(value) > 10:
                # Vault tokens are often not JWTs. Without a look-up, we check common env TTL if provided
                # but primarily we look for JWT-style tokens
                pass

    def scan_common_files(self):
        """Checks common paths like K8s secrets or Vault tokens."""
        paths = [
            ("/var/run/secrets/kubernetes.io/serviceaccount/token", "K8s ServiceAccount"),
            (os.path.expanduser("~/.vault-token"), "Vault Token File")
        ]
        for path, label in paths:
            if os.path.exists(path):
                try:
                    with open(path, 'r') as f:
                        content = f.read().strip()
                        exp = self.extract_jwt_expiry(content)
                        if exp:
                            with self._lock:
                                self.findings.append(CredentialInfo(path, "FILE", float(exp), f"{label} (JWT)"))
                except Exception:
                    continue

    def run(self) -> int:
        """Executes multi-threaded scan and returns exit code."""
        threads = [
            threading.Thread(target=self.query_aws_imds),
            threading.Thread(target=self.query_gcp_imds),
            threading.Thread(target=self.scan_env_vars),
            threading.Thread(target=self.scan_common_files)
        ]
        
        for t in threads: t.start()
        for t in threads: t.join()

        self.report()
        
        critical_count = 0
        for item in self.findings:
            rem = item.time_remaining()
            if rem is not None and rem < self.threshold_seconds:
                critical_count += 1
        
        return 1 if critical_count > 0 else 0

    def report(self):
        """Prints unified Expiry Timeline and Renewal Readiness report."""
        print("\n" + "="*80)
        print(f"CREDENTIAL TTL EXPIRY TIMELINE (Threshold: {self.threshold_seconds/60:.1f}m)")
        print("="*80)
        print(f"{'Source':<10} {'Name/Path':<40} {'Type':<15} {'TTL Remaining':<15}")
        print("-"*80)

        # Sort by expiry
        sorted_findings = sorted(self.findings, key=lambda x: x.expiry if x.expiry else 0)

        for item in sorted_findings:
            rem = item.time_remaining()
            if rem is None:
                ttl_str = "Unknown"
            elif rem <= 0:
                ttl_str = "EXPIRED"
            else:
                mins = int(rem // 60)
                secs = int(rem % 60)
                ttl_str = f"{mins}m {secs}s"

            # Highlight critical
            indicator = " [!]" if rem is not None and rem < self.threshold_seconds else ""
            print(f"{item.source:<10} {item.name[:38]:<40} {item.type_info:<15} {ttl_str}{indicator}")

        print("="*80)
        print("RENEWAL READINESS REPORT")
        print("-"*80)
        for item in sorted_findings:
            if "IMDS" in item.source:
                action = "Auto-refresh managed by provider agent."
            elif "FILE" in item.source:
                action = "Requires volume re-mount or process restart."
            else:
                action = "Manual re-auth or export required."
            print(f"- {item.name}: {action}")
        print("="*80 + "\n")

if __name__ == "__main__":
    # Allow threshold override via env or arg
    threshold = DEFAULT_THRESHOLD_MINUTES
    if len(sys.argv) > 1:
        try:
            threshold = int(sys.argv[1])
        except ValueError:
            pass

    watcher = TTLWatcher(threshold_minutes=threshold)
    exit_code = watcher.run()
    sys.exit(exit_code)
",
  "commit_subject": "feat: Implement Credential TTL Watcher for proactive session expiry management"
}