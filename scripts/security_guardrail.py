import math
import os
import re
import stat
import sys
from pathlib import Path
from typing import List, Dict, Set, Tuple

# Configuration for sensitivity levels
ENTROPY_THRESHOLD = 4.0
CRITICAL_SEVERITY = "CRITICAL"
WARNING_SEVERITY = "WARNING"

# Regex Patterns
PATTERNS = {
    "AWS_KEY": re.compile(r"(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"),
    "JWT_TOKEN": re.compile(r"eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*"),
    "DB_URI": re.compile(r"[a-z]+://[^:]+:[^@]+@[^/]+/.+"),
    "EMAIL": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    "IPV4": re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"),
}

class SecurityAuditResult:
    def __init__(self):
        self.findings: List[Dict[str, str]] = []

    def add(self, severity: str, category: str, message: str, location: str):
        self.findings.append({
            "severity": severity,
            "category": category,
            "message": message,
            "location": location
        })

    def has_critical(self) -> bool:
        return any(f["severity"] == CRITICAL_SEVERITY for f in self.findings)

class EnvScanner:
    """Audits environment variables for known secret patterns."""
    @staticmethod
    def scan(result: SecurityAuditResult):
        for key, value in os.environ.items():
            for name, pattern in PATTERNS.items():
                if name in ["EMAIL", "IPV4"]: continue  # Skip PII in env vars for this stage
                if pattern.search(value):
                    result.add(CRITICAL_SEVERITY, "EnvScanner", f"Potential {name} detected in env var", key)

class EntropyAnalyzer:
    """Scans files for high-entropy strings indicating tokens or private keys."""
    @staticmethod
    def calculate_entropy(data: str) -> float:
        if not data:
            return 0.0
        entropy = 0.0
        for x in range(256):
            p_x = float(data.count(chr(x))) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log(p_x, 2)
        return entropy

    @classmethod
    def scan_path(cls, path: Path, result: SecurityAuditResult):
        if not path.exists():
            return
        
        # Scan files in logs/ and temp/
        targets = list(path.rglob("logs/**/*")) + list(path.rglob("temp/**/*"))
        for target in targets:
            if target.is_file():
                try:
                    content = target.read_text(errors="ignore")
                    for word in content.split():
                        if len(word) > 16 and cls.calculate_entropy(word) > ENTROPY_THRESHOLD:
                            result.add(WARNING_SEVERITY, "EntropyAnalyzer", "High entropy string detected", str(target))
                            break
                except Exception:
                    continue

class PermissionAuditor:
    """Validates POSIX permissions for sensitive files."""
    SENSITIVE_FILES = {".env", ".ssh", ".pem", ".key"}
    
    @classmethod
    def scan(cls, result: SecurityAuditResult):
        for root, _, files in os.walk("."):
            for file in files:
                if any(file.endswith(ext) for ext in cls.SENSITIVE_FILES) or file in cls.SENSITIVE_FILES:
                    path = Path(root) / file
                    try:
                        mode = stat.S_IMODE(os.stat(path).st_mode)
                        # Check if group or others have any permissions (0o600 or 0o400 are safe)
                        if mode & (stat.S_IRWXG | stat.S_IRWXO):
                            result.add(CRITICAL_SEVERITY, "PermissionAuditor", f"Insecure permissions: {oct(mode)}", str(path))
                    except OSError:
                        continue

class PIIDetector:
    """Heuristic scanning for PII in log files."""
    @staticmethod
    def scan(result: SecurityAuditResult):
        log_dir = Path("logs")
        if not log_dir.exists():
            return

        for log_file in log_dir.rglob("*.log"):
            try:
                content = log_file.read_text(errors="ignore")
                if PATTERNS["EMAIL"].search(content):
                    result.add(WARNING_SEVERITY, "PIIDetector", "Potential email address found in logs", str(log_file))
                if PATTERNS["IPV4"].search(content):
                    result.add(WARNING_SEVERITY, "PIIDetector", "Potential IP address found in logs", str(log_file))
            except Exception:
                continue

def main():
    print("[*] Starting Security Guardrail Audit...")
    audit_result = SecurityAuditResult()

    # Run probes
    EnvScanner.scan(audit_result)
    EntropyAnalyzer.scan_path(Path("."), audit_result)
    PermissionAuditor.scan(audit_result)
    PIIDetector.scan(audit_result)

    # Report Findings
    if not audit_result.findings:
        print("[+] No security issues detected.")
        sys.exit(0)

    for finding in audit_result.findings:
        sev = finding["severity"]
        cat = finding["category"]
        msg = finding["message"]
        loc = finding["location"]
        print(f"[{sev}] [{cat}] {msg} at {loc}")

    if audit_result.has_critical():
        print("\n[!] Critical security leaks found. Blocking execution.")
        sys.exit(1)
    else:
        print("\n[!] Warnings found, but no critical leaks detected.")
        sys.exit(0)

if __name__ == "__main__":
    main()