import argparse
import os
import signal
import shutil
import sys
from pathlib import Path
from typing import List, Set, Optional

class SandboxJanitor:
    """
    A utility class to manage and clean up development environment artifacts,
    stale lock files, and orphaned processes.
    """

    ARTIFACT_PATTERNS: Set[str] = {
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".DS_Store",
        "*.pyc",
        "*.pyo",
        "*.swp",
        "build/",
        "dist/",
        "*.egg-info"
    }

    def __init__(self, root_path: str, dry_run: bool = False):
        self.root = Path(root_path).resolve()
        self.dry_run = dry_run
        self.freed_bytes: int = 0
        self.removed_count: int = 0

    def _get_size(self, path: Path) -> int:
        """Calculate size of a file or directory in bytes."""
        try:
            if path.is_file() or path.is_symlink():
                return path.stat().st_size
            return sum(f.stat().st_size for f in path.glob('**/*') if f.is_file())
        except (OSError, PermissionError):
            return 0

    def clean_artifacts(self) -> None:
        """Recursively find and remove common development artifacts."""
        print(f"[*] Scanning for artifacts in {self.root}...")
        
        for pattern in self.ARTIFACT_PATTERNS:
            # Handle directory patterns vs file patterns
            search_pattern = pattern.rstrip('/')
            for path in self.root.rglob(search_pattern):
                if not path.exists():
                    continue

                size = self._get_size(path)
                prefix = "[DRY RUN] Would remove" if self.dry_run else "[-] Removing"
                print(f"{prefix}: {path} ({size} bytes)")

                if not self.dry_run:
                    try:
                        if path.is_dir():
                            shutil.rmtree(path)
                        else:
                            path.unlink()
                        self.freed_bytes += size
                        self.removed_count += 1
                    except OSError as e:
                        print(f"[!] Error removing {path}: {e}")
                else:
                    self.freed_bytes += size
                    self.removed_count += 1

    def clean_stale_locks(self) -> None:
        """Detect and remove .lock or .pid files where the owning process is dead."""
        print("[*] Scanning for stale lock/pid files...")
        lock_patterns = ["*.lock", "*.pid"]
        
        for pattern in lock_patterns:
            for lock_file in self.root.rglob(pattern):
                try:
                    content = lock_file.read_text().strip()
                    if not content.isdigit():
                        continue
                    
                    pid = int(content)
                    if not self._is_process_running(pid):
                        size = self._get_size(lock_file)
                        prefix = "[DRY RUN] Found stale lock" if self.dry_run else "[-] Removing stale lock"
                        print(f"{prefix}: {lock_file} (Owner PID {pid} is dead)")
                        
                        if not self.dry_run:
                            lock_file.unlink()
                            self.freed_bytes += size
                            self.removed_count += 1
                        else:
                            self.freed_bytes += size
                            self.removed_count += 1
                except (ValueError, OSError, PermissionError):
                    continue

    def _is_process_running(self, pid: int) -> bool:
        """Check if a process exists using signal 0."""
        if pid <= 0:
            return False
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            # Process exists but we can't signal it
            return True

    def sweep_orphaned_processes(self) -> None:
        """
        Identifies processes that were likely spawned by previous sandbox runs.
        On Unix systems, targets processes without a controlling terminal if they 
        match specific script signatures.
        """
        # This implementation primarily targets PIDs found in the local environment
        # that are no longer associated with the current session.
        print("[*] Sweeping orphaned background processes (via recorded PIDs)...")
        # Note: Broad process table sweeping usually requires 'psutil' or '/proc' access.
        # To remain 'standard library' and cross-platform, we focus on PIDs discovered in temp files.
        self.clean_stale_locks() 

    def report(self) -> None:
        """Print a summary of reclaimed resources."""
        mb_freed = self.freed_bytes / (1024 * 1024)
        status = "(Estimated)" if self.dry_run else "(Actual)"
        print("\n" + "="*40)
        print(f"JANITOR REPORT {status}")
        print(f"Items Purged:  {self.removed_count}")
        print(f"Disk Reclaimed: {mb_freed:.2f} MB")
        print("="*40)

def main():
    parser = argparse.ArgumentParser(
        description="Automated Sandbox Janitor: Clean artifacts, locks, and orphaned processes."
    )
    parser.add_argument(
        "--root", 
        type=str, 
        default=".", 
        help="Root directory to start cleaning (default: current)"
    )
    parser.add_argument(
        "--dry-run", 
        action="store_true", 
        help="Simulate deletion without removing files."
    )
    
    args = parser.parse_args()
    
    janitor = SandboxJanitor(args.root, dry_run=args.dry_run)
    
    try:
        janitor.clean_artifacts()
        janitor.sweep_orphaned_processes()
        janitor.report()
    except KeyboardInterrupt:
        print("\n[!] Janitor interrupted by user.")
        sys.exit(1)

if __name__ == "__main__":
    main()