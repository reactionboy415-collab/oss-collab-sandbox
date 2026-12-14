"""
Filesystem Atomicity and Shared Locking Auditor.

This utility performs a battery of low-level I/O tests to validate the reliability
and POSIX-compliance of the underlying storage layer, specifically targeting
behavioral inconsistencies found in network filesystems (NFS), OverlayFS, and
containerized bind mounts.
"""

import os
import sys
import fcntl
import mmap
import time
import errno
import logging
import tempfile
import multiprocessing
from pathlib import Path
from typing import Callable, List, Tuple

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("fs_auditor")


class FSValidator:
    def __init__(self, base_dir: str):
        self.base_path = Path(base_dir).resolve()
        self.results: List[Tuple[str, bool, str]] = []

    def run_all(self) -> bool:
        """Runs the full suite of filesystem integrity tests."""
        logger.info(f"Starting filesystem audit on: {self.base_path}")

        tests: List[Tuple[str, Callable[[], Tuple[bool, str]]]] = [
            ("Atomic Rename", self.test_atomic_rename),
            ("POSIX Advisory Locking (flock)", self.test_posix_locking),
            ("WAL Compatibility (O_DSYNC)", self.test_wal_compatibility),
            ("Case Sensitivity Probe", self.test_case_sensitivity),
            ("Mmap Coherency", self.test_mmap_coherency),
        ]

        all_passed = True
        for name, test_func in tests:
            success, message = test_func()
            self.results.append((name, success, message))
            status = "PASS" if success else "FAIL"
            logger.info(f"[{status}] {name}: {message}")
            if not success:
                all_passed = False

        self._print_summary()
        return all_passed

    def test_atomic_rename(self) -> Tuple[bool, str]:
        """Verifies that os.rename provides atomic-replace guarantees."""
        src = self.base_path / ".rename_src"
        dst = self.base_path / ".rename_dst"
        try:
            src.write_text("source_content")
            dst.write_text("destination_content")
            
            # Atomic swap simulation
            os.rename(src, dst)
            
            if src.exists():
                return False, "Source file still exists after rename."
            if dst.read_text() != "source_content":
                return False, "Destination content mismatch after rename."
            return True, "Atomic rename behaves as expected."
        except Exception as e:
            return False, f"Rename failed: {e}"
        finally:
            src.unlink(missing_ok=True)
            dst.unlink(missing_ok=True)

    def test_posix_locking(self) -> Tuple[bool, str]:
        """Detects silent ignore or failures in fcntl/flock mechanisms."""
        lock_file = self.base_path / ".lock_test"
        lock_file.touch()

        def _worker(path: Path, result_queue: multiprocessing.Queue):
            try:
                with open(path, "w") as f:
                    # Attempt non-blocking exclusive lock
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    result_queue.put(True)
                    time.sleep(0.5)  # Hold lock briefly
            except BlockingIOError:
                result_queue.put(False)
            except Exception as e:
                result_queue.put(e)

        q = multiprocessing.Queue()
        p1 = multiprocessing.Process(target=_worker, args=(lock_file, q))
        p1.start()
        
        # Wait for first process to acquire lock
        first_acquired = q.get(timeout=2)
        if not isinstance(first_acquired, bool) or not first_acquired:
            p1.join()
            return False, f"Failed to acquire initial lock: {first_acquired}"

        # Try to acquire from main process - should fail
        try:
            with open(lock_file, "w") as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                p1.join()
                return False, "Locking collision: Second process acquired exclusive lock concurrently."
        except BlockingIOError:
            pass # Correct behavior

        p1.join()
        lock_file.unlink(missing_ok=True)
        return True, "POSIX advisory locking enforced correctly."

    def test_wal_compatibility(self) -> Tuple[bool, str]:
        """Tests O_DSYNC support, critical for WAL-based databases."""
        path = self.base_path / ".wal_test"
        try:
            # O_DSYNC ensures write operations are physically written to the underlying hardware
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_DSYNC)
            try:
                os.write(fd, b"integrity_test_data")
                os.fsync(fd)
            finally:
                os.close(fd)
            return True, "Filesystem supports synchronous I/O (O_DSYNC)."
        except OSError as e:
            if e.errno == errno.EINVAL:
                return False, "O_DSYNC flag not supported on this mount."
            return False, f"WAL test failed: {e}"
        finally:
            path.unlink(missing_ok=True)

    def test_case_sensitivity(self) -> Tuple[bool, str]:
        """Checks if the mount is case-sensitive (standard for Linux)."""
        upper = self.base_path / "CASE_TEST_FILE"
        lower = self.base_path / "case_test_file"
        try:
            upper.write_text("UPPER")
            if lower.exists():
                return True, "Mount is Case-Insensitive (Windows/macOS style)."
            return True, "Mount is Case-Sensitive (Standard POSIX)."
        finally:
            upper.unlink(missing_ok=True)
            lower.unlink(missing_ok=True)

    def test_mmap_coherency(self) -> Tuple[bool, str]:
        """Validates if mmap changes are visible across processes."""
        path = self.base_path / ".mmap_test"
        path.write_bytes(b"\x00" * 1024)

        def _writer(file_path: Path):
            with open(file_path, "r+b") as f:
                mm = mmap.mmap(f.fileno(), 0)
                mm[0:4] = b"DATA"
                mm.flush()
                mm.close()

        p = multiprocessing.Process(target=_writer, args=(path,))
        p.start()
        p.join()

        with open(path, "rb") as f:
            content = f.read(4)
            if content == b"DATA":
                path.unlink(missing_ok=True)
                return True, "Mmap writes are coherent across process boundaries."
            else:
                path.unlink(missing_ok=True)
                return False, f"Mmap coherency failure: expected 'DATA', got {content!r}"

    def _print_summary(self):
        print("\n" + "=" * 60)
        print(f"Filesystem Audit Summary: {self.base_path}")
        print("=" * 60)
        for name, success, msg in self.results:
            indicator = "[✓]" if success else "[✗]"
            print(f"{indicator} {name:<30} : {msg}")
        print("=" * 60 + "\n")


if __name__ == "__main__":
    # Default to current directory or path provided via CLI
    target_dir = sys.argv[1] if len(sys.argv) > 1 else "."
    
    # Safety check: Ensure the path exists
    if not os.path.isdir(target_dir):
        print(f"Error: {target_dir} is not a directory.")
        sys.exit(1)

    validator = FSValidator(target_dir)
    success = validator.run_all()
    
    sys.exit(0 if success else 1)
",
  "commit_subject": "feat: Add Filesystem Atomicity and Shared Locking Auditor"
}