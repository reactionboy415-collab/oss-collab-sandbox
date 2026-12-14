import os
import sys
import time
import json
import pathlib
import logging
import getpass
import threading
from typing import Optional, Dict, Any, List
from contextlib import contextmanager

# Cross-platform locking primitives
try:
    import fcntl
    _HAS_FCNTL = True
except ImportError:
    _HAS_FCNTL = False

try:
    import msvcrt
    _HAS_MSVCRT = True
except ImportError:
    _HAS_MSVCRT = False

# Configuration
LOCK_DIR = pathlib.Path(".locks")
DEFAULT_TTL = 60  # seconds
HEARTBEAT_INTERVAL = 10  # seconds

# Logging setup
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("lockmaster")

class LockError(Exception):
    """Base exception for lock-related failures."""
    pass

class ResourceLock:
    """
    A cross-process advisory lock implementation for shared resources.
    
    Attributes:
        resource_name (str): The identifier for the resource being locked.
        ttl (int): Time-to-live in seconds before the lock is considered stale.
        lock_path (pathlib.Path): Path to the physical lock file.
    """

    def __init__(self, resource_name: str, ttl: int = DEFAULT_TTL):
        self.resource_name = resource_name
        self.ttl = ttl
        LOCK_DIR.mkdir(parents=True, exist_ok=True)
        self.lock_path = LOCK_DIR / f"{resource_name}.lock"
        self._fd: Optional[int] = None
        self._heartbeat_stop_event = threading.Event()
        self._heartbeat_thread: Optional[threading.Thread] = None

    def _get_metadata(self) -> Dict[str, Any]:
        return {
            "pid": os.getpid(),
            "user": getpass.getuser(),
            "resource": self.resource_name,
            "expires_at": time.time() + self.ttl,
            "created_at": time.time()
        }

    def _os_lock(self, file_handle):
        """Apply a non-blocking exclusive lock using platform-specific APIs."""
        if _HAS_FCNTL:
            fcntl.flock(file_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        elif _HAS_MSVCRT:
            # Lock first byte of the file
            msvcrt.locking(file_handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            raise LockError("No supported locking mechanism found for this platform.")

    def _os_unlock(self, file_handle):
        """Release the platform-specific lock."""
        if _HAS_FCNTL:
            fcntl.flock(file_handle, fcntl.LOCK_UN)
        elif _HAS_MSVCRT:
            file_handle.seek(0)
            msvcrt.locking(file_handle.fileno(), msvcrt.LK_UNLCK, 1)

    def _is_process_running(self, pid: int) -> bool:
        """Check if a process ID exists on the system."""
        if pid < 0: return False
        try:
            os.kill(pid, 0)
        except (OSError, ProcessLookupError):
            return False
        return True

    def _prune_if_stale(self) -> bool:
        """Returns True if lock was pruned or didn't exist, False if held by active process."""
        if not self.lock_path.exists():
            return True

        try:
            with open(self.lock_path, 'r') as f:
                data = json.load(f)
                pid = data.get("pid")
                expires_at = data.get("expires_at", 0)

                # If process is dead OR TTL has expired
                if not self._is_process_running(pid) or time.time() > expires_at:
                    logger.warning(f"Pruning zombie lock for '{self.resource_name}' (PID {pid} stale)")
                    self.lock_path.unlink(missing_ok=True)
                    return True
        except (json.JSONDecodeError, KeyError, PermissionError):
            # If file is corrupt or unreadable, assume it's garbage
            self.lock_path.unlink(missing_ok=True)
            return True
        
        return False

    def acquire(self, timeout: float = 0) -> bool:
        """Attempt to acquire the lock within the given timeout period."""
        start_time = time.time()
        while True:
            if self._prune_if_stale():
                try:
                    f = open(self.lock_path, 'w')
                    self._os_lock(f)
                    # Write metadata
                    f.write(json.dumps(self._get_metadata()))
                    f.flush()
                    self._fd = f
                    self._start_heartbeat()
                    logger.info(f"Acquired lock: {self.resource_name}")
                    return True
                except (IOError, OSError):
                    if 'f' in locals(): f.close()
            
            if (time.time() - start_time) >= timeout:
                return False
            
            time.sleep(0.5)

    def release(self):
        """Release the lock and stop heartbeat."""
        self._stop_heartbeat()
        if self._fd:
            try:
                self._os_unlock(self._fd)
                self._fd.close()
                self.lock_path.unlink(missing_ok=True)
                logger.info(f"Released lock: {self.resource_name}")
            except Exception as e:
                logger.error(f"Error releasing lock {self.resource_name}: {e}")
            finally:
                self._fd = None

    def _start_heartbeat(self):
        self._heartbeat_stop_event.clear()
        self._heartbeat_thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
        self._heartbeat_thread.start()

    def _stop_heartbeat(self):
        self._heartbeat_stop_event.set()
        if self._heartbeat_thread:
            self._heartbeat_thread.join(timeout=2)

    def _heartbeat_loop(self):
        """Periodically updates the 'expires_at' timestamp while lock is held."""
        while not self._heartbeat_stop_event.is_set():
            time.sleep(HEARTBEAT_INTERVAL)
            if self._fd and not self._fd.closed:
                try:
                    metadata = self._get_metadata()
                    self._fd.seek(0)
                    self._fd.truncate()
                    self._fd.write(json.dumps(metadata))
                    self._fd.flush()
                except Exception:
                    break

    def __enter__(self):
        if not self.acquire(timeout=5):
            raise LockError(f"Could not acquire lock for {self.resource_name} within timeout")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.release()


def list_locks():
    """List all currently active lock files and their owners."""
    if not LOCK_DIR.exists():
        print("No active locks found.")
        return

    locks = list(LOCK_DIR.glob("*.lock"))
    if not locks:
        print("No active locks found.")
        return

    print(f"{'RESOURCE':<20} {'USER':<15} {'PID':<10} {'STATUS':<10}")
    print("-" * 55)
    for path in locks:
        try:
            with open(path, 'r') as f:
                data = json.load(f)
                status = "Active" if time.time() < data['expires_at'] else "Expired"
                print(f"{data['resource']:<20} {data['user']:<15} {data['pid']:<10} {status:<10}")
        except Exception:
            print(f"{path.stem:<20} {'CORRUPT':<15} {'-':<10} {'-'}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Resource Lockmaster: Distributed Locking CLI")
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # Acquire command
    acquire_parser = subparsers.add_parser("acquire", help="Acquire a resource lock")
    acquire_parser.add_argument("resource", help="Name of the resource")
    acquire_parser.add_argument("--timeout", type=float, default=0, help="Acquisition timeout in seconds")
    acquire_parser.add_argument("--ttl", type=int, default=DEFAULT_TTL, help="Lock TTL in seconds")

    # Release command
    release_parser = subparsers.add_parser("release", help="Release a resource lock")
    release_parser.add_argument("resource", help="Name of the resource")

    # List command
    subparsers.add_parser("list", help="List all active locks")

    args = parser.parse_args()

    if args.command == "acquire":
        lock = ResourceLock(args.resource, ttl=args.ttl)
        if lock.acquire(timeout=args.timeout):
            print(f"Successfully locked '{args.resource}'. Press Ctrl+C to release.")
            try:
                while True: time.sleep(1)
            except KeyboardInterrupt:
                lock.release()
        else:
            print(f"Failed to acquire lock for '{args.resource}' (resource busy).")
            sys.exit(1)

    elif args.command == "release":
        # Manual release only works if the process matches, but CLI release 
        # forces a prune by creating a temporary object.
        lock = ResourceLock(args.resource)
        lock.lock_path.unlink(missing_ok=True)
        print(f"Lock for '{args.resource}' released (if it existed).")

    elif args.command == "list":
        list_locks()
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
