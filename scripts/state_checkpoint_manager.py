"""
Sandbox State Checkpointing & Consistency Auditor.

This utility enables capturing, versioning, and restoring the complete state of a 
sandbox environment. It bundles filesystem artifacts, environment variables, 
and metadata into compressed archives stored in a local `.checkpoints/` directory.
"""

import argparse
import datetime
import hashlib
import json
import logging
import os
import shutil
import sys
import tarfile
from pathlib import Path
from typing import Dict, List, Optional, Any

# Configuration
CHECKPOINT_DIR = Path(".checkpoints")
MANIFEST_FILE = CHECKPOINT_DIR / "manifest.json"
STASH_DIR = CHECKPOINT_DIR / "stash"
IGNORE_PATHS = { ".checkpoints", ".git", "__pycache__", ".venv", "node_modules" }

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger(__name__)

class CheckpointManager:
    def __init__(self, workspace_root: Path = Path(".")):
        self.workspace_root = workspace_root.resolve()
        self.checkpoint_path = self.workspace_root / CHECKPOINT_DIR
        self.manifest_path = self.workspace_root / MANIFEST_FILE
        self._ensure_dirs()

    def _ensure_dirs(self) -> None:
        """Initializes the checkpoint storage structure."""
        self.checkpoint_path.mkdir(parents=True, exist_ok=True)
        if not self.manifest_path.exists():
            self._write_manifest({"checkpoints": {}})

    def _load_manifest(self) -> Dict[str, Any]:
        with open(self.manifest_path, "r") as f:
            return json.load(f)

    def _write_manifest(self, data: Dict[str, Any]) -> None:
        with open(self.manifest_path, "w") as f:
            json.dump(data, f, indent=4)

    def _calculate_hash(self, file_path: Path) -> str:
        """Calculates SHA-256 hash of a file."""
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    def capture(self, label: str) -> str:
        """Captures current workspace state into a checkpoint."""
        checkpoint_id = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        archive_name = f"checkpoint_{checkpoint_id}.tar.gz"
        archive_path = self.checkpoint_path / archive_name

        logger.info(f"Capturing state: {checkpoint_id} ({label})...")

        def filter_func(tarinfo: tarfile.TarInfo) -> Optional[tarfile.TarInfo]:
            if any(part in IGNORE_PATHS for part in Path(tarinfo.name).parts):
                return None
            return tarinfo

        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(self.workspace_root, arcname=".", filter=filter_func)

        manifest = self._load_manifest()
        manifest["checkpoints"][checkpoint_id] = {
            "label": label,
            "timestamp": datetime.datetime.now().isoformat(),
            "archive": archive_name,
            "checksum": self._calculate_hash(archive_path),
            "env": dict(os.environ)
        }
        self._write_manifest(manifest)

        logger.info(f"Checkpoint {checkpoint_id} created successfully.")
        return checkpoint_id

    def restore(self, checkpoint_id: str) -> None:
        """Restores workspace to a specific checkpoint, stashing current state."""
        manifest = self._load_manifest()
        if checkpoint_id not in manifest["checkpoints"]:
            logger.error(f"Checkpoint {checkpoint_id} not found.")
            return

        checkpoint = manifest["checkpoints"][checkpoint_id]
        archive_path = self.checkpoint_path / checkpoint["archive"]

        if not self.verify(checkpoint_id):
            logger.error("Integrity check failed. Restoration aborted.")
            return

        # Stash current state
        stash_id = datetime.datetime.now().strftime("stash_%H%M%S")
        current_stash = self.checkpoint_path / "stash" / stash_id
        current_stash.mkdir(parents=True, exist_ok=True)
        
        logger.info(f"Stashing current workspace to {current_stash}...")
        for item in self.workspace_root.iterdir():
            if item.name not in IGNORE_PATHS:
                shutil.move(str(item), str(current_stash / item.name))

        # Restore checkpoint
        logger.info(f"Restoring checkpoint {checkpoint_id}...")
        with tarfile.open(archive_path, "r:gz") as tar:
            tar.extractall(path=self.workspace_root)
        
        logger.info("Restoration complete.")

    def verify(self, checkpoint_id: str) -> bool:
        """Verifies integrity of a checkpoint archive."""
        manifest = self._load_manifest()
        if checkpoint_id not in manifest["checkpoints"]:
            logger.error(f"Checkpoint {checkpoint_id} not found.")
            return False

        checkpoint = manifest["checkpoints"][checkpoint_id]
        archive_path = self.checkpoint_path / checkpoint["archive"]

        if not archive_path.exists():
            logger.error(f"Archive file {archive_path} missing.")
            return False

        actual_hash = self._calculate_hash(archive_path)
        is_valid = actual_hash == checkpoint["checksum"]
        
        if is_valid:
            logger.info(f"Checkpoint {checkpoint_id} integrity verified.")
        else:
            logger.error(f"Checkpoint {checkpoint_id} checksum mismatch!")
        
        return is_valid

    def diff(self, id1: str, id2: str) -> None:
        """Compares two checkpoints (environment and file list)."""
        manifest = self._load_manifest()
        for cid in [id1, id2]:
            if cid not in manifest["checkpoints"]:
                logger.error(f"Checkpoint {cid} not found.")
                return

        c1 = manifest["checkpoints"][id1]
        c2 = manifest["checkpoints"][id2]

        print(f"\n--- Diff: {id1} vs {id2} ---")
        
        # Env Var Diff
        env1 = c1.get("env", {})
        env2 = c2.get("env", {})
        all_keys = set(env1.keys()) | set(env2.keys())
        env_diffs = []
        for k in all_keys:
            if env1.get(k) != env2.get(k):
                env_diffs.append(f"  {k}: {env1.get(k)} -> {env2.get(k)}")
        
        if env_diffs:
            print("Environment Changes:")
            print("\n".join(env_diffs))
        else:
            print("Environment: No changes.")

        # Archive Contents List Comparison
        def get_files(cid: str) -> List[str]:
            arch = self.checkpoint_path / manifest["checkpoints"][cid]["archive"]
            with tarfile.open(arch, "r:gz") as tar:
                return sorted(tar.getnames())

        files1 = set(get_files(id1))
        files2 = set(get_files(id2))

        added = files2 - files1
        removed = files1 - files2

        print("\nFile Inventory Changes:")
        if added:
            print(f"  Added: {len(added)} files")
            for f in sorted(list(added))[:5]: print(f"    + {f}")
        if removed:
            print(f"  Removed: {len(removed)} files")
            for f in sorted(list(removed))[:5]: print(f"    - {f}")
        if not added and not removed:
            print("  Files: Identical structure.")

    def list_checkpoints(self) -> None:
        """Lists all available checkpoints."""
        manifest = self._load_manifest()
        checkpoints = manifest.get("checkpoints", {})
        if not checkpoints:
            print("No checkpoints found.")
            return
        
        print(f"{'ID':<20} | {'Label':<20} | {'Timestamp':<25}")
        print("-" * 70)
        for cid, meta in sorted(checkpoints.items(), reverse=True):
            print(f"{cid:<20} | {meta['label']:<20} | {meta['timestamp']:<25}")

def main():
    parser = argparse.ArgumentParser(description="Sandbox State Checkpoint Manager")
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # Capture
    cap_parser = subparsers.add_parser("capture", help="Capture current workspace state")
    cap_parser.add_argument("-m", "--message", required=True, help="Label for the checkpoint")

    # Restore
    res_parser = subparsers.add_parser("restore", help="Restore workspace to checkpoint")
    res_parser.add_argument("id", help="Checkpoint ID")

    # Diff
    diff_parser = subparsers.add_parser("diff", help="Compare two checkpoints")
    diff_parser.add_argument("id1", help="First Checkpoint ID")
    diff_parser.add_argument("id2", help="Second Checkpoint ID")

    # Verify
    ver_parser = subparsers.add_parser("verify", help="Verify checkpoint integrity")
    ver_parser.add_argument("id", help="Checkpoint ID")

    # List
    subparsers.add_parser("list", help="List all checkpoints")

    args = parser.parse_args()
    manager = CheckpointManager()

    try:
        if args.command == "capture":
            manager.capture(args.message)
        elif args.command == "restore":
            manager.restore(args.id)
        elif args.command == "diff":
            manager.diff(args.id1, args.id2)
        elif args.command == "verify":
            manager.verify(args.id)
        elif args.command == "list":
            manager.list_checkpoints()
        else:
            parser.print_help()
    except Exception as e:
        logger.error(f"Operation failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()",
  "commit_subject": "feat: add state checkpointing and restoration utility"
}