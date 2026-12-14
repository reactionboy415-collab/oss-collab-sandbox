import json
import os
import time
import fcntl
import argparse
from pathlib import Path
from typing import Any, Dict, Optional, Union
from datetime import datetime

DEFAULT_STATE_PATH = "/tmp/sandbox_feature_state.json"

class FeatureGateController:
    """
    A file-system-backed controller for managing distributed feature flags and 
    lifecycle signals across asynchronous processes.

    Uses flock for atomic operations and provides mechanisms for both persistent
    and ephemeral state management.
    """

    def __init__(self, state_path: str = DEFAULT_STATE_PATH):
        self.state_path = Path(state_path)
        self._ensure_file_exists()

    def _ensure_file_exists(self) -> None:
        if not self.state_path.exists():
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.state_path, "w") as f:
                json.dump({"persistent": {}, "ephemeral": {}}, f)

    def _get_state(self, fd) -> Dict[str, Any]:
        fd.seek(0)
        try:
            return json.load(fd)
        except json.JSONDecodeError:
            return {"persistent": {}, "ephemeral": {}}

    def set_flag(self, key: str, value: Any, persistent: bool = False) -> None:
        """
        Sets a feature flag or signal value.
        
        Args:
            key: The flag identifier.
            value: The value to store (must be JSON serializable).
            persistent: If True, flag survives teardown calls.
        """
        with open(self.state_path, "r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                state = self._get_state(f)
                category = "persistent" if persistent else "ephemeral"
                state[category][key] = {
                    "value": value,
                    "updated_at": datetime.utcnow().isoformat()
                }
                f.seek(0)
                f.truncate()
                json.dump(state, f, indent=2)
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def get_flag(self, key: str, default: Any = None) -> Any:
        """
        Retrieves the current value of a flag, checking ephemeral then persistent.
        """
        with open(self.state_path, "r") as f:
            fcntl.flock(f, fcntl.LOCK_SH)
            try:
                state = self._get_state(f)
                if key in state["ephemeral"]:
                    return state["ephemeral"][key]["value"]
                if key in state["persistent"]:
                    return state["persistent"][key]["value"]
                return default
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def wait_for_signal(self, key: str, target_value: Any, timeout: float = 30.0, poll_interval: float = 0.5) -> bool:
        """
        Blocks until a flag matches the target_value or timeout is reached.
        """
        start_time = time.time()
        while time.time() - start_time < timeout:
            current = self.get_flag(key)
            if current == target_value:
                return True
            time.sleep(poll_interval)
        return False

    def clear_ephemeral(self) -> None:
        """
        Wipes all ephemeral signals. Typically called during sandbox teardown.
        """
        with open(self.state_path, "r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                state = self._get_state(f)
                state["ephemeral"] = {}
                f.seek(0)
                f.truncate()
                json.dump(state, f, indent=2)
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def list_flags(self) -> Dict[str, Any]:
        """Returns the entire state object."""
        with open(self.state_path, "r") as f:
            fcntl.flock(f, fcntl.LOCK_SH)
            try:
                return self._get_state(f)
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

def main():
    parser = argparse.ArgumentParser(description="Coordinated Feature Gate & Lifecycle Signal Controller")
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # Set command
    set_parser = subparsers.add_parser("set", help="Set a feature flag")
    set_parser.add_argument("key", type=str)
    set_parser.add_argument("value", type=str)
    set_parser.add_argument("--persistent", action="store_true", help="Flag survives teardown")
    set_parser.add_argument("--type", choices=["str", "int", "bool"], default="str")

    # Get command
    get_parser = subparsers.add_parser("get", help="Get a feature flag")
    get_parser.add_argument("key", type=str)

    # Wait command
    wait_parser = subparsers.add_parser("wait", help="Wait for a flag value")
    wait_parser.add_argument("key", type=str)
    wait_parser.add_argument("value", type=str)
    wait_parser.add_argument("--timeout", type=float, default=30.0)

    # Utility commands
    subparsers.add_parser("list", help="List all flags")
    subparsers.add_parser("teardown", help="Clear all ephemeral signals")

    args = parser.parse_args()
    controller = FeatureGateController()

    if args.command == "set":
        val = args.value
        if args.type == "int": val = int(val)
        if args.type == "bool": val = val.lower() in ("true", "1", "yes")
        controller.set_flag(args.key, val, args.persistent)
        print(f"Set {args.key} = {val} (persistent={args.persistent})")

    elif args.command == "get":
        val = controller.get_flag(args.key)
        print(val if val is not None else "")

    elif args.command == "wait":
        print(f"Waiting for {args.key} == {args.value}...")
        success = controller.wait_for_signal(args.key, args.value, timeout=args.timeout)
        if success:
            print("Signal received.")
            exit(0)
        else:
            print("Timed out.")
            exit(1)

    elif args.command == "list":
        print(json.dumps(controller.list_flags(), indent=2))

    elif args.command == "teardown":
        controller.clear_ephemeral()
        print("Ephemeral signals cleared.")

if __name__ == "__main__":
    main()