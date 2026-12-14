"""
Kernel Pressure Stall Information (PSI) & Resource Saturation Monitor.

This utility provides high-fidelity resource contention analysis by parsing
Linux Kernel PSI metrics from /proc/pressure/. It detects when processes
are delayed due to resource unavailability (CPU, Memory, IO), offering a
better signal for 'noisy neighbor' detection than raw utilization.
"""

import argparse
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional


class Resource(Enum):
    CPU = "cpu"
    MEMORY = "memory"
    IO = "io"


class StallType(Enum):
    SOME = "some"
    FULL = "full"


@dataclass(frozen=True)
class PSIMetrics:
    avg10: float
    avg60: float
    avg300: float
    total: int


class PSIParser:
    """Parses the Linux /proc/pressure pseudo-filesystem."""

    BASE_PATH = Path("/proc/pressure")

    @classmethod
    def is_supported(cls) -> bool:
        """Checks if the kernel supports PSI metrics."""
        return cls.BASE_PATH.exists() and (cls.BASE_PATH / "cpu").exists()

    def get_metrics(self, resource: Resource) -> Dict[StallType, PSIMetrics]:
        """
        Reads and parses the PSI file for a specific resource.
        
        Note: CPU only supports 'some' stall metrics.
        """
        path = self.BASE_PATH / resource.value
        if not path.exists():
            raise FileNotFoundError(f"PSI metrics for {resource.value} not available at {path}")

        results: Dict[StallType, PSIMetrics] = {}
        
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.strip().split()
                    if not parts:
                        continue
                    
                    stall_label = parts[0]  # 'some' or 'full'
                    stall_type = StallType(stall_label)
                    
                    # Parse kv pairs: avg10=0.00 avg60=0.00 avg300=0.00 total=0
                    data = {}
                    for kv in parts[1:]:
                        key, val = kv.split("=")
                        data[key] = float(val) if "avg" in key else int(val)
                    
                    results[stall_type] = PSIMetrics(
                        avg10=data["avg10"],
                        avg60=data["avg60"],
                        avg300=data["avg300"],
                        total=data["total"]
                    )
        except PermissionError:
            raise PermissionError(f"Insufficient permissions to read {path}")
        except (ValueError, KeyError) as e:
            raise RuntimeError(f"Failed to parse PSI data for {resource.value}: {e}")
            
        return results


def check_thresholds(resource: Resource, metrics: Dict[StallType, PSIMetrics], 
                     stall_type: StallType, interval: str, threshold: float) -> bool:
    """Checks if the specified metric exceeds the threshold."""
    if stall_type not in metrics:
        return False
    
    metric = metrics[stall_type]
    val = getattr(metric, f"avg{interval}")
    
    is_violated = val > threshold
    status = "FAIL" if is_violated else "PASS"
    
    print(f"[{status}] {resource.value.upper()} {stall_type.value} stall ({interval}s): "
          f"{val:.2f}% (Threshold: {threshold:.2f}%)")
    
    return is_violated


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Monitor Linux Kernel Pressure Stall Information (PSI) for resource saturation."
    )
    parser.add_argument("--resource", choices=[r.value for r in Resource], default="cpu", 
                        help="Resource to monitor (default: cpu)")
    parser.add_argument("--type", choices=[t.value for t in StallType], default="some", 
                        help="Stall type: 'some' (any task delayed) or 'full' (all tasks delayed)")
    parser.add_argument("--interval", choices=["10", "60", "300"], default="60", 
                        help="Averaging interval in seconds (default: 60)")
    parser.add_argument("--threshold", type=float, default=5.0, 
                        help="Threshold percentage to trigger an alert (default: 5.0)")
    parser.add_argument("--verbose", action="store_true", help="Print all current PSI metrics")

    args = parser.parse_args()
    
    if not PSIParser.is_supported():
        print("Error: PSI is not enabled in this kernel or /proc/pressure is missing.", file=sys.stderr)
        sys.exit(2)

    parser_instance = PSIParser()
    resource = Resource(args.resource)
    stall_type = StallType(args.type)

    try:
        metrics = parser_instance.get_metrics(resource)
        
        if args.verbose:
            for r in Resource:
                print(f"--- {r.value.upper()} ---")
                m_dict = parser_instance.get_metrics(r)
                for s_type, vals in m_dict.items():
                    print(f"  {s_type.value}: avg10={vals.avg10} avg60={vals.avg60} avg300={vals.avg300}")
            print("")

        violated = check_thresholds(resource, metrics, stall_type, args.interval, args.threshold)
        
        if violated:
            sys.exit(1)
            
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
", "commit_subject": "feat: Add Kernel PSI & Resource Saturation Monitor for High-Fidelity Contention Analysis"}