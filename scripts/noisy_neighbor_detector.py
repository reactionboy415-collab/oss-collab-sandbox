import argparse
import os
import statistics
import sys
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

try:
    import psutil
except ImportError:
    print("Error: 'psutil' library is required. Install it using 'pip install psutil'.")
    sys.exit(1)

@dataclass
class ProcessSnapshot:
    """Container for raw process metrics at a specific point in time."""
    pid: int
    name: str
    cpu_percent: float
    involuntary_ctx_switches: int
    io_read_bytes: int
    io_write_bytes: int

@dataclass
class InterferenceMetrics:
    """Calculated metrics representing process resource impact."""
    pid: int
    name: str
    cpu_usage: float
    ctx_switch_delta: int
    io_delta_bytes: int
    interference_coefficient: float

def capture_snapshots() -> Dict[int, ProcessSnapshot]:
    """
    Captures a point-in-time snapshot of resource-intensive metrics for all accessible processes.
    
    Returns:
        Dict[int, ProcessSnapshot]: Mapping of PID to captured metrics.
    """
    snapshots = {}
    for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'num_ctx_switches', 'io_counters']):
        try:
            # Fetching volatile data
            info = proc.info
            io = info.get('io_counters')
            ctx = info.get('num_ctx_switches')
            
            snapshots[info['pid']] = ProcessSnapshot(
                pid=info['pid'],
                name=info['name'],
                cpu_percent=info['cpu_percent'] or 0.0,
                involuntary_ctx_switches=ctx.involuntary if ctx else 0,
                io_read_bytes=io.read_bytes if io else 0,
                io_write_bytes=io.write_bytes if io else 0
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return snapshots

def calculate_metrics(start: Dict[int, ProcessSnapshot], end: Dict[int, ProcessSnapshot]) -> List[InterferenceMetrics]:
    """
    Calculates deltas and interference coefficients based on two snapshots.
    
    The Interference Coefficient is a composite score using normalized CPU, 
    Context Switching, and I/O pressure against the system median.
    """
    metrics_list = []
    
    cpu_samples = []
    ctx_samples = []
    io_samples = []

    # First pass: calculate raw deltas
    for pid, end_snap in end.items():
        if pid not in start:
            continue
        
        start_snap = start[pid]
        cpu = end_snap.cpu_percent
        ctx_delta = max(0, end_snap.involuntary_ctx_switches - start_snap.involuntary_ctx_switches)
        io_delta = max(0, (end_snap.io_read_bytes + end_snap.io_write_bytes) - 
                         (start_snap.io_read_bytes + start_snap.io_write_bytes))
        
        cpu_samples.append(cpu)
        ctx_samples.append(ctx_delta)
        io_samples.append(io_delta)
        
        metrics_list.append({
            'pid': pid, 
            'name': end_snap.name, 
            'cpu': cpu, 
            'ctx': ctx_delta, 
            'io': io_delta
        })

    if not metrics_list:
        return []

    # Calculate medians for normalization (avoiding division by zero)
    m_cpu = max(statistics.median(cpu_samples), 0.1)
    m_ctx = max(statistics.median(ctx_samples), 1.0)
    m_io = max(statistics.median(io_samples), 1024.0)

    results = []
    for m in metrics_list:
        # Interference Coefficient = Sum of normalized variances
        # High values indicate the process is an outlier compared to peers.
        coeff = (m['cpu'] / m_cpu) + (m['ctx'] / m_ctx) + (m['io'] / m_io)
        
        results.append(InterferenceMetrics(
            pid=m['pid'],
            name=m['name'],
            cpu_usage=m['cpu'],
            ctx_switch_delta=m['ctx'],
            io_delta_bytes=m['io'],
            interference_coefficient=round(coeff, 2)
        ))
    
    return sorted(results, key=lambda x: x.interference_coefficient, reverse=True)

def display_report(metrics: List[InterferenceMetrics], limit: int, threshold: float):
    """Prints the Top-N contention report to stdout."""
    print(f"\n{'PID':<8} {'NAME':<25} {'CPU%':<8} {'CTX_SW':<10} {'I/O (KB)':<12} {'INTERFERENCE'}")
    print("-" * 80)
    
    for m in metrics[:limit]:
        status = "[ALERT]" if m.interference_coefficient > threshold else "       "
        io_kb = m.io_delta_bytes / 1024
        print(f"{m.pid:<8} {m.name[:24]:<25} {m.cpu_usage:<8.1f} {m.ctx_switch_delta:<10} {io_kb:<12.1f} {m.interference_coefficient} {status}")

def main():
    parser = argparse.ArgumentParser(description="Noisy Neighbor Detector for shared sandbox environments.")
    parser.add_argument("--interval", type=float, default=2.0, help="Sampling interval in seconds (default: 2.0)")
    parser.add_argument("--top", type=int, default=10, help="Number of top contenders to display (default: 10)")
    parser.add_argument("--threshold", type=float, default=15.0, help="Variance threshold to trigger alerts (default: 15.0)")
    args = parser.parse_args()

    print(f"Monitoring sandbox contention (Interval: {args.interval}s)...\n")

    try:
        while True:
            # Sample 1
            start_snaps = capture_snapshots()
            time.sleep(args.interval)
            # Sample 2
            end_snaps = capture_snapshots()
            
            results = calculate_metrics(start_snaps, end_snaps)
            
            if results:
                os.system('cls' if os.name == 'nt' else 'clear')
                print(f"Noisy Neighbor Detection Report - {time.strftime('%Y-%m-%d %H:%M:%S')}")
                display_report(results, args.top, args.threshold)
                print("\nPress Ctrl+C to stop.")
            else:
                print("Insufficient data captured. Retrying...")

    except KeyboardInterrupt:
        print("\nMonitoring stopped by user.")
        sys.exit(0)

if __name__ == "__main__":
    main()
