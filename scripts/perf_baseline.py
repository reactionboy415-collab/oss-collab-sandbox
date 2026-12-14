#!/usr/bin/env python3
"""
Performance Baseline & Resource Profiler.

This script provides utilities for benchmarking execution latency, CPU utilization,
and peak memory consumption. It supports both inline profiling via decorators
and CLI-based external script execution.
"""

import argparse
import functools
import json
import resource
import statistics
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union


@dataclass
class ProfileMetrics:
    """Container for performance metrics."""
    wall_clock_ms: float
    user_cpu_ms: float
    sys_cpu_ms: float
    peak_rss_kb: int


def get_resource_usage() -> ProfileMetrics:
    """Capture current resource usage metrics."""
    usage = resource.getrusage(resource.RUSAGE_SELF)
    # On macOS, ru_maxrss is in bytes; on Linux, it is in kilobytes.
    rss = usage.ru_maxrss
    if sys.platform == "darwin":
        rss = rss // 1024

    return ProfileMetrics(
        wall_clock_ms=time.perf_counter() * 1000,
        user_cpu_ms=usage.ru_utime * 1000,
        sys_cpu_ms=usage.ru_stime * 1000,
        peak_rss_kb=rss,
    )


def benchmark(
    iterations: int = 5,
    warmup: int = 2,
    output_file: Optional[str] = None
) -> Callable:
    """
    Decorator to profile a function across multiple iterations.

    Args:
        iterations: Number of timed samples to collect.
        warmup: Number of untimed initial executions.
        output_file: Optional path to save results as JSON.
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            # Warm-up phase
            for _ in range(warmup):
                func(*args, **kwargs)

            samples: List[ProfileMetrics] = []
            result_value = None

            for _ in range(iterations):
                start_usage = get_resource_usage()
                start_time = time.perf_counter()

                result_value = func(*args, **kwargs)

                end_time = time.perf_counter()
                end_usage = get_resource_usage()

                samples.append(ProfileMetrics(
                    wall_clock_ms=(end_time - start_time) * 1000,
                    user_cpu_ms=end_usage.user_cpu_ms - start_usage.user_cpu_ms,
                    sys_cpu_ms=end_usage.sys_cpu_ms - start_usage.sys_cpu_ms,
                    peak_rss_kb=end_usage.peak_rss_kb
                ))

            report = summarize_metrics(samples)
            print(f"\nPerformance Report for '{func.__name__}':")
            print(json.dumps(report, indent=2))

            if output_file:
                with open(output_file, 'w') as f:
                    json.dump(report, f, indent=2)

            return result_value
        return wrapper
    return decorator


def summarize_metrics(samples: List[ProfileMetrics]) -> Dict[str, Any]:
    """Calculate statistics (mean, stddev, p99) for a set of samples."""

    def calc_stats(data: List[Union[float, int]]) -> Dict[str, float]:
        if not data:
            return {}
        return {
            "mean": statistics.mean(data),
            "stddev": statistics.stdev(data) if len(data) > 1 else 0.0,
            "p99": statistics.quantiles(data, n=100)[98] if len(data) >= 2 else data[0]
        }

    return {
        "wall_clock_ms": calc_stats([s.wall_clock_ms for s in samples]),
        "user_cpu_ms": calc_stats([s.user_cpu_ms for s in samples]),
        "sys_cpu_ms": calc_stats([s.sys_cpu_ms for s in samples]),
        "peak_rss_kb": {"max": max(s.peak_rss_kb for s in samples)}
    }


def run_external_command(command: List[str], iterations: int, warmup: int) -> Dict[str, Any]:
    """Execute an external command and measure performance."""
    for _ in range(warmup):
        subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    samples: List[ProfileMetrics] = []
    for _ in range(iterations):
        start_time = time.perf_counter()
        # Note: resource.getrusage(resource.RUSAGE_CHILDREN) provides cumulative stats for finished children
        usage_before = resource.getrusage(resource.RUSAGE_CHILDREN)

        subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

        usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        end_time = time.perf_counter()

        # RSS for external processes is trickier to isolate per run without OS-specific tools,
        # so we track the peak RSS reported for children.
        rss = usage_after.ru_maxrss
        if sys.platform == "darwin":
            rss = rss // 1024

        samples.append(ProfileMetrics(
            wall_clock_ms=(end_time - start_time) * 1000,
            user_cpu_ms=(usage_after.ru_utime - usage_before.ru_utime) * 1000,
            sys_cpu_ms=(usage_after.ru_stime - usage_before.ru_stime) * 1000,
            peak_rss_kb=rss
        ))

    return summarize_metrics(samples)


def check_regression(current: Dict[str, Any], baseline_path: str, threshold: float = 0.10) -> bool:
    """
    Compares current metrics against a baseline file.
    Returns True if regression detected (performance decreased by > threshold).
    """
    if not Path(baseline_path).exists():
        print(f"Baseline file {baseline_path} not found. Skipping regression check.")
        return False

    with open(baseline_path, 'r') as f:
        baseline = json.load(f)

    regressions = []
    # Compare Wall Clock Mean
    curr_val = current["wall_clock_ms"]["mean"]
    base_val = baseline["wall_clock_ms"]["mean"]

    if curr_val > base_val * (1 + threshold):
        regressions.append(f"Wall clock latency: {curr_val:.2f}ms vs {base_val:.2f}ms (>{threshold*100}% increase)")

    # Compare Peak RSS
    curr_rss = current["peak_rss_kb"]["max"]
    base_rss = baseline["peak_rss_kb"]["max"]

    if curr_rss > base_rss * (1 + threshold):
        regressions.append(f"Memory usage: {curr_rss}KB vs {base_rss}KB (>{threshold*100}% increase)")

    if regressions:
        print("\n[!] Performance Regressions Detected:")
        for r in regressions:
            print(f"  - {r}")
        return True

    print("\n[✓] Performance within acceptable bounds.")
    return False


def main():
    parser = argparse.ArgumentParser(description="Performance Baseline CLI Tool")
    parser.add_argument("command", nargs="*", help="External command to benchmark")
    parser.add_argument("--iterations", type=int, default=5, help="Number of iterations")
    parser.add_argument("--warmup", type=int, default=2, help="Number of warm-up runs")
    parser.add_argument("--output", type=str, help="Path to save results JSON")
    parser.add_argument("--baseline", type=str, help="Path to baseline JSON for regression check")
    parser.add_argument("--threshold", type=float, default=0.10, help="Regression threshold (default 0.10 for 10%%)")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    print(f"Benchmarking: {' '.join(args.command)}")
    results = run_external_command(args.command, args.iterations, args.warmup)
    print(json.dumps(results, indent=2))

    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"Results saved to {args.output}")

    if args.baseline:
        has_regression = check_regression(results, args.baseline, args.threshold)
        if has_regression:
            sys.exit(1)


if __name__ == "__main__":
    main()
