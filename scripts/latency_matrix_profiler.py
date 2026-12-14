"""
Inter-Service Latency Matrix & Jitter Profiler.

This utility provides high-fidelity network performance diagnostics between distributed
services. It measures latency percentiles (p95, p99), jitter (RFC 3550), and 
packet loss, outputting results in a CLI-friendly heatmap and JSON formats.
"""

import asyncio
import time
import json
import os
import sys
import socket
import statistics
import argparse
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Any
from math import sqrt

# --- Constants ---

COLOR_RESET = "\033[0m"
COLOR_GREEN = "\033[32m"
COLOR_YELLOW = "\033[33m"
COLOR_RED = "\033[31m"
COLOR_CYAN = "\033[36m"
COLOR_BOLD = "\033[1m"

# --- Models ---

@dataclass
class ServiceEndpoint:
    name: str
    host: str
    port: int
    protocol: str = "tcp"  # tcp, http, https

@dataclass
class LatencyMetrics:
    mean: float = 0.0
    std_dev: float = 0.0
    p95: float = 0.0
    p99: float = 0.0
    jitter: float = 0.0
    loss_rate: float = 0.0
    samples: List[float] = field(default_factory=list)

@dataclass
class ProfilerReport:
    timestamp: str
    source_node: str
    results: Dict[str, LatencyMetrics]

# --- Profiler Logic ---

class LatencyProfiler:
    def __init__(self, services: List[ServiceEndpoint], count: int = 10, interval: float = 0.2):
        self.services = services
        self.count = count
        self.interval = interval
        self.hostname = socket.gethostname()

    async def _probe_tcp(self, endpoint: ServiceEndpoint) -> Optional[float]:
        """Measures TCP handshake latency."""
        start = time.perf_counter()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(endpoint.host, endpoint.port), 
                timeout=2.0
            )
            writer.close()
            await writer.wait_closed()
            return (time.perf_counter() - start) * 1000  # ms
        except Exception:
            return None

    def _calculate_jitter(self, samples: List[float]) -> float:
        """Calculates jitter based on RFC 3550 (Interarrival Jitter)."""
        if len(samples) < 2:
            return 0.0
        
        jitter = 0.0
        for i in range(1, len(samples)):
            diff = abs(samples[i] - samples[i-1])
            jitter += (diff - jitter) / 16
        return jitter

    async def profile_service(self, endpoint: ServiceEndpoint) -> LatencyMetrics:
        """Collects multiple samples for a specific service."""
        latencies = []
        failures = 0

        for _ in range(self.count):
            res = await self._probe_tcp(endpoint)
            if res is not None:
                latencies.append(res)
            else:
                failures += 1
            await asyncio.sleep(self.interval)

        if not latencies:
            return LatencyMetrics(loss_rate=100.0)

        sorted_lats = sorted(latencies)
        return LatencyMetrics(
            mean=statistics.mean(latencies),
            std_dev=statistics.stdev(latencies) if len(latencies) > 1 else 0.0,
            p95=sorted_lats[int(len(sorted_lats) * 0.95)],
            p99=sorted_lats[int(len(sorted_lats) * 0.99)],
            jitter=self._calculate_jitter(latencies),
            loss_rate=(failures / self.count) * 100,
            samples=latencies
        )

    async def run(self) -> ProfilerReport:
        tasks = {s.name: self.profile_service(s) for s in self.services}
        results = await asyncio.gather(*tasks.values())
        
        report_data = {name: res for name, res in zip(tasks.keys(), results)}
        return ProfilerReport(
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            source_node=self.hostname,
            results=report_data
        )

# --- Visualizer ---

class HeatmapVisualizer:
    @staticmethod
    def get_color(ms: float) -> str:
        if ms < 20: return COLOR_GREEN
        if ms < 100: return COLOR_YELLOW
        return COLOR_RED

    @classmethod
    def render(cls, report: ProfilerReport):
        print(f"\n{COLOR_BOLD}Latency Matrix Profiler | Source: {report.source_node}{COLOR_RESET}")
        print(f"Timestamp: {report.timestamp}\n")

        # Header
        header = f"{'SERVICE':<20} | {'MEAN (ms)':<10} | {'P95 (ms)':<10} | {'JITTER':<10} | {'LOSS %':<8}"
        print(COLOR_CYAN + header + COLOR_RESET)
        print("-" * len(header))

        for name, metrics in report.results.items():
            if metrics.loss_rate == 100.0:
                print(f"{name:<20} | {COLOR_RED}{'TIMEOUT':<10}{COLOR_RESET} | {'-':<10} | {'-':<10} | {COLOR_RED}100.0{COLOR_RESET}")
                continue

            color = cls.get_color(metrics.mean)
            print(f"{name:<20} | "
                  f"{color}{metrics.mean:>9.2f}{COLOR_RESET}  | "
                  f"{metrics.p95:>9.2f}  | "
                  f"{metrics.jitter:>9.2f}  | "
                  f"{COLOR_RED if metrics.loss_rate > 0 else COLOR_GREEN}{metrics.loss_rate:>7.1f}{COLOR_RESET}")
        print("")

# --- Service Discovery Mock/Parser ---

def discover_services(manifest_path: Optional[str] = None) -> List[ServiceEndpoint]:
    """
    Parses a service manifest or environment variables.
    Expected JSON format: [{"name": "auth-svc", "host": "10.0.0.5", "port": 8080}, ...]
    """
    if manifest_path and os.path.exists(manifest_path):
        with open(manifest_path, 'r') as f:
            data = json.load(f)
            return [ServiceEndpoint(**item) for item in data]
    
    # Fallback to internal registry simulation or environment parsing
    # In production, this might call a K8s API or Consul
    return [
        ServiceEndpoint("self-loopback", "127.0.0.1", 22),
        ServiceEndpoint("gateway-api", "google.com", 443),
        ServiceEndpoint("database-cluster", "1.1.1.1", 53)
    ]

# --- Main CLI ---

async def main():
    parser = argparse.ArgumentParser(description="Inter-Service Latency & Jitter Profiler")
    parser.add_argument("--manifest", help="Path to service registry JSON")
    parser.add_argument("--count", type=int, default=10, help="Number of probes per service")
    parser.add_argument("--interval", type=float, default=0.2, help="Interval between probes (seconds)")
    parser.add_argument("--continuous", action="store_true", help="Run in continuous mode")
    parser.add_argument("--export", help="Path to export JSON results")
    
    args = parser.parse_args()

    services = discover_services(args.manifest)
    profiler = LatencyProfiler(services, count=args.count, interval=args.interval)

    try:
        while True:
            report = await profiler.run()
            HeatmapVisualizer.render(report)

            if args.export:
                # Cleanup for JSON serialization
                export_data = asdict(report)
                with open(args.export, 'w') as f:
                    json.dump(export_data, f, indent=2)

            if not args.continuous:
                break
            
            print(f"{COLOR_CYAN}Waiting for next snapshot... (Ctrl+C to stop){COLOR_RESET}")
            await asyncio.sleep(5)
    except KeyboardInterrupt:
        print("\nProfiling stopped by user.")

if __name__ == "__main__":
    # On Windows, SelectorEventLoop is required for certain network operations in 3.7/3.8
    if sys.platform == 'win32':
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    
    asyncio.run(main())