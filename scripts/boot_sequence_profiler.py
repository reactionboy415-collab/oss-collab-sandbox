"""
Boot-Sequence & Dependency Chain Profiler for Collaborative Sandbox Environments.

This utility measures, analyzes, and visualizes the startup lifecycle of sandbox services.
It identifies the critical path, detects serialization bottlenecks, and generates
Mermaid.js Gantt charts to aid in reducing 'Time-to-Code'.
"""

import json
import argparse
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Set, Optional, Tuple
import statistics

@dataclass
class ServiceMetric:
    name: str
    start_time: float  # Seconds from epoch or relative 0
    end_time: float
    dependencies: List[str] = field(default_factory=list)
    historical_mean: Optional[float] = None

    @property
    def duration(self) -> float:
        return self.end_time - self.start_time

class BootProfiler:
    def __init__(self):
        self.services: Dict[str, ServiceMetric] = {}

    def add_service(self, metric: ServiceMetric):
        self.services[metric.name] = metric

    def calculate_critical_path(self) -> Tuple[List[str], float]:
        """
        Identifies the longest sequence of dependent tasks using a DAG approach.
        Returns a list of service names and the total duration.
        """
        memo: Dict[str, Tuple[List[str], float]] = {}

        def get_path_from(name: str) -> Tuple[List[str], float]:
            if name in memo:
                return memo[name]

            service = self.services[name]
            max_sub_path = []
            max_sub_duration = 0.0

            # Find the longest path among dependencies
            for dep in service.dependencies:
                if dep in self.services:
                    path, dur = get_path_from(dep)
                    if dur > max_sub_duration:
                        max_sub_duration = dur
                        max_sub_path = path

            current_path = max_sub_path + [name]
            current_total = max_sub_duration + service.duration
            memo[name] = (current_path, current_total)
            return memo[name]

        critical_path = []
        max_duration = 0.0

        for name in self.services:
            path, dur = get_path_from(name)
            if dur > max_duration:
                max_duration = dur
                critical_path = path

        return critical_path, max_duration

    def detect_parallelization_opportunities(self) -> List[Dict]:
        """
        Flags services that share dependencies and start sequentially but could start concurrently.
        """
        opportunities = []
        # Group services by their dependency set
        groups: Dict[str, List[ServiceMetric]] = {}
        for service in self.services.values():
            dep_key = ",".join(sorted(service.dependencies))
            groups.setdefault(dep_key, []).append(service)

        for dep_key, members in groups.items():
            if len(members) > 1:
                # Sort by start time
                sorted_members = sorted(members, key=lambda x: x.start_time)
                # Check for overlap
                for i in range(len(sorted_members) - 1):
                    s1, s2 = sorted_members[i], sorted_members[i+1]
                    if s2.start_time >= s1.end_time:
                        opportunities.append({
                            "services": [s1.name, s2.name],
                            "dependency_block": dep_key or "None",
                            "potential_gain": min(s1.duration, s2.duration)
                        })
        return opportunities

    def identify_laggards(self, threshold_sigma: float = 2.0) -> List[Dict]:
        """
        Identifies services exceeding their historical mean startup time.
        """
        laggards = []
        for service in self.services.values():
            if service.historical_mean and service.duration > service.historical_mean * 1.2: # 20% regression
                laggards.append({
                    "name": service.name,
                    "actual": service.duration,
                    "expected": service.historical_mean,
                    "overhead": service.duration - service.historical_mean
                })
        return laggards

    def generate_mermaid_gantt(self) -> str:
        """
        Outputs a Mermaid.js compatible Gantt chart string.
        """
        lines = ["gantt", "    title Sandbox Boot Sequence", "    dateFormat  X", "    axisFormat %s", "    section Services"]
        
        min_start = min(s.start_time for s in self.services.values()) if self.services else 0

        for name, s in self.services.items():
            # Mermaid Gantt syntax: name : [tag], start, end
            start_rel = int(s.start_time - min_start)
            end_rel = int(s.end_time - min_start)
            lines.append(f"    {name} : {start_rel}, {end_rel}")

        return "\n".join(lines)

def main():
    parser = argparse.ArgumentParser(description="Profile Sandbox Boot Sequence")
    parser.add_argument("--input", type=str, help="Path to JSON metrics file")
    parser.add_argument("--export-mermaid", action="store_true", help="Print Mermaid.js Gantt chart")
    args = parser.parse_args()

    profiler = BootProfiler()

    # Example / Load Data
    if args.input:
        with open(args.input, 'r') as f:
            data = json.load(f)
            for item in data:
                profiler.add_service(ServiceMetric(**item))
    else:
        # Sample data for demonstration
        profiler.add_service(ServiceMetric("network-bridge", 0, 2, [], 1.5))
        profiler.add_service(ServiceMetric("db-engine", 2, 8, ["network-bridge"], 5.0))
        profiler.add_service(ServiceMetric("redis-cache", 2, 4, ["network-bridge"], 2.0))
        profiler.add_service(ServiceMetric("api-gateway", 8, 12, ["db-engine", "redis-cache"], 3.5))
        profiler.add_service(ServiceMetric("auth-service", 12, 15, ["api-gateway"], 2.5))
        profiler.add_service(ServiceMetric("worker-pool", 8, 14, ["db-engine"], 6.0))

    # Analysis
    path, duration = profiler.calculate_critical_path()
    laggards = profiler.identify_laggards()
    opps = profiler.detect_parallelization_opportunities()

    print("--- Boot Analysis Report ---")
    print(f"Critical Path: {' -> '.join(path)}")
    print(f"Total Boot Duration: {duration}s")
    
    if laggards:
        print("\n[!] Laggards Detected:")
        for l in laggards:
            print(f"  - {l['name']}: {l['actual']}s (Expected {l['expected']}s)")

    if opps:
        print("\n[+] Parallelization Opportunities:")
        for o in opps:
            print(f"  - {o['services']} could be parallelized (blocked on: {o['dependency_block']})")

    if args.export_mermaid:
        print("\n--- Mermaid Gantt Chart ---")
        print(profiler.generate_mermaid_gantt())

if __name__ == "__main__":
    main()
",
  "commit_subject": "feat: add boot-sequence profiler for sandbox startup optimization"
}