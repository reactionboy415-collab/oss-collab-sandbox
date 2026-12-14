import argparse
import json
import sys
from collections import deque, defaultdict
from pathlib import Path
from typing import Dict, List, Set, Optional, Tuple

try:
    import yaml
except ImportError:
    yaml = None


class DependencyGraph:
    """
    Represents a Directed Acyclic Graph (DAG) of service dependencies.
    """

    def __init__(self) -> None:
        # Adjacency list: service -> list of services that depend on it (downstream)
        self.downstream_adj: Dict[str, Set[str]] = defaultdict(set)
        # Adjacency list: service -> list of services it depends on (upstream)
        self.upstream_adj: Dict[str, Set[str]] = defaultdict(set)
        self.nodes: Set[str] = set()

    def add_dependency(self, service: str, dependency: str) -> None:
        """
        Adds an edge from dependency to service (dependency -> service).
        Meaning: 'service' depends on 'dependency'.
        """
        self.nodes.add(service)
        self.nodes.add(dependency)
        self.upstream_adj[service].add(dependency)
        self.downstream_adj[dependency].add(service)

    def get_blast_radius(self, start_node: str) -> Set[str]:
        """
        Performs a BFS to find all downstream services affected by a failure in start_node.
        """
        if start_node not in self.nodes:
            return set()

        affected = set()
        queue = deque([start_node])

        while queue:
            current = queue.popleft()
            for neighbor in self.downstream_adj[current]:
                if neighbor not in affected:
                    affected.add(neighbor)
                    queue.append(neighbor)
        return affected

    def get_critical_path_metrics(self) -> List[Tuple[str, int]]:
        """
        Identifies bottlenecks by calculating the in-degree (number of dependents) for each node.
        Returns a sorted list of (service_name, dependent_count).
        """
        metrics = [(node, len(self.downstream_adj[node])) for node in self.nodes]
        return sorted(metrics, key=lambda x: x[1], reverse=True)

    def to_mermaid(self) -> str:
        """Generates a Mermaid.js compatible graph definition."""
        lines = ["graph TD"]
        for service, deps in self.upstream_adj.items():
            for dep in deps:
                lines.append(f"    {dep} --> {service}")
        return "\n".join(lines)

    def to_dot(self) -> str:
        """Generates a Graphviz DOT compatible graph definition."""
        lines = ["digraph G {"]
        for service, deps in self.upstream_adj.items():
            for dep in deps:
                lines.append(f'    "{dep}" -> "{service}";')
        lines.append("}")
        return "\n".join(lines)


class DependencyScanner:
    """
    Parses local service manifests to build a dependency graph.
    Expected manifest format: { "name": "svc-a", "dependencies": ["svc-b"] }
    """

    def __init__(self, root_dir: str) -> None:
        self.root_path = Path(root_dir)

    def scan(self) -> DependencyGraph:
        graph = DependencyGraph()
        # Look for manifest.json or manifest.yaml in subdirectories
        manifest_patterns = ["**/manifest.json", "**/manifest.yaml", "**/manifest.yml"]

        for pattern in manifest_patterns:
            for manifest_path in self.root_path.glob(pattern):
                self._parse_manifest(manifest_path, graph)

        return graph

    def _parse_manifest(self, path: Path, graph: DependencyGraph) -> None:
        try:
            content = path.read_text()
            if path.suffix in (".yaml", ".yml"):
                if yaml is None:
                    print(f"Warning: Found YAML at {path} but 'pyyaml' is not installed. Skipping.", file=sys.stderr)
                    return
                data = yaml.safe_load(content)
            else:
                data = json.loads(content)

            service_name = data.get("name")
            dependencies = data.get("dependencies", [])

            if service_name:
                graph.nodes.add(service_name)
                for dep in dependencies:
                    graph.add_dependency(service_name, dep)
        except Exception as e:
            print(f"Error parsing {path}: {e}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Sandbox Service Blast Radius Analyzer")
    parser.add_argument("--path", default=".", help="Path to scan for service manifests")
    parser.add_argument("--analyze", help="Service name to perform blast radius analysis on")
    parser.add_argument("--format", choices=["mermaid", "dot", "text"], default="text", help="Output format")
    parser.add_argument("--bottlenecks", action="store_true", help="Highlight critical bottleneck services")

    args = parser.parse_args()

    scanner = DependencyScanner(args.path)
    graph = scanner.scan()

    if not graph.nodes:
        print("No services or dependencies found. Ensure manifests contain 'name' and 'dependencies'.")
        sys.exit(0)

    if args.bottlenecks:
        print("--- Critical Bottleneck Analysis (Highest Fan-out) ---")
        for service, count in graph.get_critical_path_metrics()[:5]:
            print(f"{service}: {count} direct dependents")
        print("")

    if args.analyze:
        affected = graph.get_blast_radius(args.analyze)
        print(f"--- Blast Radius Analysis for: {args.analyze} ---")
        print(f"Total impacted services: {len(affected)}")
        if affected:
            print(f"Impacted nodes: {', '.join(sorted(affected))}")
        print("")

    if args.format == "mermaid":
        print(graph.to_mermaid())
    elif args.format == "dot":
        print(graph.to_dot())
    elif args.format == "text" and not args.analyze and not args.bottlenecks:
        print(f"Graph contains {len(graph.nodes)} nodes.")
        for node in sorted(graph.nodes):
            deps = graph.upstream_adj.get(node, set())
            print(f"{node} depends on: {', '.join(deps) if deps else 'none'}")


if __name__ == "__main__":
    main()
