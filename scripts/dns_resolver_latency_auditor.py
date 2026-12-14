import argparse
import json
import socket
import statistics
import sys
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set

try:
    import dns.message
    import dns.query
    import dns.rdatatype
    import dns.resolver
except ImportError:
    print("Error: 'dnspython' package is required. Install it via 'pip install dnspython'.")
    sys.exit(1)

@dataclass
class ResolutionResult:
    latency_ms: float
    status: str
    answers: List[str] = field(default_factory=list)
    protocol: str = "UDP"
    truncated: bool = False

@dataclass
class MetricSummary:
    p50: float
    p95: float
    p99: float
    min: float
    max: float
    mean: float
    samples: int

class DNSAuditor:
    """
    Audits DNS resolution performance, cache consistency, and search path overhead.
    """

    def __init__(self, target_host: str, upstream_servers: List[str], samples: int = 20):
        self.target_host = target_host
        self.upstream_servers = upstream_servers
        self.samples = samples
        self.report: Dict[str, Any] = {
            "target": target_host,
            "config": {
                "samples": samples,
                "upstreams": upstream_servers
            },
            "metrics": {},
            "consistency": {},
            "search_path_overhead": {}
        }

    def _calculate_stats(self, latencies: List[float]) -> MetricSummary:
        if not latencies:
            return MetricSummary(0, 0, 0, 0, 0, 0, 0)
        
        sorted_l = sorted(latencies)
        count = len(sorted_l)
        
        return MetricSummary(
            p50=statistics.median(sorted_l),
            p95=statistics.quantiles(sorted_l, n=20)[18] if count >= 20 else sorted_l[-1],
            p99=statistics.quantiles(sorted_l, n=100)[98] if count >= 100 else sorted_l[-1],
            min=min(sorted_l),
            max=max(sorted_l),
            mean=statistics.mean(sorted_l),
            samples=count
        )

    def benchmark_system_resolver(self, rdtype: str = "A") -> MetricSummary:
        """Measures latency using the OS default stub resolver."""
        latencies = []
        qtype = dns.rdatatype.from_text(rdtype)
        
        for _ in range(self.samples):
            start = time.perf_counter_ns()
            try:
                dns.resolver.resolve(self.target_host, qtype)
                end = time.perf_counter_ns()
                latencies.append((end - start) / 1_000_000.0)
            except Exception:
                continue
        
        return self._calculate_stats(latencies)

    def benchmark_direct_queries(self, server: str, rdtype: str = "A", use_tcp: bool = False) -> MetricSummary:
        """Measures latency by querying a specific nameserver directly (bypassing local cache)."""
        latencies = []
        qtype = dns.rdatatype.from_text(rdtype)
        query = dns.message.make_query(self.target_host, qtype)
        
        for _ in range(self.samples):
            start = time.perf_counter_ns()
            try:
                if use_tcp:
                    dns.query.tcp(query, server, timeout=2.0)
                else:
                    dns.query.udp(query, server, timeout=2.0)
                end = time.perf_counter_ns()
                latencies.append((end - start) / 1_000_000.0)
            except Exception:
                continue
                
        return self._calculate_stats(latencies)

    def check_consistency(self) -> Dict[str, Any]:
        """Compares local resolver records against upstream authoritative/recursive servers."""
        try:
            local_res = dns.resolver.resolve(self.target_host, "A")
            local_ips = sorted([r.to_text() for r in local_res])
        except Exception as e:
            return {"error": f"Failed local resolution: {str(e)}"}

        upstream_results = {}
        for server in self.upstream_servers:
            try:
                q = dns.message.make_query(self.target_host, "A")
                response = dns.query.udp(q, server, timeout=2.0)
                ips = sorted([rr.to_text() for answer in response.answer for rr in answer])
                upstream_results[server] = {
                    "ips": ips,
                    "consistent": ips == local_ips
                }
            except Exception as e:
                upstream_results[server] = {"error": str(e)}

        return {
            "local_ips": local_ips,
            "upstreams": upstream_results,
            "globally_consistent": all(v.get("consistent", False) for v in upstream_results.values())
        }

    def audit_search_path(self) -> Dict[str, float]:
        """Estimates overhead of /etc/resolv.conf search domains."""
        resolver = dns.resolver.Resolver()
        search_domains = resolver.search
        if not search_domains:
            return {"overhead_ms": 0.0, "search_domains_count": 0}

        # Measure a non-existent name to force search path traversal
        bogus_name = f"internal-audit-probe-{int(time.time())}.local"
        latencies = []
        for _ in range(5):
            start = time.perf_counter_ns()
            try:
                dns.resolver.resolve(bogus_name, "A")
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                pass
            end = time.perf_counter_ns()
            latencies.append((end - start) / 1_000_000.0)

        return {
            "nxdomain_traversal_avg_ms": statistics.mean(latencies) if latencies else 0,
            "search_domains": [str(s) for s in search_domains]
        }

    def check_truncation(self) -> Dict[str, Any]:
        """Checks if responses are truncated (requiring TCP fallback)."""
        q = dns.message.make_query(self.target_host, "A")
        server = self.upstream_servers[0] if self.upstream_servers else "8.8.8.8"
        try:
            response = dns.query.udp(q, server, timeout=2.0)
            return {
                "truncated": bool(response.flags & dns.flags.TC),
                "response_size_bytes": len(response.to_wire())
            }
        except Exception as e:
            return {"error": str(e)}

    def run(self):
        print(f"[*] Auditing DNS performance for: {self.target_host}")
        
        # 1. Benchmarks
        self.report["metrics"]["system_resolver_a"] = asdict(self.benchmark_system_resolver("A"))
        self.report["metrics"]["system_resolver_aaaa"] = asdict(self.benchmark_system_resolver("AAAA"))
        
        if self.upstream_servers:
            primary_upstream = self.upstream_servers[0]
            self.report["metrics"]["direct_upstream_a"] = asdict(self.benchmark_direct_queries(primary_upstream, "A"))
            self.report["metrics"]["direct_upstream_tcp_a"] = asdict(self.benchmark_direct_queries(primary_upstream, "A", use_tcp=True))

        # 2. Consistency
        self.report["consistency"] = self.check_consistency()

        # 3. Search Path
        self.report["search_path_overhead"] = self.audit_search_path()

        # 4. Truncation
        self.report["transport"] = self.check_truncation()

        return self.report

def main():
    parser = argparse.ArgumentParser(description="DNS Resolution Latency & Cache Consistency Auditor")
    parser.add_argument("target", help="The hostname to audit (e.g. google.com)")
    parser.add_argument("--upstreams", nargs="+", default=["8.8.8.8", "1.1.1.1"], help="Upstream DNS servers for consistency checks")
    parser.add_argument("--samples", type=int, default=20, help="Number of samples for latency calculation")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")

    args = parser.parse_args()

    auditor = DNSAuditor(args.target, args.upstreams, args.samples)
    results = auditor.run()

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print("\n--- DNS Audit Report ---")
        print(f"Target: {results['target']}")
        sys_a = results['metrics']['system_resolver_a']
        print(f"System Resolver (A) - P95: {sys_a['p95']:.2f}ms, P99: {sys_a['p99']:.2f}ms")
        
        consistency = results['consistency']
        status = "PASS" if consistency.get("globally_consistent") else "FAIL"
        print(f"Cache Consistency: {status}")
        
        if not consistency.get("globally_consistent"):
            print(f"  Local IPs: {consistency.get('local_ips')}")
            for s, res in consistency.get("upstreams", {}).items():
                if not res.get("consistent", True):
                    print(f"  Mismatch at {s}: {res.get('ips')}")

        search = results['search_path_overhead']
        print(f"Search Path Overhead (NXDOMAIN probe): {search.get('nxdomain_traversal_avg_ms', 0):.2f}ms")

if __name__ == "__main__":
    main()
