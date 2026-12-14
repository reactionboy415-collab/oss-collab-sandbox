import asyncio
import json
import os
import socket
import sys
import time
from dataclasses import dataclass, asdict
from enum import Enum
from typing import List, Dict, Any, Optional
from http.client import HTTPConnection, HTTPSConnection
from urllib.parse import urlparse

class Status(Enum):
    UP = "UP"
    DOWN = "DOWN"
    MISCONFIGURED = "MISCONFIGURED"
    UNKNOWN = "UNKNOWN"

class Protocol(Enum):
    HTTP = "http"
    HTTPS = "https"
    TCP = "tcp"
    GRPC = "grpc"

@dataclass
class ServiceEndpoint:
    name: str
    host: str
    port: int
    protocol: Protocol = Protocol.TCP
    path: str = "/"

@dataclass
class AuditResult:
    name: str
    endpoint: str
    dns_resolved: bool
    resolved_ip: Optional[str]
    reachable: bool
    latency_ms: float
    status: Status
    details: str

class ServiceDiscoveryMapper:
    """
    Aggregates service endpoints and performs multi-layer health reachability audits.
    Validates DNS resolution, transport layer connectivity, and protocol-specific health.
    """

    def __init__(self, timeout: float = 3.0):
        self.timeout = timeout
        self.results: List[AuditResult] = []

    def load_endpoints_from_env(self) -> List[ServiceEndpoint]:
        """
        Parses endpoints from the SERVICES_MANIFEST environment variable.
        Expected format: JSON array of objects with name, host, port, protocol.
        """
        manifest_raw = os.getenv("SERVICES_MANIFEST")
        if not manifest_raw:
            return []
        
        try:
            data = json.loads(manifest_raw)
            return [
                ServiceEndpoint(
                    name=item['name'],
                    host=item['host'],
                    port=int(item['port']),
                    protocol=Protocol(item.get('protocol', 'tcp').lower()),
                    path=item.get('path', '/')
                ) for item in data
            ]
        except (json.JSONDecodeError, KeyError, ValueError) as e:
            print(f"\033[91mError parsing SERVICES_MANIFEST: {e}\033[0m")
            return []

    async def check_dns(self, host: str) -> tuple[bool, Optional[str]]:
        """Validates that the hostname resolves to an IP address."""
        try:
            loop = asyncio.get_event_loop()
            addrinfo = await loop.getaddrinfo(host, None, family=socket.AF_INET)
            if addrinfo:
                return True, addrinfo[0][4][0]
            return False, None
        except socket.gaierror:
            return False, None

    async def probe_tcp(self, host: str, port: int) -> bool:
        """Performs a raw TCP hand-shake check."""
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), 
                timeout=self.timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return False

    def probe_http(self, host: str, port: int, protocol: Protocol, path: str) -> tuple[bool, str]:
        """Performs an HTTP(S) GET request to verify application layer health."""
        try:
            conn_class = HTTPSConnection if protocol == Protocol.HTTPS else HTTPConnection
            conn = conn_class(host, port, timeout=self.timeout)
            conn.request("GET", path)
            response = conn.getresponse()
            status_code = response.status
            conn.close()
            if 200 <= status_code < 400:
                return True, f"HTTP {status_code} OK"
            return False, f"HTTP {status_code} Failure"
        except Exception as e:
            return False, str(e)

    async def audit_endpoint(self, endpoint: ServiceEndpoint) -> AuditResult:
        """Executes the full diagnostic pipeline for a single endpoint."""
        start_time = time.perf_counter()
        
        dns_ok, resolved_ip = await self.check_dns(endpoint.host)
        if not dns_ok:
            return AuditResult(
                name=endpoint.name, 
                endpoint=f"{endpoint.host}:{endpoint.port}",
                dns_resolved=False, 
                resolved_ip=None, 
                reachable=False,
                latency_ms=0.0, 
                status=Status.MISCONFIGURED,
                details="DNS resolution failed"
            )

        reachable = await self.probe_tcp(endpoint.host, endpoint.port)
        latency = (time.perf_counter() - start_time) * 1000

        status = Status.UP if reachable else Status.DOWN
        details = "TCP connection established" if reachable else "TCP connection refused/timeout"

        if reachable and endpoint.protocol in [Protocol.HTTP, Protocol.HTTPS]:
            http_ok, http_msg = self.probe_http(endpoint.host, endpoint.port, endpoint.protocol, endpoint.path)
            if not http_ok:
                status = Status.MISCONFIGURED
            details = http_msg

        # gRPC uses HTTP/2; for this utility, we treat a successful TCP handshake on a gRPC port 
        # as basic reachability unless a specialized gRPC health probe is integrated.
        if reachable and endpoint.protocol == Protocol.GRPC:
            details = "gRPC port reachable (TCP check)"

        return AuditResult(
            name=endpoint.name,
            endpoint=f"{endpoint.protocol.value}://{endpoint.host}:{endpoint.port}",
            dns_resolved=True,
            resolved_ip=resolved_ip,
            reachable=reachable,
            latency_ms=round(latency, 2),
            status=status,
            details=details
        )

    async def run(self, endpoints: List[ServiceEndpoint]):
        """Runs concurrent audits on all registered endpoints."""
        tasks = [self.audit_endpoint(ep) for ep in endpoints]
        self.results = await asyncio.gather(*tasks)

    def print_matrix(self):
        """Outputs a color-coded status matrix to the terminal."""
        header = f"| {'Service Name':<20} | {'Endpoint':<35} | {'DNS':<5} | {'Latency':<10} | {'Status':<15} |"
        divider = "-" * len(header)
        print(divider)
        print(header)
        print(divider)

        for res in self.results:
            color = "\033[92m" if res.status == Status.UP else "\033[93m" if res.status == Status.MISCONFIGURED else "\033[91m"
            reset = "\033[0m"
            dns_str = "PASS" if res.dns_resolved else "FAIL"
            latency_str = f"{res.latency_ms}ms"
            print(f"| {res.name:<20} | {res.endpoint:<35} | {dns_str:<5} | {latency_str:<10} | {color}{res.status.value:<15}{reset} |")
        
        print(divider)

    def export_json(self, filename: str = "discovery_report.json"):
        """Exports the audit results to a JSON file for CI/CD integration."""
        report = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "summary": {
                "total": len(self.results),
                "up": len([r for r in self.results if r.status == Status.UP]),
                "down": len([r for r in self.results if r.status == Status.DOWN or r.status == Status.MISCONFIGURED])
            },
            "results": [asdict(r) for r in self.results]
        }
        with open(filename, "w") as f:
            json.dump(report, f, indent=4, default=str)
        print(f"Report exported to {filename}")

async def main():
    mapper = ServiceDiscoveryMapper()
    
    # Example fallback manifest if environment variable is missing
    endpoints = mapper.load_endpoints_from_env()
    if not endpoints:
        print("\033[94mINFO: No SERVICES_MANIFEST found. Loading local development defaults...\033[0m")
        endpoints = [
            ServiceEndpoint("local-dns", "localhost", 53, Protocol.TCP),
            ServiceEndpoint("api-gateway", "localhost", 8080, Protocol.HTTP),
            ServiceEndpoint("auth-service", "localhost", 50051, Protocol.GRPC),
            ServiceEndpoint("external-dns-check", "google.com", 80, Protocol.HTTP)
        ]

    print(f"Auditing {len(endpoints)} services...\n")
    await mapper.run(endpoints)
    mapper.print_matrix()
    mapper.export_json()

    # Exit with failure code if any critical services are down
    if any(res.status == Status.DOWN for res in mapper.results):
        sys.exit(1)

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(128 + 2)
