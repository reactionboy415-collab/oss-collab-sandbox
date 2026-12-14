import asyncio
import logging
import signal
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Third-party dependencies expected in the environment
try:
    from dnslib import A, DNSHeader, DNSRecord, QTYPE, RR
    from dnslib.server import DNSServer, DNSHandler, BaseResolver
except ImportError:
    print("Error: 'dnslib' is required. Install it via 'pip install dnslib'.")
    sys.exit(1)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("mesh-proxy")

@dataclass
class ServiceRoute:
    """Defines the routing logic for a specific service in the mesh."""
    name: str
    remote_host: str
    remote_port: int
    local_port: int
    is_local: bool = False  # If True, traffic is routed to a local dev server instead of remote

class MeshResolver(BaseResolver):
    """
    DNS Resolver that intercepts .sandbox queries and points them to local loopback IPs.
    """
    def __init__(self, service_map: Dict[str, str]):
        self.service_map = service_map

    def resolve(self, request: DNSRecord, handler: DNSHandler) -> DNSRecord:
        reply = request.reply()
        qname = str(request.q.qname).rstrip('.')
        
        if qname in self.service_map:
            reply.add_answer(RR(
                qname, 
                QTYPE.A, 
                rdata=A(self.service_map[qname]),
                ttl=60
            ))
            logger.debug(f"Resolved {qname} to {self.service_map[qname]}")
        return reply

class TCPProxy:
    """
    Asynchronous TCP Proxy to tunnel traffic between local ports and the sandbox environment.
    """
    def __init__(self, listen_port: int, target_host: str, target_port: int):
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.server: Optional[asyncio.AbstractServer] = None

    async def _handle_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            remote_reader, remote_writer = await asyncio.open_connection(
                self.target_host, self.target_port
            )
        except Exception as e:
            logger.error(f"Failed to connect to remote {self.target_host}:{self.target_port}: {e}")
            writer.close()
            return

        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter):
            try:
                while not src.at_eof():
                    data = await src.read(4096)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
            except Exception:
                pass
            finally:
                dst.close()

        await asyncio.gather(
            pipe(reader, remote_writer),
            pipe(remote_reader, writer)
        )

    async def start(self) -> None:
        self.server = await asyncio.start_server(
            self._handle_connection, '127.0.0.1', self.listen_port
        )
        logger.info(f"Proxying 127.0.0.1:{self.listen_port} -> {self.target_host}:{self.target_port}")
        async with self.server:
            await self.server.serve_forever()

class MeshProxyTunnel:
    """
    Orchestrator for the Developer Mesh Tunnel.
    Manages DNS resolution and TCP proxying for sandbox services.
    """
    def __init__(self, routes: List[ServiceRoute], dns_port: int = 5353):
        self.routes = routes
        self.dns_port = dns_port
        self.proxies: List[TCPProxy] = []
        self.dns_server: Optional[DNSServer] = None
        self._stop_event = asyncio.Event()

    def _setup_dns(self) -> None:
        # Map service names (e.g. auth-service.sandbox) to localhost
        service_map = {f"{r.name}.sandbox": "127.0.0.1" for r in self.routes}
        resolver = MeshResolver(service_map)
        self.dns_server = DNSServer(resolver, port=self.dns_port, address="127.0.0.1")
        logger.info(f"DNS Server started on 127.0.0.1:{self.dns_port} intercepting .sandbox domains")

    async def start(self) -> None:
        self._setup_dns()
        self.dns_server.start_thread()

        tasks = []
        for route in self.routes:
            if not route.is_local:
                # Only proxy if the service isn't being run locally by the dev
                proxy = TCPProxy(route.local_port, route.remote_host, route.remote_port)
                tasks.append(proxy.start())
            else:
                logger.info(f"Service '{route.name}' is flagged as LOCAL. Skipping proxy, assuming dev is running it on {route.local_port}.")

        try:
            if tasks:
                await asyncio.gather(*tasks)
            else:
                await self._stop_event.wait()
        except asyncio.CancelledError:
            logger.info("Shutting down mesh tunnel...")
        finally:
            self.stop()

    def stop(self) -> None:
        if self.dns_server:
            self.dns_server.stop()
        logger.info("Mesh tunnel cleanup complete.")

async def main():
    # Example configuration: in production, this would be loaded from a config file or k8s context
    routes = [
        ServiceRoute(
            name="auth-service", 
            remote_host="internal-lb.sandbox.cluster.local", 
            remote_port=8080, 
            local_port=8080
        ),
        ServiceRoute(
            name="payment-service", 
            remote_host="payment.sandbox.cluster.local", 
            remote_port=9000, 
            local_port=9000,
            is_local=True  # Developer is running this service locally
        ),
        ServiceRoute(
            name="inventory-api", 
            remote_host="inventory.sandbox.cluster.local", 
            remote_port=50051, 
            local_port=50051
        )
    ]

    tunnel = MeshProxyTunnel(routes)

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, lambda: asyncio.create_task(shutdown(tunnel)))

    logger.info("Starting Transparent Developer Mesh Tunnel...")
    print("--- Mesh Tunnel Active ---")
    print("Resolution: *.sandbox -> 127.0.0.1")
    print("Routing instructions:")
    for r in routes:
        status = "LOCAL DEV" if r.is_local else f"PROXY -> {r.remote_host}:{r.remote_port}"
        print(f"  - {r.name}.sandbox:{r.local_port} [{status}]")
    print("--------------------------")

    await tunnel.start()

async def shutdown(tunnel: MeshProxyTunnel):
    tunnel.stop()
    tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    for t in tasks: t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    loop = asyncio.get_event_loop()
    loop.stop()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
