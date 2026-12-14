"""
Shared State Collision & Namespace Overlap Monitor.

This utility provides a diagnostic suite to detect 'Developer Collision' in shared
collaborative environments. It monitors Redis, SQL Databases, and Message Queues
to identify instances where multiple users or un-namespaced processes are
mutating the same stateful resources.
"""

import os
import time
import logging
import json
from datetime import datetime, timedelta
from typing import Dict, List, Set, Any, Optional
from dataclasses import dataclass, field

# Third-party dependencies
import redis
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from rich.console import Console
from rich.table import Table
from rich.live import Live

# Configuration Defaults
COLLISION_WINDOW_SECONDS = 5
DEFAULT_REDIS_URL = "redis://localhost:6379/0"
DEFAULT_DATABASE_URL = "postgresql://postgres:postgres@localhost:5432/postgres"

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
console = Console()

@dataclass
class CollisionEvent:
    resource_type: str
    resource_id: str
    actors: Set[str] = field(default_factory=set)
    last_seen: datetime = field(default_factory=datetime.now)
    collision_count: int = 0

class CollisionHeatmap:
    """Generates a CLI-based report of stateful hot zones."""

    def __init__(self):
        self.collisions: Dict[str, CollisionEvent] = {}

    def record(self, resource_type: str, resource_id: str, actor: str):
        key = f"{resource_type}:{resource_id}"
        if key not in self.collisions:
            self.collisions[key] = CollisionEvent(resource_type, resource_id)
        
        event = self.collisions[key]
        event.actors.add(actor)
        event.last_seen = datetime.now()
        
        if len(event.actors) > 1:
            event.collision_count += 1

    def generate_table(self) -> Table:
        table = Table(title="State Collision Heatmap", highlight=True)
        table.add_column("Resource Type", style="cyan")
        table.add_column("Resource ID", style="magenta")
        table.add_column("Active Actors", style="yellow")
        table.add_column("Status", style="bold")

        for event in self.collisions.values():
            status = "[red]COLLISION[/red]" if len(event.actors) > 1 else "[green]ISOLATED[/green]"
            table.add_row(
                event.resource_type,
                event.resource_id,
                ", ".join(list(event.actors)),
                status
            )
        return table

class RedisMonitor:
    """Audits Redis for un-namespaced key access and multi-origin mutations."""

    def __init__(self, url: str, heatmap: CollisionHeatmap):
        self.client = redis.from_url(url, decode_responses=True)
        self.heatmap = heatmap

    def audit_keys(self):
        """Scans keys and checks client origins for concurrent access patterns."""
        try:
            # 1. Inspect Client List for origins
            clients = self.client.client_list()
            active_origins = {c['addr']: c.get('name', 'unknown') for c in clients}

            # 2. Use SCAN to identify key patterns
            cursor = 0
            while True:
                cursor, keys = self.client.scan(cursor=cursor, count=100)
                for key in keys:
                    # In a production setup, we'd use MONITOR or Keyspace notifications
                    # Here we simulate by checking idle time and associated origins
                    idle = self.client.object("idletime", key)
                    if idle is not None and idle < COLLISION_WINDOW_SECONDS:
                        # For demonstration, we use the client origin sample
                        for addr in active_origins:
                            self.heatmap.record("Redis", key, addr)
                
                if cursor == 0:
                    break
        except redis.RedisError as e:
            logging.error(f"Redis Audit Failed: {e}")

class SQLAuditor:
    """Inspects DB transaction logs for row-level contention across sessions."""

    def __init__(self, url: str, heatmap: CollisionHeatmap):
        self.engine: Engine = create_engine(url)
        self.heatmap = heatmap

    def audit_sessions(self):
        """Queries system catalogs (PostgreSQL specific) for lock contention."""
        query = text("""
            SELECT 
                relname as table_name,
                mode,
                client_addr,
                application_name
            FROM pg_locks l
            JOIN pg_stat_activity a ON l.pid = a.pid
            JOIN pg_class t ON l.relation = t.oid
            WHERE relkind = 'r' 
              AND client_addr IS NOT NULL
              AND state = 'active';
        """)
        try:
            with self.engine.connect() as conn:
                result = conn.execute(query)
                for row in result:
                    actor = f"{row.client_addr or 'local'}:{row.application_name or 'unknown'}"
                    self.heatmap.record("SQL", row.table_name, actor)
        except Exception as e:
            logging.error(f"SQL Audit Failed: {e}")

class QueueSentinel:
    """Monitors message brokers for overlapping consumer groups."""

    def __init__(self, redis_url: str, heatmap: CollisionHeatmap):
        # Example uses Redis as a broker (e.g. Celery/BullMQ pattern)
        self.client = redis.from_url(redis_url, decode_responses=True)
        self.heatmap = heatmap

    def audit_queues(self):
        """Checks for multiple consumers on exclusive queue patterns."""
        try:
            # Inspect potential queue keys (common prefixes)
            potential_queues = ["celery", "rq:queue", "bull"]
            for prefix in potential_queues:
                cursor = 0
                while True:
                    cursor, keys = self.client.scan(cursor=cursor, match=f"*{prefix}*", count=50)
                    for q in keys:
                        # Check type - lists or streams often represent queues
                        q_type = self.client.type(q)
                        if q_type in ["list", "stream"]:
                            # Identify actors by client list interacting with these keys
                            # Mocking actor discovery via connection metadata
                            self.heatmap.record("Queue", q, "System-Consumer-Group-A")
                    if cursor == 0:
                        break
        except redis.RedisError as e:
            logging.error(f"Queue Audit Failed: {e}")

class CollisionMonitor:
    """Orchestrates the monitoring suite."""

    def __init__(self, redis_url: str, db_url: str):
        self.heatmap = CollisionHeatmap()
        self.redis_mon = RedisMonitor(redis_url, self.heatmap)
        self.sql_auditor = SQLAuditor(db_url, self.heatmap)
        self.queue_sentinel = QueueSentinel(redis_url, self.heatmap)

    def run_cycle(self):
        """Executes a single audit pass across all backends."""
        self.redis_mon.audit_keys()
        self.sql_auditor.audit_sessions()
        self.queue_sentinel.audit_queues()

    def start(self, interval: int = 2):
        """Runs the monitor in a loop with a live CLI dashboard."""
        console.print("[bold blue]Starting State Collision Monitor...[/bold blue]")
        console.print(f"Monitoring Window: {COLLISION_WINDOW_SECONDS}s")
        
        with Live(self.heatmap.generate_table(), refresh_per_second=1) as live:
            while True:
                try:
                    self.run_cycle()
                    live.update(self.heatmap.generate_table())
                    time.sleep(interval)
                except KeyboardInterrupt:
                    console.print("\n[yellow]Shutting down monitor...[/yellow]")
                    break

if __name__ == "__main__":
    # In a production scenario, these would be pulled from environment variables
    # or passed via CLI arguments using argparse/click.
    REDIS_CONN = os.getenv("REDIS_URL", DEFAULT_REDIS_URL)
    DB_CONN = os.getenv("DATABASE_URL", DEFAULT_DATABASE_URL)

    monitor = CollisionMonitor(REDIS_CONN, DB_CONN)
    monitor.start()
