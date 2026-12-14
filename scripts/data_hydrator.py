import abc
import argparse
import hashlib
import json
import logging
import random
import sys
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Union

try:
    import yaml
except ImportError:
    yaml = None

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("data-hydrator")


class AdapterType(Enum):
    REST = "rest"
    SQL = "sql"
    KV = "kv"


@dataclass
class EntityDefinition:
    name: str
    adapter: AdapterType
    count: int
    depends_on: List[str] = field(default_factory=list)
    config: Dict[str, Any] = field(default_factory=dict)
    schema: Dict[str, Any] = field(default_factory=dict)


class BaseAdapter(abc.ABC):
    """Base interface for data injection targets."""

    @abc.abstractmethod
    def inject(self, entity_name: str, data: Dict[str, Any]) -> str:
        """Injects data and returns a unique identifier for the created record."""
        pass

    @abc.abstractmethod
    def exists(self, entity_name: str, lookup_key: str, value: Any) -> bool:
        """Checks if a record already exists to maintain idempotency."""
        pass


class RestAdapter(BaseAdapter):
    """Mock REST adapter for demonstration. In production, this would use `requests`."""

    def inject(self, entity_name: str, data: Dict[str, Any]) -> str:
        endpoint = data.get("endpoint", f"/api/v1/{entity_name}")
        logger.info(f"[REST] POST {endpoint} | Data: {json.dumps(data)}")
        # Simulated ID generation
        return f"rest_{hashlib.md5(str(data).encode()).hexdigest()[:8]}"

    def exists(self, entity_name: str, lookup_key: str, value: Any) -> bool:
        return False  # Simplified for mock


class SqlAdapter(BaseAdapter):
    """Mock SQL adapter for demonstration. In production, this would use SQLAlchemy or similar."""

    def inject(self, entity_name: str, data: Dict[str, Any]) -> str:
        table = entity_name
        logger.info(f"[SQL] INSERT INTO {table} VALUES ({', '.join(map(str, data.values()))})")
        return f"sql_{random.randint(1000, 9999)}"

    def exists(self, entity_name: str, lookup_key: str, value: Any) -> bool:
        return False


class KvAdapter(BaseAdapter):
    """Mock KV adapter for demonstration. In production, this would use Redis or etcd."""

    def inject(self, entity_name: str, data: Dict[str, Any]) -> str:
        key = f"{entity_name}:{data.get('id', 'gen')}"
        logger.info(f"[KV] SET {key} -> {json.dumps(data)}")
        return key

    def exists(self, entity_name: str, lookup_key: str, value: Any) -> bool:
        return False


class DataSynthesizer:
    """Deterministic data generator using a specific seed."""

    def __init__(self, seed: Union[int, str]):
        self.rng = random.Random(seed)

    def synthesize(self, entity_name: str, index: int, context: Dict[str, List[str]]) -> Dict[str, Any]:
        """Generates a deterministic dictionary of data based on schema hints."""
        # Ensure index affects the output but remains deterministic per run
        self.rng.seed(f"{entity_name}_{index}")
        
        data = {
            "id_hash": hashlib.sha256(f"{entity_name}_{index}".encode()).hexdigest()[:12],
            "metadata": {"hydrated": True, "source": "deterministic-hydrator"},
            "timestamp": 1672531200 + index * 3600,  # Deterministic timeline
        }

        # Simple schema-based generation
        if "tenant" in entity_name:
            data["name"] = f"Tenant_{index}"
            data["tier"] = self.rng.choice(["free", "pro", "enterprise"])
        elif "user" in entity_name:
            data["username"] = f"user_{index}_{self.rng.getrandbits(16)}"
            data["email"] = f"{data['username']}@example.com"
            if "tenants" in context and context["tenants"]:
                data["tenant_id"] = self.rng.choice(context["tenants"])

        return data


class HydrationOrchestrator:
    """Orchestrates the dependency resolution and data injection process."""

    def __init__(self, profile_path: str):
        self.profile_path = profile_path
        self.entities: Dict[str, EntityDefinition] = {}
        self.registry: Dict[str, List[str]] = {}  # Stores created IDs per entity type
        self.adapters = {
            AdapterType.REST: RestAdapter(),
            AdapterType.SQL: SqlAdapter(),
            AdapterType.KV: KvAdapter(),
        }

    def _load_profile(self) -> int:
        if not yaml:
            raise ImportError("PyYAML is required to parse hydration profiles.")

        with open(self.profile_path, "r") as f:
            config = yaml.safe_load(f)

        seed = config.get("seed", 42)
        for item in config.get("entities", []):
            entity = EntityDefinition(
                name=item["name"],
                adapter=AdapterType(item["adapter"]),
                count=item.get("count", 1),
                depends_on=item.get("depends_on", []),
                config=item.get("config", {}),
                schema=item.get("schema", {}),
            )
            self.entities[entity.name] = entity
        
        return seed

    def _get_execution_order(self) -> List[str]:
        """Solves the Directed Acyclic Graph (DAG) for dependency injection order."""
        adj = {name: set(ent.depends_on) for name, ent in self.entities.items()}
        ordered = []
        visited = set()
        processing = set()

        def visit(n):
            if n in processing:
                raise ValueError(f"Circular dependency detected at {n}")
            if n not in visited:
                processing.add(n)
                for dep in adj.get(n, []):
                    if dep not in self.entities:
                        logger.warning(f"Dependency {dep} for {n} is not defined in profile.")
                        continue
                    visit(dep)
                processing.remove(n)
                visited.add(n)
                ordered.append(n)

        for name in self.entities:
            visit(name)
        return ordered

    def run(self):
        """Executes the hydration process."""
        seed = self._load_profile()
        synthesizer = DataSynthesizer(seed)
        execution_order = self._get_execution_order()

        logger.info(f"Starting hydration with seed: {seed}")
        logger.info(f"Execution order: {' -> '.join(execution_order)}")

        for entity_name in execution_order:
            entity_def = self.entities[entity_name]
            adapter = self.adapters[entity_def.adapter]
            self.registry[entity_name] = []

            logger.info(f"Hydrating {entity_def.count} records for entity: {entity_name}")

            for i in range(entity_def.count):
                # Check idempotency (Simplified logic: usually checking a unique business key)
                # For this tool, we assume fresh injection or adapter-level checks
                
                data = synthesizer.synthesize(entity_name, i, self.registry)
                try:
                    record_id = adapter.inject(entity_name, data)
                    self.registry[entity_name].append(record_id)
                except Exception as e:
                    logger.error(f"Failed to inject {entity_name} at index {i}: {e}")

        logger.info("Hydration complete.")


def main():
    parser = argparse.ArgumentParser(description="Deterministic Environment Hydrator")
    parser.add_argument(
        "--profile",
        "-p",
        required=True,
        help="Path to the YAML hydration profile.",
    )
    args = parser.parse_args()

    try:
        orchestrator = HydrationOrchestrator(args.profile)
        orchestrator.run()
    except Exception as e:
        logger.error(f"Hydration failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    # Example Profile for demonstration if run directly without arguments (internal testing)
    # seed: 12345
    # entities:
    #   - name: tenants
    #     adapter: sql
    #     count: 2
    #   - name: users
    #     adapter: rest
    #     count: 5
    #     depends_on: [tenants]
    main()
