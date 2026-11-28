
from typing import Any

from .registry import EngineRegistry
from .schemas import EngineResult


class EngineRunner:
    def __init__(self, registry: EngineRegistry) -> None:
        self.registry = registry

    def run(
        self,
        engine_name: str,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> EngineResult:
        engine = self.registry.get(engine_name)

        try:
            return engine.run(target=target, options=options)
        except Exception as exc:
            return EngineResult(
                engine=engine.name,
                status="failed",
                findings=[],
                errors=[f"{type(exc).__name__}: {exc}"],
                metadata={"target": target},
            )

