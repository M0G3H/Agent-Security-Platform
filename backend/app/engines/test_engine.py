from typing import Any

from .base import SecurityEngine
from .schemas import EngineResult


class TestEngine(SecurityEngine):
    name = "test"

    def run(
        self,
        target: str,
        options: dict[str, Any] | None = None,
    ) -> EngineResult:
        return EngineResult(
            engine=self.name,
            status="completed",
            findings=[],
            errors=[],
            metadata={
                "target": target,
                "test_mode": True,
            },
        )
