from abc import ABC, abstractmethod
from typing import Any

from .schemas import EngineResult


class SecurityEngine(ABC):
    name: str

    @abstractmethod
    def run(self, target: str, options: dict[str, Any] | None = None) -> EngineResult:
        """Execute the engine against the supplied target."""
        raise NotImplementedError
