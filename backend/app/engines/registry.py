from .base import SecurityEngine


class EngineRegistry:
    def __init__(self) -> None:
        self._engines: dict[str, SecurityEngine] = {}

    def register(self, engine: SecurityEngine) -> None:
        name = engine.name.strip().lower()

        if not name:
            raise ValueError("Engine name cannot be empty")

        if name in self._engines:
            raise ValueError(f"Engine already registered: {name}")

        self._engines[name] = engine

    def get(self, name: str) -> SecurityEngine:
        normalized_name = name.strip().lower()

        if normalized_name not in self._engines:
            raise KeyError(f"Engine is not registered: {normalized_name}")

        return self._engines[normalized_name]

    def list_engines(self) -> list[str]:
        return sorted(self._engines.keys())
