from .registry import EngineRegistry
from .runner import EngineRunner
from .test_engine import TestEngine
from .mcp_config_scanner import LocalMCPConfigScanner
from .cisco_mcp_scanner import CiscoMCPScanner

engine_registry = EngineRegistry()
engine_registry.register(TestEngine())
engine_registry.register(LocalMCPConfigScanner())
engine_registry.register(CiscoMCPScanner())

engine_runner = EngineRunner(engine_registry)

__all__ = [
    "EngineRegistry",
    "EngineRunner",
    "TestEngine",
    "LocalMCPConfigScanner",
    "CiscoMCPScanner",
    "engine_registry",
    "engine_runner",
]
