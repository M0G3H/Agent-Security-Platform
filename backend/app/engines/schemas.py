from typing import Any, Literal

from pydantic import BaseModel, Field


EngineStatus = Literal[
    "queued",
    "running",
    "completed",
    "failed",
    "cancelled",
]


class EngineFinding(BaseModel):
    title: str = Field(min_length=1, max_length=500)
    description: str = ""
    severity: Literal[
        "Critical",
        "High",
        "Medium",
        "Low",
        "Info",
    ]
    target: str = Field(min_length=1, max_length=2048)
    source: str = Field(min_length=1, max_length=100)
    evidence: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class EngineResult(BaseModel):
    engine: str = Field(min_length=1, max_length=100)
    status: EngineStatus
    findings: list[EngineFinding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
