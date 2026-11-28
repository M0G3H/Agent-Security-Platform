from datetime import datetime
from typing import Annotated, Literal
from pydantic import BaseModel, Field, StringConstraints

Severity = Literal["Critical", "High", "Medium", "Low", "Info"]
JobStatus = Literal["queued", "running", "completed", "failed", "cancelled"]


class HealthResponse(BaseModel):
    status: str
    application: str
    version: str


class DashboardMetrics(BaseModel):
    total_jobs: int = Field(ge=0)
    completed_jobs: int = Field(ge=0)
    failed_jobs: int = Field(ge=0)
    running_jobs: int = Field(ge=0)


class FindingSummary(BaseModel):
    id: str
    target: str
    source: str
    severity: Severity
    status: str
    detected_at: str


class ServiceStatus(BaseModel):
    name: str
    status: Literal["healthy", "degraded", "unavailable", "demo", "unknown", "running", "idle"]
    details: str | None = None


class DashboardResponse(BaseModel):
    metrics: DashboardMetrics
    recent_findings: list[FindingSummary]
    services: list[ServiceStatus]

NonEmptyString = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
    ),
]


class JobCreate(BaseModel):
    job_type: Literal[
        "test",
        "mcp_scan",
        "cisco_mcp_scan",
        "policy_check",
        "manual_test",
    ]
    target: Annotated[
        NonEmptyString,
        StringConstraints(max_length=2048),
    ]

class Job(BaseModel):
    id: str
    job_type: str
    target: str
    status: JobStatus
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error_message: str | None = None


class Finding(BaseModel):
    id: str
    job_id: str
    target: str
    source: str
    title: str
    description: str
    severity: Severity
    status: str = "open"
    evidence_ref: str | None = None
    detected_at: datetime
    evidence: dict = Field(default_factory=dict)
    metadata: dict = Field(default_factory=dict)

class PolicyEvaluationRequest(BaseModel):
    policy_name: Annotated[
        NonEmptyString,
        StringConstraints(max_length=128),
    ]
    action: Annotated[
        NonEmptyString,
        StringConstraints(max_length=128),
    ]
    target: Annotated[
        NonEmptyString,
        StringConstraints(max_length=2048),
    ]
    actor: Annotated[
        NonEmptyString,
        StringConstraints(max_length=128),
    ] = "api"
    context: dict = Field(default_factory=dict)

class PolicyEvaluation(BaseModel):
    id: str
    policy_name: str
    decision: Literal["allow", "deny", "warn"]
    target: str
    reason: str
    evaluated_at: datetime


class AuditEvent(BaseModel):
    id: str
    event_type: str
    actor: str
    target: str | None = None
    message: str
    created_at: datetime


class EvidenceItem(BaseModel):
    id: str
    job_id: str
    filename: str
    media_type: str
    size_bytes: int
    sha256: str
    created_at: datetime
    download_path: str | None = None

class JobStatusUpdate(BaseModel):
    status: Literal[
        "running",
        "completed",
        "failed",
        "cancelled",
    ]
