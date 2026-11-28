from fastapi import APIRouter, Depends, HTTPException

from ..repositories import (
    create_findings,
    get_job,
    update_job_status,
)
from . import engine_runner
from .job_service import JobExecutionService
from .schemas import EngineResult

router = APIRouter(
    prefix="/api/v1/jobs",
    tags=["jobs"],
)

service = JobExecutionService(
    runner=engine_runner,
    get_job=get_job,
    update_job_status=update_job_status,
    create_findings=create_findings,
)


@router.post("/{job_id}/execute", response_model=EngineResult)
def execute_job(job_id: str) -> EngineResult:
    try:
        return service.execute(job_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
