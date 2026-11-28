from typing import Callable

from ..repositories import claim_next_test_job, claim_job_by_id
from .job_service import JobExecutionService
from .schemas import EngineResult


class JobWorker:
    """Process one atomically claimed job per invocation."""

    def __init__(
        self,
        service: JobExecutionService,
        claim_job: Callable[[], dict | None] = claim_next_test_job,
        claim_specific_job: Callable[[str], dict | None] = claim_job_by_id,
    ) -> None:
        self.service = service
        self.claim_job = claim_job
        self.claim_specific_job = claim_specific_job

    def _execute_claimed_job(self, job: dict) -> EngineResult:
        try:
            return self.service.execute(
                job["id"],
                already_running=True,
                actor="worker",
            )
        except Exception as exc:
            try:
                self.service.update_job_status(
                    job["id"],
                    "failed",
                    actor="worker",
                )
            except Exception:
                pass

            return EngineResult(
                engine=job.get("job_type", "unknown"),
                status="failed",
                errors=[
                    f"Worker execution failed: {type(exc).__name__}: {exc}"
                ],
                metadata={"job_id": job["id"]},
            )

    def run_once(self) -> EngineResult | None:
        job = self.claim_job()

        if job is None:
            return None

        return self._execute_claimed_job(job)

    def run_job(self, job_id: str) -> EngineResult | None:
        """Execute only the specified queued job; never fall back to the queue."""
        job = self.claim_specific_job(job_id)

        if job is None:
            return None

        return self._execute_claimed_job(job)
