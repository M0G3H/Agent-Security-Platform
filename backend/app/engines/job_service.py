from typing import Any, Callable

from .runner import EngineRunner
from .schemas import EngineResult


class JobExecutionService:
    """Execute explicitly supported jobs and persist their results."""

    def __init__(
        self,
        runner: EngineRunner,
        get_job: Callable[[str], dict | None],
        update_job_status: Callable[..., dict | None],
        create_findings: Callable[[str, list[dict]], int],
    ) -> None:
        self.runner = runner
        self.get_job = get_job
        self.update_job_status = update_job_status
        self.create_findings = create_findings

    def execute(
        self,
        job_id: str,
        *,
        already_running: bool = False,
        actor: str = "system",
    ) -> EngineResult:
        job = self.get_job(job_id)

        if job is None:
            raise LookupError(f"Job not found: {job_id}")

        supported_job_types = {
            "test",
            "mcp_scan",
            "cisco_mcp_scan",
        }
        job_type = job["job_type"]

        if job_type not in supported_job_types:
            raise ValueError(
                f"Job type is not enabled for execution: {job_type}"
            )

        if already_running:
            if job["status"] != "running":
                raise ValueError(
                    f"Claimed job must be running; current status: "
                    f"{job['status']}"
                )
        else:
            if job["status"] != "queued":
                raise ValueError(
                    f"Job must be queued; current status: {job['status']}"
                )

            running_job = self.update_job_status(job_id, "running", actor=actor)
            if running_job is None:
                raise LookupError(f"Job not found: {job_id}")

        result = self.runner.run(
            engine_name=job_type,
            target=job["target"],
        )

        if result.status != "completed":
            self.update_job_status(job_id, "failed", actor=actor)
            return result

        try:
            finding_records: list[dict[str, Any]] = [
                finding.model_dump()
                for finding in result.findings
            ]

            self.create_findings(job_id, finding_records)
            self.update_job_status(job_id, "completed", actor=actor)
            return result

        except Exception as exc:
            try:
                self.update_job_status(job_id, "failed", actor=actor)
            except Exception:
                pass

            return EngineResult(
                engine=result.engine,
                status="failed",
                findings=result.findings,
                errors=[
                    *result.errors,
                    f"Result persistence failed: {type(exc).__name__}: {exc}",
                ],
                metadata=result.metadata,
            )
