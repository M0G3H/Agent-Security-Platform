import pytest

from backend.app.engines.job_service import JobExecutionService
from backend.app.engines.schemas import EngineFinding, EngineResult


class FakeRunner:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def run(self, engine_name, target, options=None):
        self.calls.append((engine_name, target))
        return self.result


class FakeRepository:
    def __init__(self, job=None, persistence_error=None):
        self.job = job
        self.persistence_error = persistence_error
        self.statuses = []
        self.saved_findings = []

    def get_job(self, job_id):
        return self.job

    def update_status(self, job_id, status, actor="system"):
        self.statuses.append(status)
        return {"id": job_id, "status": status}

    def create_findings(self, job_id, findings):
        if self.persistence_error:
            raise self.persistence_error
        self.saved_findings.extend(findings)
        return len(findings)


def make_job(job_type="test"):
    return {
        "id": "JOB-TEST-1",
        "job_type": job_type,
        "target": "example.local",
        "status": "queued",
    }


def make_result(status="completed", findings=None):
    return EngineResult(
        engine="test",
        status=status,
        findings=findings or [],
        errors=["engine error"] if status == "failed" else [],
        metadata={"test_mode": True},
    )


def make_service(repo, result):
    runner = FakeRunner(result)
    service = JobExecutionService(
        runner=runner,
        get_job=repo.get_job,
        update_job_status=repo.update_status,
        create_findings=repo.create_findings,
    )
    return service, runner


def test_successful_test_job_completes():
    repo = FakeRepository(job=make_job())
    service, runner = make_service(repo, make_result())

    result = service.execute("JOB-TEST-1")

    assert result.status == "completed"
    assert runner.calls == [("test", "example.local")]
    assert repo.statuses == ["running", "completed"]


def test_findings_are_persisted():
    finding = EngineFinding(
        title="Test finding",
        description="Synthetic test result",
        severity="Low",
        target="example.local",
        source="test",
    )
    repo = FakeRepository(job=make_job())
    service, _ = make_service(
        repo,
        make_result(findings=[finding]),
    )

    result = service.execute("JOB-TEST-1")

    assert result.status == "completed"
    assert len(repo.saved_findings) == 1
    assert repo.saved_findings[0]["title"] == "Test finding"
    assert repo.saved_findings[0]["severity"] == "Low"


def test_engine_failure_marks_job_failed():
    repo = FakeRepository(job=make_job())
    service, _ = make_service(repo, make_result(status="failed"))

    result = service.execute("JOB-TEST-1")

    assert result.status == "failed"
    assert repo.statuses == ["running", "failed"]


def test_non_test_job_is_not_executed():
    repo = FakeRepository(job=make_job("policy_check"))
    service, runner = make_service(repo, make_result())

    with pytest.raises(ValueError, match="not enabled"):
        service.execute("JOB-TEST-1")

    assert runner.calls == []
    assert repo.statuses == []


def test_missing_job_is_rejected():
    repo = FakeRepository(job=None)
    service, runner = make_service(repo, make_result())

    with pytest.raises(LookupError, match="Job not found"):
        service.execute("JOB-MISSING")

    assert runner.calls == []
    assert repo.statuses == []


def test_persistence_failure_marks_job_failed():
    repo = FakeRepository(
        job=make_job(),
        persistence_error=RuntimeError("database unavailable"),
    )
    service, _ = make_service(repo, make_result())

    result = service.execute("JOB-TEST-1")

    assert result.status == "failed"
    assert any("Result persistence failed" in e for e in result.errors)
    assert repo.statuses == ["running", "failed"]



def test_already_running_job_must_have_running_status():
    repo = FakeRepository(job={**make_job(), "status": "queued"})
    service, runner = make_service(repo, make_result())

    with pytest.raises(ValueError, match="must be running"):
        service.execute("JOB-TEST-1", already_running=True)

    assert runner.calls == []
    assert repo.statuses == []


def test_non_queued_job_cannot_be_executed_again():
    repo = FakeRepository(job={**make_job(), "status": "completed"})
    service, runner = make_service(repo, make_result())

    with pytest.raises(ValueError, match="must be queued"):
        service.execute("JOB-TEST-1")

    assert runner.calls == []
    assert repo.statuses == []

def test_cisco_mcp_job_dispatches_to_cisco_engine():
    repo = FakeRepository(job=make_job("cisco_mcp_scan"))
    service, runner = make_service(repo, make_result())

    result = service.execute("JOB-TEST-1")

    assert result.status == "completed"
    assert runner.calls == [("cisco_mcp_scan", "example.local")]
    assert repo.statuses == ["running", "completed"]

