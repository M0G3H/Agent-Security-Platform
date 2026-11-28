from unittest.mock import Mock

from backend.app.engines.schemas import EngineResult
from backend.app.engines.worker import JobWorker


def test_worker_executes_claimed_job():
    service = Mock()
    service.execute.return_value = EngineResult(
        engine="test",
        status="completed",
    )
    claim = Mock(return_value={
        "id": "JOB-1",
        "job_type": "test",
        "status": "running",
    })

    result = JobWorker(service, claim).run_once()

    assert result.status == "completed"
    service.execute.assert_called_once_with(
        "JOB-1",
        already_running=True,
        actor="worker",
    )


def test_worker_returns_none_when_queue_empty():
    service = Mock()
    claim = Mock(return_value=None)

    result = JobWorker(service, claim).run_once()

    assert result is None
    service.execute.assert_not_called()


def test_worker_marks_job_failed_on_unexpected_exception():
    service = Mock()
    service.execute.side_effect = RuntimeError("unexpected error")
    claim = Mock(return_value={
        "id": "JOB-2",
        "job_type": "test",
        "status": "running",
    })

    result = JobWorker(service, claim).run_once()

    assert result.status == "failed"
    assert "unexpected error" in result.errors[0]
    service.update_job_status.assert_called_once_with(
        "JOB-2", "failed", actor="worker"
    )


def test_worker_does_not_execute_when_claim_fails():
    service = Mock()
    claim = Mock(side_effect=RuntimeError("database unavailable"))

    try:
        JobWorker(service, claim).run_once()
        assert False, "Expected claim error"
    except RuntimeError as exc:
        assert str(exc) == "database unavailable"

    service.execute.assert_not_called()


def test_worker_executes_only_requested_job():
    service = Mock()
    service.execute.return_value = EngineResult(
        engine="cisco_mcp_scan",
        status="completed",
    )
    claim_specific = Mock(return_value={
        "id": "JOB-CISCO-1",
        "job_type": "cisco_mcp_scan",
        "status": "running",
    })

    result = JobWorker(
        service,
        claim_specific_job=claim_specific,
    ).run_job("JOB-CISCO-1")

    assert result.status == "completed"
    claim_specific.assert_called_once_with("JOB-CISCO-1")
    service.execute.assert_called_once_with(
        "JOB-CISCO-1",
        already_running=True,
        actor="worker",
    )


def test_worker_does_not_fall_back_when_requested_job_is_unclaimable():
    service = Mock()
    claim_queue = Mock(return_value={
        "id": "JOB-UNRELATED",
        "job_type": "test",
        "status": "running",
    })
    claim_specific = Mock(return_value=None)

    result = JobWorker(
        service,
        claim_job=claim_queue,
        claim_specific_job=claim_specific,
    ).run_job("JOB-NOT-QUEUED")

    assert result is None
    claim_specific.assert_called_once_with("JOB-NOT-QUEUED")
    claim_queue.assert_not_called()
    service.execute.assert_not_called()
