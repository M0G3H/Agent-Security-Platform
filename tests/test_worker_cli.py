from backend.app.engines import worker_cli
from backend.app.engines.schemas import EngineResult
import pytest

@pytest.fixture(autouse=True)
def mock_worker_lifecycle(monkeypatch):
    monkeypatch.setattr(
        worker_cli, "register_worker", lambda *args: None
    )
    monkeypatch.setattr(
        worker_cli, "heartbeat_worker", lambda *args: None
    )
    monkeypatch.setattr(
        worker_cli, "unregister_worker", lambda *args: None
    )

def test_cli_reports_empty_queue(monkeypatch, capsys):
    class FakeWorker:
        def __init__(self, service):
            pass

        def run_once(self):
            return None

    monkeypatch.setattr(worker_cli, "JobWorker", FakeWorker)

    assert worker_cli.main() == 0
    assert "No queued supported engine jobs." in capsys.readouterr().out


def test_cli_returns_zero_for_completed_job(monkeypatch, capsys):
    class FakeWorker:
        def __init__(self, service):
            pass

        def run_once(self):
            return EngineResult(
                engine="test",
                status="completed",
                findings=[],
            )

    monkeypatch.setattr(worker_cli, "JobWorker", FakeWorker)

    assert worker_cli.main() == 0
    output = capsys.readouterr().out
    assert "Status: completed" in output
    assert "Findings: 0" in output


def test_cli_returns_nonzero_for_failed_job(monkeypatch, capsys):
    class FakeWorker:
        def __init__(self, service):
            pass

        def run_once(self):
            return EngineResult(
                engine="test",
                status="failed",
                errors=["synthetic failure"],
            )

    monkeypatch.setattr(worker_cli, "JobWorker", FakeWorker)

    assert worker_cli.main() == 1
    assert "Status: failed" in capsys.readouterr().out


def test_cli_handles_claim_exception(monkeypatch, capsys):
    class FakeWorker:
        def __init__(self, service):
            pass

        def run_once(self):
            raise RuntimeError("database unavailable")

    monkeypatch.setattr(worker_cli, "JobWorker", FakeWorker)

    assert worker_cli.main() == 1
    assert "database unavailable" in capsys.readouterr().err


def test_cli_uses_requested_job_id(monkeypatch, capsys):
    class FakeWorker:
        def __init__(self, service):
            pass

        def run_job(self, job_id):
            assert job_id == "JOB-CISCO-1"
            return EngineResult(
                engine="cisco_mcp_scan",
                status="completed",
                findings=[],
            )

    monkeypatch.setattr(worker_cli, "JobWorker", FakeWorker)

    assert worker_cli.main(["--job-id", "JOB-CISCO-1"]) == 0
    output = capsys.readouterr().out
    assert "Engine: cisco_mcp_scan" in output
    assert "Status: completed" in output
