from fastapi import HTTPException

from backend.app.engines import api
from backend.app.engines.schemas import EngineResult


def test_execute_test_job(monkeypatch):
    expected = EngineResult(
        engine="test",
        status="completed",
        metadata={"test_mode": True},
    )
    monkeypatch.setattr(api.service, "execute", lambda job_id: expected)

    result = api.execute_job("JOB-TEST-1")

    assert result.status == "completed"
    assert result.engine == "test"
    assert result.metadata["test_mode"] is True


def test_missing_job_returns_404(monkeypatch):
    def fail(job_id):
        raise LookupError("Job not found")

    monkeypatch.setattr(api.service, "execute", fail)

    try:
        api.execute_job("JOB-MISSING")
        assert False, "Expected HTTPException"
    except HTTPException as exc:
        assert exc.status_code == 404


def test_unsupported_job_returns_409(monkeypatch):
    def fail(job_id):
        raise ValueError("Job type is not enabled for execution")

    monkeypatch.setattr(api.service, "execute", fail)

    try:
        api.execute_job("JOB-REAL-SCAN")
        assert False, "Expected HTTPException"
    except HTTPException as exc:
        assert exc.status_code == 409


def test_router_requires_authentication_dependency():
    from backend.app.main import app, require_authentication

    route = next(
        route
        for route in app.routes
        if getattr(route, "path", None) == "/api/v1/jobs/{job_id}/execute"
    )

    assert any(
        dependency.call == require_authentication
        for dependency in route.dependant.dependencies
    )
