import time
from threading import Lock
from fastapi import Request, Response
from datetime import datetime, timezone
import hashlib
import os
import secrets
import hmac
import json
from urllib.request import Request as URLRequest, urlopen
from pathlib import Path
from fastapi import FastAPI, HTTPException, Query, Depends, Body
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import APIKeyHeader
from .engines.policy_service import evaluate_policy
from .engines.opa_service import (
    OPAUnavailableError,
    OPAInvalidResponseError,
)

from .engines.opa_service import (
    OPAUnavailableError,
    OPAInvalidResponseError,
    check_opa_health,
)

from .schemas import (
    AuditEvent, DashboardResponse, EvidenceItem, Finding, HealthResponse,
    Job, PolicyEvaluation, PolicyEvaluationRequest, JobCreate, JobStatusUpdate,
)

from .repositories import (
    check_database,
    get_worker_status,
    get_dashboard_data,
    get_job as get_database_job,
    list_jobs as list_database_jobs,
    list_findings as list_database_findings,
    list_policy_evaluations,
    list_audit_events,
    create_job,
    create_audit_event,
    update_job_status,
    list_evidence as list_database_evidence,
    get_evidence as get_database_evidence,
)

APP_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = APP_ROOT / "frontend"
EVIDENCE_STORAGE_DIR = APP_ROOT / "evidence_storage"


def check_cisco_scanner_health() -> bool:
    scanner_url = os.getenv(
        "CISCO_MCP_SCANNER_URL",
        "http://127.0.0.1:8082",
    ).rstrip("/")

    try:
        timeout = float(
            os.getenv("CISCO_MCP_SCANNER_HEALTH_TIMEOUT_SECONDS", "2")
        )
        if timeout <= 0:
            return False

        request = URLRequest(
            f"{scanner_url}/health",
            headers={"Accept": "application/json"},
            method="GET",
        )

        with urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                return False
            payload = json.loads(response.read().decode("utf-8"))

        return isinstance(payload, dict) and payload.get("status") == "healthy"

    except Exception:
        return False


app = FastAPI(
    title="AI Security Platform API",
    version="0.1.0",
    description="Local-first API for security jobs, findings, policies, events, and evidence.",
)

from dotenv import load_dotenv

load_dotenv(APP_ROOT / ".env")

API_KEY = os.getenv("APP_API_KEY")

if not API_KEY:
    raise RuntimeError(
        "APP_API_KEY is missing. Configure it in the project .env file."
    )

api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
)


def require_api_key(api_key: str | None = Depends(api_key_header)):
    if api_key is None or not secrets.compare_digest(api_key, API_KEY):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key",
        )

SESSION_TTL_SECONDS = 3600
SESSION_COOKIE_NAME = "asp_session"

_sessions: dict[str, float] = {}
_sessions_lock = Lock()


def create_session() -> str:
    token = secrets.token_urlsafe(32)
    with _sessions_lock:
        _sessions[token] = time.time() + SESSION_TTL_SECONDS
    return token


def valid_session(token: str | None) -> bool:
    if not token:
        return False

    now = time.time()
    with _sessions_lock:
        expires_at = _sessions.get(token)
        if expires_at is None:
            return False
        if expires_at <= now:
            _sessions.pop(token, None)
            return False
        return True

def delete_session(token: str | None) -> None:
    if not token:
        return

    with _sessions_lock:
        _sessions.pop(token, None)

def require_authentication(
    request: Request,
    api_key: str | None = Depends(api_key_header),
):
    if api_key and secrets.compare_digest(api_key, API_KEY):
        return

    token = request.cookies.get(SESSION_COOKIE_NAME)
    if valid_session(token):
        return

    raise HTTPException(
        status_code=401,
        detail="Invalid or missing authentication",
    )

@app.post("/api/v1/auth/session", tags=["authentication"])
def login_session(
    request: Request,
    response: Response,
):
    api_key = request.headers.get("X-API-Key")

    if not api_key or not secrets.compare_digest(api_key, API_KEY):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key",
        )

    token = create_session()

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=False,
        samesite="strict",
        max_age=SESSION_TTL_SECONDS,
        path="/",
    )

    return {"status": "authenticated", "expires_in": SESSION_TTL_SECONDS}


@app.get("/api/v1/auth/session", tags=["authentication"])
def check_session(request: Request):
    token = request.cookies.get(SESSION_COOKIE_NAME)

    if not valid_session(token):
        raise HTTPException(
            status_code=401,
            detail="Session missing or expired",
        )

    return {"status": "authenticated"}

@app.post("/api/v1/auth/logout", tags=["authentication"])
def logout_session(
    request: Request,
    response: Response,
):
    token = request.cookies.get(SESSION_COOKIE_NAME)

    delete_session(token)

    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=False,
        samesite="strict",
    )

    return {"status": "logged_out"}

@app.get("/api/v1/health", response_model=HealthResponse, tags=["system"])
def health():
    return HealthResponse(
        status="ok",
        application="ai-security-platform",
        version=app.version,
    )


@app.get("/api/v1/health/database", tags=["system"])
def database_health():
    if not check_database():
        raise HTTPException(
            status_code=503,
            detail="Database is unavailable",
        )

    return {"status": "ok", "database": "connected"}



@app.get("/api/v1/dashboard", response_model=DashboardResponse, tags=["dashboard"], dependencies=[Depends(require_authentication)],)
def dashboard():
    data = get_dashboard_data()
    opa_healthy = check_opa_health()
    cisco_scanner_healthy = check_cisco_scanner_health()
    database_healthy = check_database()
    try:
        worker_status = get_worker_status()
    except Exception:
        worker_status = {
            "status": "unavailable",
            "details": "Worker status could not be determined from PostgreSQL.",
        }
    data["services"] = [
        {
            "name": "Worker",
            **worker_status,
        },
        {
            "name": "OPA",
            "status": "healthy" if opa_healthy else "unavailable",
            "details": (
                "OPA health endpoint is responding."
                if opa_healthy
                else "OPA health endpoint is unavailable."
            ),
        },
        {
            "name": "Cisco MCP Scanner",
            "status": "healthy" if cisco_scanner_healthy else "unavailable",
            "details": (
                "Cisco MCP Scanner health endpoint is responding."
                if cisco_scanner_healthy
                else "Cisco MCP Scanner health endpoint is unavailable."
            ),
        },
        {
            "name": "PostgreSQL",
            "status": "healthy" if database_healthy else "unavailable",
            "details": (
                "PostgreSQL connection and query are working."
                if database_healthy
                else "PostgreSQL connection or health query failed."
            ),
        },
    ]
    return data

@app.post(
    "/api/v1/jobs",
    response_model=Job,
    status_code=201,
    tags=["jobs"],
    dependencies=[Depends(require_authentication)],
)
def create_job_endpoint(job_data: JobCreate):
    return create_job(
        job_type=job_data.job_type.strip(),
        target=job_data.target.strip(),
    )

@app.get("/api/v1/jobs", response_model=list[Job], tags=["jobs"], dependencies=[Depends(require_authentication)],)
def list_jobs():
    return list_database_jobs()


@app.get("/api/v1/jobs/{job_id}", response_model=Job, tags=["jobs"], dependencies=[Depends(require_authentication)],)
def get_job(job_id: str):
    job = get_database_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return job

@app.patch(
    "/api/v1/jobs/{job_id}/status",
    response_model=Job,
    tags=["jobs"],
    dependencies=[Depends(require_authentication)],
)
def update_job_status_endpoint(
    job_id: str,
    status_data: JobStatusUpdate,
):
    try:
        job = update_job_status(
            job_id=job_id,
            status=status_data.status,
            actor="api",
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    if job is None:
        raise HTTPException(
            status_code=404,
            detail="Job not found",
        )

    return job

@app.get("/api/v1/findings", response_model=list[Finding], tags=["findings"], dependencies=[Depends(require_authentication)],)
def list_findings(
    severity: str | None = None,
    status: str | None = None,
):
    allowed_severities = {"Critical", "High", "Medium", "Low", "Info"}
    allowed_statuses = {"open", "confirmed", "resolved", "false_positive"}

    if severity is not None and severity not in allowed_severities:
        raise HTTPException(
            status_code=422,
            detail="Invalid severity filter",
        )

    if status is not None and status not in allowed_statuses:
        raise HTTPException(
            status_code=422,
            detail="Invalid status filter",
        )

    return list_database_findings(severity=severity, status=status)


@app.get("/api/v1/policies/evaluations", response_model=list[PolicyEvaluation], tags=["policies"], dependencies=[Depends(require_authentication)],)
def get_policy_evaluations():
    return list_policy_evaluations()

@app.post(
    "/api/v1/policies/evaluate",
    response_model=PolicyEvaluation,
    tags=["policies"],
    dependencies=[Depends(require_authentication)],
)
def post_policy_evaluation(
    payload: PolicyEvaluationRequest = Body(...),
):
    try:
        return evaluate_policy(payload.model_dump())

    except OPAUnavailableError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        ) from exc

    except OPAInvalidResponseError as exc:
        raise HTTPException(
            status_code=502,
            detail=str(exc),
        ) from exc

@app.get("/api/v1/events", response_model=list[AuditEvent], tags=["audit"], dependencies=[Depends(require_authentication)],)
def get_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    return list_audit_events(limit=limit, offset=offset)

@app.get("/api/v1/evidence", response_model=list[EvidenceItem], tags=["evidence"], dependencies=[Depends(require_authentication)],)
def list_evidence():
    return list_database_evidence()



@app.get("/api/v1/evidence/{evidence_id}/download", tags=["evidence"], dependencies=[Depends(require_authentication)],)
def download_evidence(evidence_id: str):
    evidence = get_database_evidence(evidence_id)

    if evidence is None:
        raise HTTPException(status_code=404, detail="Evidence not found")

    storage_root = EVIDENCE_STORAGE_DIR.resolve()
    stored_path = Path(evidence["storage_path"])

    if stored_path.is_absolute():
        raise HTTPException(status_code=404, detail="Evidence file not found")

    try:
        file_path = (storage_root / stored_path).resolve()
        file_path.relative_to(storage_root)
    except (ValueError, OSError, RuntimeError):
        raise HTTPException(status_code=404, detail="Evidence file not found")

    if not file_path.is_file():
        raise HTTPException(status_code=404, detail="Evidence file not found")

    try:
        digest = hashlib.sha256()
        with file_path.open("rb") as file_handle:
            for chunk in iter(lambda: file_handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        raise HTTPException(status_code=500, detail="Unable to verify evidence file")

    actual_hash = digest.hexdigest()
    expected_hash = str(evidence["sha256"]).strip().lower()


    if not hmac.compare_digest(actual_hash, expected_hash):
        create_audit_event(
            event_type="evidence.integrity_failed",
            actor="system",
            target=evidence_id,
            message="Evidence SHA-256 verification failed",
        )
        raise HTTPException(
            status_code=409,
            detail="Evidence integrity verification failed",
        )

    if file_path.stat().st_size != evidence["size_bytes"]:
        create_audit_event(
            event_type="evidence.integrity_failed",
            actor="system",
            target=evidence_id,
            message="Evidence file-size verification failed",
        )
        raise HTTPException(
            status_code=409,
            detail="Evidence size verification failed",
        )


    create_audit_event(
        event_type="evidence.downloaded",
        actor="system",
        target=evidence_id,
        message=(
            f"Evidence downloaded and integrity verified: "
            f"{Path(evidence['filename']).name}"
        ),
    )

    return FileResponse(
        path=file_path,
        media_type=evidence["media_type"],
        filename=Path(evidence["filename"]).name,
    )


@app.get("/", include_in_schema=False)
def frontend():
    index = FRONTEND_DIR / "index.html"
    if not index.exists():
        raise HTTPException(status_code=404, detail="Frontend files not found")
    return FileResponse(index)




# Job execution endpoint. Real scanning engines remain disabled.
from .engines.api import router as engine_jobs_router
app.include_router(
    engine_jobs_router,
    dependencies=[Depends(require_authentication)],
)

app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
