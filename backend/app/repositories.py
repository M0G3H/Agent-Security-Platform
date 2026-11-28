import json
from datetime import datetime, timezone
from uuid import uuid4
from collections.abc import Generator
from sqlalchemy import text
from sqlalchemy.engine import Connection
from .database import engine



def list_evidence() -> list[dict]:
    """Retrieve evidence metadata from PostgreSQL."""
    query = text("""
        SELECT id, job_id, filename, media_type, size_bytes, sha256,
               storage_path, created_at
        FROM evidence
        ORDER BY created_at DESC
    """)

    with engine.connect() as connection:
        rows = connection.execute(query).mappings().all()
        return [dict(row) for row in rows]


def get_evidence(evidence_id: str) -> dict | None:
    """Retrieve one evidence record by ID."""
    query = text("""
        SELECT id, job_id, filename, media_type, size_bytes, sha256,
               storage_path, created_at
        FROM evidence
        WHERE id = :evidence_id
    """)

    with engine.connect() as connection:
        row = connection.execute(
            query, {"evidence_id": evidence_id}
        ).mappings().first()

        return dict(row) if row else None


def get_connection() -> Generator[Connection, None, None]:
    """Provide a database connection for one operation."""
    with engine.connect() as connection:
        yield connection


def check_database() -> bool:
    """Return True when PostgreSQL accepts a simple query."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def create_job(job_type: str, target: str) -> dict:
    """Create a job and its audit event in one transaction."""

    job_id = f"JOB-{uuid4().hex.upper()}"
    now = datetime.now(timezone.utc)

    with engine.begin() as connection:
        row = connection.execute(
            text("""
                INSERT INTO jobs (
                    id, job_type, target, status, created_at,
                    started_at, finished_at, error_message
                )
                VALUES (
                    :id, :job_type, :target, 'queued', :created_at,
                    NULL, NULL, NULL
                )
                RETURNING
                    id, job_type, target, status, created_at,
                    started_at, finished_at, error_message
            """),
            {
                "id": job_id,
                "job_type": job_type,
                "target": target,
                "created_at": now,
            },
        ).mappings().one()

        connection.execute(
            text("""
                INSERT INTO audit_events (
                    id, event_type, actor, target, message, created_at
                )
                VALUES (
                    :id, :event_type, :actor, :target, :message, :created_at
                )
            """),
            {
                "id": f"AUD-{uuid4().hex.upper()}",
                "event_type": "job.created",
                "actor": "system",
                "target": job_id,
                "message": f"Created {job_type} job for target: {target}",
                "created_at": now,
            },
        )

        return dict(row)


def list_jobs() -> list[dict]:
    """Retrieve jobs from PostgreSQL."""
    query = text("""
        SELECT id, job_type, target, status, created_at,
               started_at, finished_at, error_message
        FROM jobs
        ORDER BY created_at DESC
    """)

    with engine.connect() as connection:
        rows = connection.execute(query).mappings().all()
        return [dict(row) for row in rows]


def get_job(job_id: str) -> dict | None:
    """Retrieve one job by ID."""
    query = text("""
        SELECT id, job_type, target, status, created_at,
               started_at, finished_at, error_message
        FROM jobs
        WHERE id = :job_id
    """)

    with engine.connect() as connection:
        row = connection.execute(
            query, {"job_id": job_id}
        ).mappings().first()

        return dict(row) if row else None


def list_findings(
    severity: str | None = None,
    status: str | None = None,
) -> list[dict]:
    """Retrieve findings from PostgreSQL with optional filters."""
    conditions = []
    params = {}

    if severity:
        conditions.append("LOWER(severity) = LOWER(:severity)")
        params["severity"] = severity

    if status:
        conditions.append("LOWER(status) = LOWER(:status)")
        params["status"] = status

    where_clause = (
        "WHERE " + " AND ".join(conditions)
        if conditions
        else ""
    )

    query = text(f"""
        SELECT id, job_id, target, source, title, description,
               severity, status, evidence_ref, detected_at,
               evidence, metadata
        FROM findings
        {where_clause}
        ORDER BY detected_at DESC
    """)

    with engine.connect() as connection:
        rows = connection.execute(query, params).mappings().all()
        return [dict(row) for row in rows]

def create_findings(job_id: str, findings: list[dict]) -> int:
    """Persist engine findings for an existing job."""

    if not findings:
        return 0

    now = datetime.now(timezone.utc)

    with engine.begin() as connection:
        job_exists = connection.execute(
            text("SELECT 1 FROM jobs WHERE id = :job_id"),
            {"job_id": job_id},
        ).first()

        if job_exists is None:
            raise ValueError(f"Job not found: {job_id}")

        for finding in findings:
            connection.execute(
                text("""
                    INSERT INTO findings (
                        id, job_id, target, source, title,
                        description, severity, status,
                        evidence_ref, detected_at, evidence, metadata
                    )
                    VALUES (
                        :id, :job_id, :target, :source, :title,
                        :description, :severity, 'open',
                        NULL, :detected_at,
                        CAST(:evidence AS JSONB),
                        CAST(:metadata AS JSONB)
                    )
                """),
                {
                    "id": f"FND-{uuid4().hex.upper()}",
                    "job_id": job_id,
                    "target": finding["target"],
                    "source": finding["source"],
                    "title": finding["title"],
                    "description": finding.get("description", ""),
                    "severity": finding["severity"],
                    "detected_at": now,
                    "evidence": json.dumps(finding.get("evidence") or {}),
                    "metadata": json.dumps(finding.get("metadata") or {}),
                },
            )

    return len(findings)

def get_dashboard_data() -> dict:
    """Build dashboard metrics and recent findings from PostgreSQL."""
    metrics_query = text("""
        SELECT
            COUNT(*) AS total_jobs,
            COUNT(*) FILTER (WHERE status = 'completed') AS completed_jobs,
            COUNT(*) FILTER (WHERE status = 'failed') AS failed_jobs,
            COUNT(*) FILTER (WHERE status = 'running') AS running_jobs
        FROM jobs
    """)

    findings_query = text("""
        SELECT id, target, source, severity, status, detected_at
        FROM findings
        ORDER BY detected_at DESC
        LIMIT 5
    """)

    with engine.connect() as connection:
        metrics = dict(connection.execute(metrics_query).mappings().one())
        findings = connection.execute(
            findings_query
        ).mappings().all()

    return {
        "metrics": metrics,
        "recent_findings": [
            {
                "id": finding["id"],
                "target": finding["target"],
                "source": finding["source"],
                "severity": finding["severity"],
                "status": finding["status"],
                "detected_at": finding["detected_at"].astimezone().strftime("%H:%M"),
            }
            for finding in findings
        ],
    }


def list_policy_evaluations() -> list[dict]:
    """Retrieve policy evaluations from PostgreSQL."""
    query = text("""
        SELECT id, policy_name, decision, target, reason, evaluated_at
        FROM policy_evaluations
        ORDER BY evaluated_at DESC
    """)

    with engine.connect() as connection:
        rows = connection.execute(query).mappings().all()
        return [dict(row) for row in rows]


def create_policy_evaluation(
    policy_name: str,
    decision: str,
    target: str,
    reason: str,
    actor: str,
) -> dict:
    """Persist a policy decision and its audit event atomically."""

    if decision not in {"allow", "deny", "warn"}:
        raise ValueError("Unsupported policy decision")

    evaluation_id = f"POL-{uuid4().hex.upper()}"
    now = datetime.now(timezone.utc)

    with engine.begin() as connection:
        row = connection.execute(
            text("""
                INSERT INTO policy_evaluations (
                    id, policy_name, decision, target, reason, evaluated_at
                )
                VALUES (
                    :id, :policy_name, :decision,
                    :target, :reason, :evaluated_at
                )
                RETURNING
                    id, policy_name, decision, target, reason, evaluated_at
            """),
            {
                "id": evaluation_id,
                "policy_name": policy_name,
                "decision": decision,
                "target": target,
                "reason": reason,
                "evaluated_at": now,
            },
        ).mappings().one()

        connection.execute(
            text("""
                INSERT INTO audit_events (
                    id, event_type, actor, target, message, created_at
                )
                VALUES (
                    :id, :event_type, :actor,
                    :target, :message, :created_at
                )
            """),
            {
                "id": f"AUD-{uuid4().hex.upper()}",
                "event_type": "policy.evaluated",
                "actor": actor,
                "target": target,
                "message": (
                    f"Policy {policy_name} returned "
                    f"{decision}: {reason}"
                ),
                "created_at": now,
            },
        )

    return dict(row)


def list_audit_events(
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    """Retrieve a paginated list of audit events from PostgreSQL."""
    query = text("""
        SELECT id, event_type, actor, target, message, created_at
        FROM audit_events
        ORDER BY created_at DESC, id DESC
        LIMIT :limit OFFSET :offset
    """)

    with engine.connect() as connection:
        rows = connection.execute(
            query,
            {"limit": limit, "offset": offset},
        ).mappings().all()
        return [dict(row) for row in rows]


def update_job_status(job_id: str, status: str, actor: str = "system") -> dict | None:
    """Update a job status and record its audit event atomically."""

    allowed_transitions = {
        "queued": {"running", "failed", "cancelled"},
        "running": {"completed", "failed", "cancelled"},
    }

    now = datetime.now(timezone.utc)

    with engine.begin() as connection:
        current = connection.execute(
            text("""
                SELECT status
                FROM jobs
                WHERE id = :id
                FOR UPDATE
            """),
            {"id": job_id},
        ).mappings().one_or_none()

        if current is None:
            return None

        current_status = current["status"]

        if status not in allowed_transitions.get(current_status, set()):
            raise ValueError(
                f"Invalid job status transition: "
                f"{current_status} -> {status}"
            )

        updated = connection.execute(
            text("""
                UPDATE jobs
                SET
                    status = :status,
                    started_at = CASE
                        WHEN :status = 'running'
                        THEN COALESCE(started_at, :now)
                        ELSE started_at
                    END,
                    finished_at = CASE
                        WHEN :status IN ('completed', 'failed', 'cancelled')
                        THEN :now
                        ELSE finished_at
                    END,
                    error_message = CASE
                        WHEN :status = 'failed'
                        THEN COALESCE(error_message, 'Job failed')
                        ELSE error_message
                    END
                WHERE id = :id
                RETURNING
                    id, job_type, target, status, created_at,
                    started_at, finished_at, error_message
            """),
            {
                "id": job_id,
                "status": status,
                "now": now,
            },
        ).mappings().one()

        connection.execute(
            text("""
                INSERT INTO audit_events (
                    id, event_type, actor, target, message, created_at
                )
                VALUES (
                    :id, :event_type, :actor, :target, :message, :created_at
                )
            """),
            {
                "id": f"AUD-{uuid4().hex.upper()}",
                "event_type": "job.status_changed",
                "actor": actor,
                "target": job_id,
                "message": (
                    f"Job status changed from {current_status} to {status}"
                ),
                "created_at": now,
            },
        )

        return dict(updated)


def create_audit_event(
    event_type: str,
    actor: str,
    target: str | None,
    message: str,
) -> dict:
    """Insert an audit event into PostgreSQL."""

    event_id = f"AUD-{uuid4().hex.upper()}"
    created_at = datetime.now(timezone.utc)

    query = text("""
        INSERT INTO audit_events (
            id, event_type, actor, target, message, created_at
        )
        VALUES (
            :id, :event_type, :actor, :target, :message, :created_at
        )
        RETURNING id, event_type, actor, target, message, created_at
    """)

    with engine.begin() as connection:
        row = connection.execute(
            query,
            {
                "id": event_id,
                "event_type": event_type,
                "actor": actor,
                "target": target,
                "message": message,
                "created_at": created_at,
            },
        ).mappings().one()

        return dict(row)


def claim_next_test_job() -> dict | None:
    """Atomically claim one queued test job and audit the transition."""
    now = datetime.now(timezone.utc)

    with engine.begin() as connection:
        row = connection.execute(
            text("""
                WITH candidate AS (
                    SELECT id
                    FROM jobs
                    WHERE status = 'queued'
                      AND job_type IN ('test', 'mcp_scan', 'cisco_mcp_scan')
                    ORDER BY created_at, id
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                )
                UPDATE jobs AS j
                SET status = 'running',
                    started_at = COALESCE(j.started_at, :now)
                FROM candidate AS c
                WHERE j.id = c.id
                RETURNING
                    j.id, j.job_type, j.target, j.status,
                    j.created_at, j.started_at, j.finished_at,
                    j.error_message
            """),
            {"now": now},
        ).mappings().first()

        if row is None:
            return None

        job = dict(row)

        connection.execute(
            text("""
                INSERT INTO audit_events (
                    id, event_type, actor, target, message, created_at
                )
                VALUES (
                    :id, :event_type, :actor, :target, :message, :created_at
                )
            """),
            {
                "id": f"AUD-{uuid4().hex.upper()}",
                "event_type": "job.status_changed",
                "actor": "worker",
                "target": job["id"],
                "message": "Job status changed from queued to running",
                "created_at": now,
            },
        )

        return job


def claim_job_by_id(job_id: str) -> dict | None:
    """Atomically claim only the specified queued supported job."""
    now = datetime.now(timezone.utc)

    with engine.begin() as connection:
        row = connection.execute(
            text("""
                WITH candidate AS (
                    SELECT id
                    FROM jobs
                    WHERE id = :job_id
                      AND status = 'queued'
                      AND job_type IN ('test', 'mcp_scan', 'cisco_mcp_scan')
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                )
                UPDATE jobs AS j
                SET status = 'running',
                    started_at = COALESCE(j.started_at, :now)
                FROM candidate AS c
                WHERE j.id = c.id
                RETURNING
                    j.id, j.job_type, j.target, j.status,
                    j.created_at, j.started_at, j.finished_at,
                    j.error_message
            """),
            {"job_id": job_id, "now": now},
        ).mappings().first()

        if row is None:
            return None

        job = dict(row)

        connection.execute(
            text("""
                INSERT INTO audit_events (
                    id, event_type, actor, target, message, created_at
                )
                VALUES (
                    :id, :event_type, :actor, :target, :message, :created_at
                )
            """),
            {
                "id": f"AUD-{uuid4().hex.upper()}",
                "event_type": "job.status_changed",
                "actor": "worker",
                "target": job["id"],
                "message": "Job status changed from queued to running",
                "created_at": now,
            },
        )

        return job

def register_worker(worker_id: str, hostname: str, pid: int) -> None:
    """Register a worker process in PostgreSQL."""
    with engine.begin() as connection:
        connection.execute(
            text("""
                INSERT INTO worker_instances (
                    worker_id, hostname, pid, started_at, heartbeat_at
                )
                VALUES (
                    :worker_id, :hostname, :pid, now(), now()
                )
                ON CONFLICT (worker_id)
                DO UPDATE SET
                    hostname = EXCLUDED.hostname,
                    pid = EXCLUDED.pid,
                    started_at = now(),
                    heartbeat_at = now()
            """),
            {
                "worker_id": worker_id,
                "hostname": hostname,
                "pid": pid,
            },
        )


def heartbeat_worker(worker_id: str) -> None:
    """Update the worker's last heartbeat timestamp."""
    with engine.begin() as connection:
        connection.execute(
            text("""
                UPDATE worker_instances
                SET heartbeat_at = now()
                WHERE worker_id = :worker_id
            """),
            {"worker_id": worker_id},
        )


def unregister_worker(worker_id: str) -> None:
    """Remove a worker after its process finishes."""
    with engine.begin() as connection:
        connection.execute(
            text("""
                DELETE FROM worker_instances
                WHERE worker_id = :worker_id
            """),
            {"worker_id": worker_id},
        )


def get_worker_status(stale_after_seconds: int = 30) -> dict:
    """Determine worker status using recent database heartbeats."""
    with engine.connect() as connection:
        active_workers = connection.execute(
            text("""
                SELECT COUNT(*)
                FROM worker_instances
                WHERE heartbeat_at >=
                    now() - (:seconds * INTERVAL '1 second')
            """),
            {"seconds": stale_after_seconds},
        ).scalar_one()

    if active_workers:
        return {
            "status": "running",
            "details": f"{active_workers} active worker process(es).",
        }

    return {
        "status": "idle",
        "details": "No active worker process.",
    }
