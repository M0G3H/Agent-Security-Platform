<p align="center">
  <img src="./banner.png" alt="diagram" width="100%">
</p>

# Agent-Security-Platform

A local-first security platform for managing security assessments, analyzing MCP configurations and tools, evaluating security policies, and tracking findings and audit events.

The platform uses **FastAPI, PostgreSQL, Open Policy Agent (OPA), and Cisco AI MCP Scanner**. Security analysis and policy evaluation are handled locally through these components. The platform does not depend on external AI APIs.

## Architecture

<p align="center">
  <img src="./diagram.png" alt="diagram" width="100%">
</p>

The platform consists of the following components:

| Component | Purpose | Local Address |
|---|---|---|
| FastAPI | Main API and dashboard backend | `127.0.0.1:8000` |
| PostgreSQL | Persistent application database | Configured through `.env` |
| Open Policy Agent (OPA) | Local security policy evaluation | `127.0.0.1:8081` |
| Cisco AI MCP Scanner | MCP tool and configuration security scanning | `127.0.0.1:8082` |
| Worker | Executes background security jobs | Local process |

### How it works

1. The dashboard communicates with the FastAPI backend.
2. The backend manages jobs, findings, policies, events, and evidence.
3. PostgreSQL stores application data.
4. OPA evaluates security policies locally.
5. Cisco AI MCP Scanner performs MCP security scanning through its local API.
6. The worker handles background job execution and lifecycle management.

All platform components are designed for local operation.

## Project Structure

```text
agent-security-platform/
├── backend/
│   └── app/
│       ├── engines/
│       │   ├── api.py
│       │   ├── base.py
│       │   ├── cisco_mcp_scanner.py
│       │   ├── job_service.py
│       │   ├── mcp_config_scanner.py
│       │   ├── opa_service.py
│       │   ├── policy_service.py
│       │   ├── registry.py
│       │   ├── runner.py
│       │   ├── worker.py
│       │   └── worker_cli.py
│       ├── database.py
│       ├── main.py
│       ├── repositories.py
│       └── schemas.py
├── database/
│   ├── migrations/
│   │   └── 001_create_worker_instances.sql
│   └── schema.sql
├── frontend/
│   ├── app.js
│   ├── index.html
│   └── styles.css
├── mcp-configs/
│   └── mcp_config_test.json
├── mcp-scanner-main/
│   └── ...
├── opa/
│   ├── policies/
│   │   └── security.rego
│   └── opa-install.sh
├── scripts/
│   ├── run-platform.sh
│   └── setup.py
├── systemd/
│   └── agent-security-platform.service
├── tests/
├── .env.example
├── .gitignore
├── install.sh
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

## Requirements

- Linux environment (Kali Linux or another compatible distribution)
- Python 3.13+ for the external scanner environment
- Python 3.14 for the platform environment used during development
- PostgreSQL
- Open Policy Agent (OPA)
- Cisco AI MCP Scanner
- Required Python packages

The platform and scanner can use separate Python virtual environments.

## Configuration

Create the environment configuration file from the example:

```bash
cp .env.example .env
```

Configure the required database connection, OPA settings, and application API key.

The setup process generates an `APP_API_KEY` when one is not already configured.

Protect the environment file:

```bash
chmod 600 .env
```

**Security:** Never commit `.env` or expose API keys, database credentials, or other secrets. Use `.env.example` for shareable configuration templates.

## Running the Platform

Start the required local services:

- PostgreSQL
- OPA on port `8081`
- Cisco AI MCP Scanner on port `8082`

Then start the platform from the project root:

```bash
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Open the dashboard:

```text
http://127.0.0.1:8000
```

API documentation:

```text
http://127.0.0.1:8000/docs
```

The project also includes `scripts/run-platform.sh` for local startup and a systemd service definition at:

```text
systemd/agent-security-platform.service
```

The installed service can be inspected with:

```bash
systemctl status agent-security-platform
```

## Background Worker

The worker can be executed independently:

```bash
python -m backend.app.engines.worker_cli
```

To process a specific job:

```bash
python -m backend.app.engines.worker_cli --job-id JOB_ID
```

The worker uses the platform's job execution and lifecycle management components.

## Database

PostgreSQL is used for persistent application data.

The database files are:

- `database/schema.sql` — database schema.
- `database/migrations/` — database migration scripts.
- `backend/app/database.py` — database connection and SQLAlchemy configuration.
- `backend/app/repositories.py` — data access layer.

The application uses SQLAlchemy connection pooling with connection health checks.

Create and configure the PostgreSQL database before starting the application. Database schema and migrations must be applied as required by the deployment.

## Security Features

- Local OPA policy evaluation.
- MCP configuration security analysis.
- Cisco MCP Scanner integration.
- API key-based application authentication.
- Persistent job and finding management.
- Worker lifecycle management.
- Audit event tracking.
- Evidence metadata management.
- Local-only service binding by default.

## Testing

Run the test suite from the project root:

```bash
python -m pytest -v
```

For a focused worker CLI test:

```bash
python -m pytest tests/test_worker_cli.py -v
```

Development dependencies are listed in:

```text
requirements-dev.txt
```

## Offline Deployment

The platform is designed to support local and offline environments.

For offline installation:

1. Prepare the required Python wheels on a machine with internet access.
2. Transfer the wheelhouse to the target machine.
3. Create the required virtual environments.
4. Install dependencies from the local wheelhouse using `--no-index`.
5. Install and configure PostgreSQL and OPA.
6. Install and configure the Cisco scanner service.
7. Configure `.env` and start the platform.

Example:

```bash
python -m pip install --no-index --find-links /path/to/wheelhouse -r requirements.txt
```

The platform and scanner dependencies should be installed in their respective environments.

## Current Development Status

Implemented components include:

- FastAPI application and dashboard.
- PostgreSQL integration and SQLAlchemy database layer.
- Repository and job management services.
- Security engine registry and execution framework.
- Worker registration and lifecycle handling.
- OPA integration and local Rego policies.
- Cisco MCP Scanner API integration.
- MCP configuration scanning.
- API key configuration.
- Systemd service integration.
- Automated tests.

### Remaining Work

- Complete and validate the external Cisco scanner package installation and service configuration.
- Finalize offline installation for all dependencies.
- Validate installation and startup on a clean machine.
- Complete deployment and recovery testing.
- Continue security testing and documentation improvements.

## Project Philosophy

The AI Security Platform is designed around **local execution, controlled integrations, and policy-driven security analysis**.

It uses OPA and Cisco MCP Scanner as local security components rather than relying on external AI services. The goal is to provide a self-hosted environment for security assessment, policy enforcement, and centralized security findings management.
