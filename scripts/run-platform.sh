#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"

APP_PYTHON="$PROJECT_DIR/.venv/bin/python"
SCANNER_PYTHON="${MCP_SCANNER_PYTHON:-}"

if [[ -z "${OPA_BIN:-}" || ! -x "$OPA_BIN" ]]; then
    echo "ERROR: OPA_BIN is not set or is not executable."
    exit 1
fi

if [[ ! -x "$APP_PYTHON" ]]; then
    echo "ERROR: Platform Python environment not found: $APP_PYTHON"
    exit 1
fi

if [[ -z "$SCANNER_PYTHON" || ! -x "$SCANNER_PYTHON" ]]; then
    echo "ERROR: MCP_SCANNER_PYTHON is not set or is not executable."
    exit 1
fi

pids=()

cleanup() {
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
    done

    for pid in "${pids[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
}

trap cleanup EXIT INT TERM

echo "Starting OPA on port 8081..."
"$OPA_BIN" run --server --addr 127.0.0.1:8081 "$PROJECT_DIR/opa/policies" &
pids+=("$!")

echo "Starting Cisco MCP Scanner on port 8082..."
"$SCANNER_PYTHON" -m mcpscanner.server --host 127.0.0.1 --port 8082 &
pids+=("$!")

echo "Starting AI Security Platform on port 8000..."
cd "$PROJECT_DIR"
"$APP_PYTHON" -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 &
pids+=("$!")

echo "All services started. Waiting for a service to exit..."
wait -n "${pids[@]}"
