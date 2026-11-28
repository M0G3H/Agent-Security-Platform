#!/usr/bin/env bash
set -Eeuo pipefail

SERVICE_NAME="agent-security-platform"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
SCANNER_VERSION="4.8.7"
SCANNER_PYTHON_VERSION="/usr/bin/python3.13"

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Run with sudo: sudo bash install.sh"
    exit 1
fi

CURRENT_USER="${SUDO_USER:-}"
if [[ -z "$CURRENT_USER" || "$CURRENT_USER" == "root" ]]; then
    CURRENT_USER="$(logname 2>/dev/null || true)"
fi

if [[ -z "$CURRENT_USER" || "$CURRENT_USER" == "root" ]]; then
    echo "ERROR: Could not identify the installing user."
    exit 1
fi

USER_HOME="$(getent passwd "$CURRENT_USER" | cut -d: -f6)"
USER_GROUP="$(id -gn "$CURRENT_USER")"

if [[ -z "$USER_HOME" || ! -d "$USER_HOME" ]]; then
    echo "ERROR: Invalid home directory."
    exit 1
fi

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
TEMPLATE="$PROJECT_DIR/systemd/agent-security-platform.service"
OPA_BIN="$USER_HOME/.local/bin/opa"

SCANNER_ROOT="$USER_HOME/.local/share/agent-security-platform/mcp-scanner"
SCANNER_VENV="$SCANNER_ROOT/.venv"
SCANNER_PYTHON="$SCANNER_VENV/bin/python"

echo "===== INSTALLATION DETAILS ====="
echo "User: $CURRENT_USER"
echo "Project: $PROJECT_DIR"
echo "OPA: $OPA_BIN"
echo "Scanner environment: $SCANNER_VENV"
echo "Cisco MCP Scanner: $SCANNER_VERSION"

[[ -f "$TEMPLATE" ]] || {
    echo "ERROR: Systemd template missing: $TEMPLATE"
    exit 1
}

[[ -x "$OPA_BIN" ]] || {
    echo "ERROR: OPA executable missing: $OPA_BIN"
    exit 1
}

[[ -d "$PROJECT_DIR/opa/policies" ]] || {
    echo "ERROR: OPA policies directory missing."
    exit 1
}

[[ -x "$SCANNER_PYTHON_VERSION" ]] || {
    echo "ERROR: Python 3.13 is required at $SCANNER_PYTHON_VERSION"
    exit 1
}

[[ -f "$PROJECT_DIR/requirements.txt" ]] || {
    echo "ERROR: requirements.txt missing."
    exit 1
}

[[ -x "$PROJECT_DIR/scripts/run-platform.sh" ]] || {
    echo "ERROR: scripts/run-platform.sh missing or not executable."
    exit 1
}

echo "===== PLATFORM PYTHON ENVIRONMENT ====="

if [[ ! -x "$PROJECT_DIR/.venv/bin/python" ]]; then
    runuser -u "$CURRENT_USER" -- \
        "$SCANNER_PYTHON_VERSION" -m venv "$PROJECT_DIR/.venv"
fi

runuser -u "$CURRENT_USER" -- \
    "$PROJECT_DIR/.venv/bin/python" -m pip install \
    -r "$PROJECT_DIR/requirements.txt"

echo "===== EXTERNAL CISCO MCP SCANNER ENVIRONMENT ====="

install -d -o "$CURRENT_USER" -g "$USER_GROUP" -m 0755 "$SCANNER_ROOT"

if [[ ! -x "$SCANNER_PYTHON" ]]; then
    runuser -u "$CURRENT_USER" -- \
        "$SCANNER_PYTHON_VERSION" -m venv "$SCANNER_VENV"
fi

runuser -u "$CURRENT_USER" -- \
    "$SCANNER_PYTHON" -m pip install \
    "cisco-ai-mcp-scanner==${SCANNER_VERSION}"

runuser -u "$CURRENT_USER" -- \
    "$SCANNER_PYTHON" -m pip show cisco-ai-mcp-scanner

echo "===== CONFIGURING SYSTEMD SERVICE ====="

TEMP_SERVICE="$(mktemp)"
trap 'rm -f "$TEMP_SERVICE"' EXIT

PROJECT_DIR="$PROJECT_DIR" \
OPA_BIN="$OPA_BIN" \
CURRENT_USER="$CURRENT_USER" \
USER_GROUP="$USER_GROUP" \
SCANNER_PYTHON="$SCANNER_PYTHON" \
/usr/bin/python3 - "$TEMPLATE" "$TEMP_SERVICE" <<'PYTHON'
import os
import pathlib
import sys

template = pathlib.Path(sys.argv[1])
output = pathlib.Path(sys.argv[2])
content = template.read_text()

replacements = {
    "PROJECT_DIRECTORY": os.environ["PROJECT_DIR"],
    "OPA_EXECUTABLE": os.environ["OPA_BIN"],
    "RUN_AS_USER": os.environ["CURRENT_USER"],
    "RUN_AS_GROUP": os.environ["USER_GROUP"],
    "SCANNER_PYTHON": os.environ["SCANNER_PYTHON"],
}

for placeholder, value in replacements.items():
    if placeholder in ("PROJECT_DIRECTORY", "SCANNER_PYTHON"):
        value = value.replace("\\", "\\\\").replace(" ", "\\x20")
    elif placeholder == "OPA_EXECUTABLE":
        value = value.replace("\\", "\\\\").replace('"', '\\"')

    content = content.replace(placeholder, value)

for placeholder in replacements:
    if placeholder in content:
        raise SystemExit(f"ERROR: Unresolved placeholder: {placeholder}")

output.write_text(content)
PYTHON

install -m 0644 "$TEMP_SERVICE" "$SERVICE_FILE"

echo "===== VALIDATING SYSTEMD SERVICE ====="
systemd-analyze verify "$SERVICE_FILE"

echo "===== RELOADING SYSTEMD ====="
systemctl daemon-reload

echo "===== ENABLING AND STARTING SERVICE ====="
systemctl enable --now "${SERVICE_NAME}.service"

echo "===== INSTALLATION COMPLETE ====="
systemctl status "${SERVICE_NAME}.service" --no-pager -l
